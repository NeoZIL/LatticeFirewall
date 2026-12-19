package dev.lattice.firewall.firewall

import android.content.Context
import dev.lattice.firewall.data.AppCatalog
import dev.lattice.firewall.data.FirewallState
import java.util.concurrent.TimeUnit

/** Root-only xtables backend. This module never starts Android VpnService or a TUN interface. */
object RootFirewall {
    private const val CHAIN = "LATTICE_OUT"
    private const val STAGE = "LATTICE_STAGE"
    data class Result(val success: Boolean, val message: String, val output: String = "")

    fun apply(context: Context, state: FirewallState): Result {
        if (!state.firewallEnabled) return disable()
        val profile = state.activeProfile
        val apps = AppCatalog.load(context, includeSystem = true)
        val uidByPackage = apps.associate { it.packageName to it.uid }
        val allUids = apps.map { it.uid }.filter { it >= 10_000 }.toSet()
        val wifi = if (profile.blockAllWifi) {
            apps.groupBy { it.uid }.filterValues { group -> group.none { it.packageName in profile.wifiExceptions } }.keys
        } else profile.blockedWifiPackages.mapNotNull(uidByPackage::get).toSet()
        val mobile = if (profile.blockAllMobile) {
            apps.groupBy { it.uid }.filterValues { group -> group.none { it.packageName in profile.mobileExceptions } }.keys
        } else profile.blockedMobilePackages.mapNotNull(uidByPackage::get).toSet()
        return runAsRoot(buildApplyScript(
            wifi.intersect(allUids).sorted().joinToString(" "),
            mobile.intersect(allUids).sorted().joinToString(" "),
            profile.blockAllWifi || wifi.isNotEmpty(),
            profile.blockAllMobile || mobile.isNotEmpty()
        ))
    }

    fun disable(): Result = runAsRoot("""
        #!/system/bin/sh
        set +e
        for T in "$(command -v iptables 2>/dev/null)" "$(command -v ip6tables 2>/dev/null)"; do
          [ -n "${'$'}T" ] || continue
          "${'$'}T" -t filter -D OUTPUT -j $STAGE >/dev/null 2>&1
          "${'$'}T" -t filter -D OUTPUT -j $CHAIN >/dev/null 2>&1
          "${'$'}T" -t filter -F $STAGE >/dev/null 2>&1
          "${'$'}T" -t filter -X $STAGE >/dev/null 2>&1
          "${'$'}T" -t filter -F $CHAIN >/dev/null 2>&1
          "${'$'}T" -t filter -X $CHAIN >/dev/null 2>&1
        done
        exit 0
    """.trimIndent())

    fun checkRoot(): Result = runAsRoot("id")
    fun readBlockedPackets(): Pair<Result, Map<Int, Long>> {
        val res = runAsRoot("""
            V4="$(command -v iptables-save 2>/dev/null)"
            V6="$(command -v ip6tables-save 2>/dev/null)"
            [ -n "${'$'}V4" ] && "${'$'}V4" -c -t filter 2>/dev/null | grep LATTICE_OUT || true
            [ -n "${'$'}V6" ] && "${'$'}V6" -c -t filter 2>/dev/null | grep LATTICE_OUT || true
        """.trimIndent())
        if (!res.success) return res to emptyMap()
        val regex = Regex("""\[(\d+):\d+\]\s+-A LATTICE_OUT.*?--uid-owner\s+(\d+)""")
        val counts = mutableMapOf<Int, Long>()
        res.output.lineSequence().forEach { line ->
            val m = regex.find(line) ?: return@forEach
            val uid = m.groupValues[2].toIntOrNull() ?: return@forEach
            counts[uid] = (counts[uid] ?: 0L) + (m.groupValues[1].toLongOrNull() ?: 0L)
        }
        return res to counts
    }

    private fun buildApplyScript(wifiUids: String, mobileUids: String, needsWifi: Boolean, needsMobile: Boolean): String {
        val wifiFlag = if (needsWifi) "1" else "0"
        val mobileFlag = if (needsMobile) "1" else "0"
        return """
            #!/system/bin/sh
            set -eu
            IPT="$(command -v iptables 2>/dev/null || true)"
            IP6T="$(command -v ip6tables 2>/dev/null || true)"
            [ -n "${'$'}IPT" ] || { echo "iptables unavailable"; exit 20; }
            [ -n "${'$'}IP6T" ] || { echo "ip6tables unavailable; IPv6 could bypass filtering"; exit 21; }
            WIFI_FLAG="$wifiFlag"
            MOBILE_FLAG="$mobileFlag"
            WIFI_UIDS="$wifiUids"
            MOBILE_UIDS="$mobileUids"
            WIFI_PATTERNS="wlan+ swlan+"
            CELL_PATTERNS="rmnet+ v4-rmnet+ v6-rmnet+ r_rmnet+ ccmni+ wwan+ pdp+ ccinet+"

            cleanup_stage() {
              T="${'$'}1"
              "${'$'}T" -t filter -D OUTPUT -j $STAGE >/dev/null 2>&1 || true
              "${'$'}T" -t filter -F $STAGE >/dev/null 2>&1 || true
              "${'$'}T" -t filter -X $STAGE >/dev/null 2>&1 || true
            }
            prepare_stage() {
              T="${'$'}1"
              cleanup_stage "${'$'}T"
              "${'$'}T" -t filter -N $STAGE 2>/dev/null || "${'$'}T" -t filter -F $STAGE
              if [ "${'$'}WIFI_FLAG" = "1" ]; then
                for UID in ${'$'}WIFI_UIDS; do
                  for IFACE in ${'$'}WIFI_PATTERNS; do
                    "${'$'}T" -t filter -A $STAGE -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j DROP
                  done
                done
              fi
              if [ "${'$'}MOBILE_FLAG" = "1" ]; then
                for UID in ${'$'}MOBILE_UIDS; do
                  for IFACE in ${'$'}CELL_PATTERNS; do
                    "${'$'}T" -t filter -A $STAGE -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j DROP
                  done
                done
              fi
            }
            prepare_stage "${'$'}IPT" || { cleanup_stage "${'$'}IPT"; echo "IPv4 rules unsupported"; exit 24; }
            prepare_stage "${'$'}IP6T" || { cleanup_stage "${'$'}IPT"; cleanup_stage "${'$'}IP6T"; echo "IPv6 rules unsupported"; exit 25; }
            "${'$'}IPT" -t filter -I OUTPUT 1 -j $STAGE
            "${'$'}IP6T" -t filter -I OUTPUT 1 -j $STAGE
            for T in "${'$'}IPT" "${'$'}IP6T"; do
              "${'$'}T" -t filter -D OUTPUT -j $CHAIN >/dev/null 2>&1 || true
              "${'$'}T" -t filter -F $CHAIN >/dev/null 2>&1 || true
              "${'$'}T" -t filter -X $CHAIN >/dev/null 2>&1 || true
              "${'$'}T" -t filter -E $STAGE $CHAIN
            done
            echo "Rules applied: Wi-Fi=$wifiFlag mobile=$mobileFlag"
        """.trimIndent()
    }

    private fun runAsRoot(script: String): Result = try {
        val process = ProcessBuilder("su", "-c", script).redirectErrorStream(true).start()
        val output = java.util.concurrent.CompletableFuture.supplyAsync {
            process.inputStream.bufferedReader().use { it.readText() }.trim()
        }
        if (!process.waitFor(35, TimeUnit.SECONDS)) {
            process.destroyForcibly()
            return Result(false, "Root command timed out.")
        }
        val log = runCatching { output.get(3, TimeUnit.SECONDS) }.getOrDefault("")
        val ok = process.exitValue() == 0
        Result(ok, if (ok) "Root command completed." else log.lineSequence().lastOrNull() ?: "Root command failed.", log)
    } catch (e: Exception) {
        Result(false, e.message ?: "Could not start root shell.")
    }
}