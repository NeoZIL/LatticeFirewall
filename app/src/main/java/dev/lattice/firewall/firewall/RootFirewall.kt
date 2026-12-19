package dev.lattice.firewall.firewall

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import dev.lattice.firewall.data.AppCatalog
import dev.lattice.firewall.data.FirewallState
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit

/**
 * Root-only xtables backend.
 *
 * Traffic is filtered by app UID and the actual egress interfaces discovered
 * under /sys/class/net. This code never starts VpnService or creates a TUN.
 */
object RootFirewall {
    private const val CHAIN = "LATTICE_OUT"
    private const val STAGE = "LATTICE_STAGE"

    data class Result(
        val success: Boolean,
        val message: String,
        val output: String = ""
    )

    @Synchronized
    fun apply(context: Context, state: FirewallState): Result {
        if (!state.firewallEnabled) return disable()

        val profile = state.activeProfile
        val apps = AppCatalog.load(context, includeSystem = true)
        val uidByPackage = apps.associate { it.packageName to it.uid }
        val allAppUids = apps.asSequence()
            .map { it.uid }
            .filter { it >= 10_000 }
            .toSet()
        val groupedByUid = apps.groupBy { it.uid }
        val interfaceMap = discoverNetworkInterfaces(context)

        // A shared UID is exempt as a whole if any package in that UID group
        // is explicitly exempted. Global blocks use one interface-wide DROP
        // rule with these UID exceptions, rather than one DROP per installed app.
        val wifiExceptionUids = groupedByUid
            .filterValues { group -> group.any { it.packageName in profile.wifiExceptions } }
            .keys.intersect(allAppUids)
        val mobileExceptionUids = groupedByUid
            .filterValues { group -> group.any { it.packageName in profile.mobileExceptions } }
            .keys.intersect(allAppUids)

        val wifiUids = if (profile.blockAllWifi) emptySet()
            else profile.blockedWifiPackages.mapNotNull(uidByPackage::get).toSet().intersect(allAppUids)
        val mobileUids = if (profile.blockAllMobile) emptySet()
            else profile.blockedMobilePackages.mapNotNull(uidByPackage::get).toSet().intersect(allAppUids)

        return runAsRoot(
            buildApplyScript(
                wifiUids = wifiUids.sorted().joinToString(" "),
                mobileUids = mobileUids.sorted().joinToString(" "),
                wifiGlobal = profile.blockAllWifi,
                mobileGlobal = profile.blockAllMobile,
                wifiExceptionUids = wifiExceptionUids.sorted().joinToString(" "),
                mobileExceptionUids = mobileExceptionUids.sorted().joinToString(" "),
                wifiInterfaces = interfaceMap.wifi.joinToString(" "),
                mobileInterfaces = interfaceMap.mobile.joinToString(" "),
                needsWifi = profile.blockAllWifi || wifiUids.isNotEmpty(),
                needsMobile = profile.blockAllMobile || mobileUids.isNotEmpty()
            )
        )
    }

    /**
     * Removes only Lattice-owned jumps and chains. Other firewall chains are
     * deliberately left untouched.
     */
    @Synchronized
    fun disable(): Result = runAsRoot(
        """
        #!/system/bin/sh
        set +e
        CHAIN="LATTICE_OUT"
        STAGE="LATTICE_STAGE"

        remove_chain() {
          T="${'$'}1"
          C="${'$'}2"
          while "${'$'}T" -t filter -D OUTPUT -j "${'$'}C" >/dev/null 2>&1; do :; done
          "${'$'}T" -t filter -F "${'$'}C" >/dev/null 2>&1 || true
          "${'$'}T" -t filter -X "${'$'}C" >/dev/null 2>&1 || true
        }

        for T in "$(command -v iptables 2>/dev/null)" "$(command -v ip6tables 2>/dev/null)"; do
          [ -n "${'$'}T" ] || continue
          remove_chain "${'$'}T" "${'$'}STAGE"
          remove_chain "${'$'}T" "${'$'}CHAIN"
        done
        exit 0
        """.trimIndent()
    )

    fun checkRoot(): Result = runAsRoot("id")

    /**
     * Reads Netfilter packet counters for Lattice DROP rules. The returned
     * counts are traffic attempts, not evidence of another app's dependency.
     */
    @Synchronized
    fun readBlockedPackets(): Pair<Result, Map<Int, Long>> {
        val result = runAsRoot(
            """
            V4="$(command -v iptables-save 2>/dev/null || true)"
            V6="$(command -v ip6tables-save 2>/dev/null || true)"
            [ -n "${'$'}V4" ] && "${'$'}V4" -c -t filter 2>/dev/null | grep LATTICE_STAGE || true
            [ -n "${'$'}V6" ] && "${'$'}V6" -c -t filter 2>/dev/null | grep LATTICE_STAGE || true
            """.trimIndent()
        )
        if (!result.success) return result to emptyMap()

        val regex = Regex("""\[(\d+):\d+\]\s+-A LATTICE_STAGE.*?--uid-owner\s+(\d+)(?![\d-])""")
        val counts = mutableMapOf<Int, Long>()
        result.output.lineSequence().forEach { line ->
            val match = regex.find(line) ?: return@forEach
            val uid = match.groupValues[2].toIntOrNull() ?: return@forEach
            val packets = match.groupValues[1].toLongOrNull() ?: return@forEach
            counts[uid] = (counts[uid] ?: 0L) + packets
        }
        return result to counts
    }

    private data class InterfaceMap(val wifi: Set<String>, val mobile: Set<String>)

    private fun discoverNetworkInterfaces(context: Context): InterfaceMap {
        val wifi = sortedSetOf<String>()
        val mobile = sortedSetOf<String>()
        val manager = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            ?: return InterfaceMap(wifi, mobile)

        runCatching {
            manager.allNetworks.forEach { network ->
                val capabilities = manager.getNetworkCapabilities(network) ?: return@forEach
                val interfaceName = manager.getLinkProperties(network)?.interfaceName
                    ?.takeIf { it.matches(Regex("^[A-Za-z0-9_.-]{1,15}$")) }
                    ?: return@forEach
                when {
                    capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> wifi += interfaceName
                    capabilities.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> mobile += interfaceName
                }
            }
        }
        return InterfaceMap(wifi, mobile)
    }

    private fun buildApplyScript(
        wifiUids: String,
        mobileUids: String,
        wifiGlobal: Boolean,
        mobileGlobal: Boolean,
        wifiExceptionUids: String,
        mobileExceptionUids: String,
        wifiInterfaces: String,
        mobileInterfaces: String,
        needsWifi: Boolean,
        needsMobile: Boolean
    ): String {
        val wifiFlag = if (needsWifi) "1" else "0"
        val mobileFlag = if (needsMobile) "1" else "0"

        return """
            #!/system/bin/sh
            set -eu
            CHAIN="LATTICE_OUT"
            STAGE="LATTICE_STAGE"

            IPT="$(command -v iptables 2>/dev/null || true)"
            IP6T="$(command -v ip6tables 2>/dev/null || true)"
            [ -n "${'$'}IPT" ] || { echo "iptables is unavailable"; exit 20; }
            [ -n "${'$'}IP6T" ] || { echo "ip6tables is unavailable; IPv6 would bypass filtering"; exit 21; }

            WIFI_FLAG="$wifiFlag"
            MOBILE_FLAG="$mobileFlag"
            WIFI_GLOBAL="$wifiGlobal"
            MOBILE_GLOBAL="$mobileGlobal"
            WIFI_UIDS="$wifiUids"
            MOBILE_UIDS="$mobileUids"
            WIFI_EXCEPTIONS="$wifiExceptionUids"
            MOBILE_EXCEPTIONS="$mobileExceptionUids"
            WIFI_INTERFACES="$wifiInterfaces"
            MOBILE_INTERFACES="$mobileInterfaces"

            is_wifi_interface() {
              IFACE_NAME="${'$'}1"
              case "${'$'}IFACE_NAME" in wlan*|swlan*) return 0 ;; esac
              for EXPECTED in ${'
                [ "${'$'}IFACE_NAME" = "${'$'}EXPECTED" ] && return 0
              done
              return 1
            }

            is_mobile_interface() {
              IFACE_NAME="${'$'}1"
              case "${'$'}IFACE_NAME" in
                rmnet*|v4-rmnet*|v6-rmnet*|r_rmnet*|ccmni*|wwan*|pdp*|ccinet*) return 0 ;;
              esac
              for EXPECTED in ${'
                [ "${'$'}IFACE_NAME" = "${'$'}EXPECTED" ] && return 0
              done
              return 1
            }

            cleanup_stage() {
              T="${'$'}1"
              while "${'$'}T" -t filter -D OUTPUT -j "${'$'}STAGE" >/dev/null 2>&1; do :; done
              "${'$'}T" -t filter -F "${'$'}STAGE" >/dev/null 2>&1 || true
              "${'$'}T" -t filter -X "${'$'}STAGE" >/dev/null 2>&1 || true
            }

            cleanup_all() {
              T="${'$'}1"
              for C in "${'$'}STAGE" "${'$'}CHAIN"; do
                while "${'$'}T" -t filter -D OUTPUT -j "${'$'}C" >/dev/null 2>&1; do :; done
                "${'$'}T" -t filter -F "${'$'}C" >/dev/null 2>&1 || true
                "${'$'}T" -t filter -X "${'$'}C" >/dev/null 2>&1 || true
              done
            }

            prepare_stage() {
              T="${'$'}1"
              cleanup_stage "${'$'}T"
              "${'$'}T" -t filter -N "${'$'}STAGE" || {
                echo "Cannot create the temporary Lattice chain"
                return 1
              }

              WIFI_COUNT=0
              MOBILE_COUNT=0

              for IFACE_PATH in /sys/class/net/*; do
                [ -e "${'$'}IFACE_PATH" ] || continue
                IFACE="${'$'}{IFACE_PATH##*/}"

                if is_wifi_interface "${'$'}IFACE"; then
                  WIFI_COUNT=$((WIFI_COUNT + 1))
                  if [ "${'$'}WIFI_FLAG" = "1" ]; then
                    if [ "${'$'}WIFI_GLOBAL" = "true" ]; then
                      for UID in ${'$'}WIFI_EXCEPTIONS; do
                        "${'$'}T" -t filter -A "${'$'}STAGE" -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j RETURN || return 1
                      done
                      "${'$'}T" -t filter -A "${'$'}STAGE" -o "${'$'}IFACE" -m owner --uid-owner 10000-2147483647 -j DROP || return 1
                    else
                      for UID in ${'$'}WIFI_UIDS; do
                        "${'$'}T" -t filter -A "${'$'}STAGE" -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j DROP || return 1
                      done
                    fi
                  fi
                elif is_mobile_interface "${'$'}IFACE"; then
                  MOBILE_COUNT=$((MOBILE_COUNT + 1))
                  if [ "${'$'}MOBILE_FLAG" = "1" ]; then
                    if [ "${'$'}MOBILE_GLOBAL" = "true" ]; then
                      for UID in ${'$'}MOBILE_EXCEPTIONS; do
                        "${'$'}T" -t filter -A "${'$'}STAGE" -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j RETURN || return 1
                      done
                      "${'$'}T" -t filter -A "${'$'}STAGE" -o "${'$'}IFACE" -m owner --uid-owner 10000-2147483647 -j DROP || return 1
                    else
                      for UID in ${'$'}MOBILE_UIDS; do
                        "${'$'}T" -t filter -A "${'$'}STAGE" -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j DROP || return 1
                      done
                    fi
                  fi
                fi
              done

              if [ "${'$'}WIFI_FLAG" = "1" ] && [ "${'$'}WIFI_COUNT" -eq 0 ]; then
                echo "No supported Wi-Fi interface found under /sys/class/net"
                return 1
              fi
              if [ "${'$'}MOBILE_FLAG" = "1" ] && [ "${'$'}MOBILE_COUNT" -eq 0 ]; then
                echo "No supported cellular interface found under /sys/class/net"
                return 1
              fi
            }

            promote_stage() {
              T="${'$'}1"
              # OUTPUT already jumps to LATTICE_STAGE. Keep that name stable;
              # renaming it would leave OUTPUT targeting a missing chain.
              while "${'$'}T" -t filter -D OUTPUT -j "${'$'}CHAIN" >/dev/null 2>&1; do :; done
              "${'$'}T" -t filter -F "${'$'}CHAIN" >/dev/null 2>&1 || true
              "${'$'}T" -t filter -X "${'$'}CHAIN" >/dev/null 2>&1 || true
            }

            echo "Detected Wi-Fi interfaces: ${'

            if ! prepare_stage "${'$'}IPT"; then
              cleanup_stage "${'$'}IPT"
              cleanup_stage "${'$'}IP6T"
              echo "Could not prepare IPv4 firewall rules"
              exit 24
            fi
            if ! prepare_stage "${'$'}IP6T"; then
              cleanup_stage "${'$'}IPT"
              cleanup_stage "${'$'}IP6T"
              echo "Could not prepare IPv6 firewall rules"
              exit 25
            fi

            if ! "${'$'}IPT" -t filter -I OUTPUT 1 -j "${'$'}STAGE"; then
              cleanup_stage "${'$'}IPT"
              cleanup_stage "${'$'}IP6T"
              echo "Could not activate IPv4 rules"
              exit 26
            fi
            if ! "${'$'}IP6T" -t filter -I OUTPUT 1 -j "${'$'}STAGE"; then
              cleanup_all "${'$'}IPT"
              cleanup_all "${'$'}IP6T"
              echo "Could not activate IPv6 rules"
              exit 27
            fi

            if ! promote_stage "${'$'}IPT"; then
              cleanup_all "${'$'}IPT"
              cleanup_all "${'$'}IP6T"
              echo "Could not switch IPv4 rules into place"
              exit 28
            fi
            if ! promote_stage "${'$'}IP6T"; then
              cleanup_all "${'$'}IPT"
              cleanup_all "${'$'}IP6T"
              echo "Could not switch IPv6 rules into place"
              exit 29
            fi

            echo "Rules applied. Wi-Fi global: ${'$'}WIFI_GLOBAL; mobile global: ${'$'}MOBILE_GLOBAL; Wi-Fi UIDs: ${'$'}WIFI_UIDS; mobile UIDs: ${'$'}MOBILE_UIDS"
        """.trimIndent()
    }

    private fun runAsRoot(script: String): Result = try {
        val process = ProcessBuilder("su", "-c", script)
            .redirectErrorStream(true)
            .start()

        val output = CompletableFuture.supplyAsync {
            process.inputStream.bufferedReader().use { it.readText() }.trim()
        }

        if (!process.waitFor(35, TimeUnit.SECONDS)) {
            process.destroyForcibly()
            process.waitFor(2, TimeUnit.SECONDS)
            return Result(false, "Root command timed out.")
        }

        val log = runCatching { output.get(3, TimeUnit.SECONDS) }.getOrDefault("")
        val success = process.exitValue() == 0
        val message = if (success) {
            "Root command completed."
        } else {
            log.lineSequence().lastOrNull { it.isNotBlank() } ?: "Root command failed."
        }
        Result(success, message, log)
    } catch (error: Exception) {
        Result(false, error.message ?: "Could not start root shell.")
    }
}
}WIFI_INTERFACES; do
                [ "${'$'}IFACE_NAME" = "${'$'}EXPECTED" ] && return 0
              done
              return 1
            }

            is_mobile_interface() {
              IFACE_NAME="${'$'}1"
              case "${'$'}IFACE_NAME" in
                rmnet*|v4-rmnet*|v6-rmnet*|r_rmnet*|ccmni*|wwan*|pdp*|ccinet*) return 0 ;;
              esac
              for EXPECTED in $MOBILE_INTERFACES; do
                [ "${'$'}IFACE_NAME" = "${'$'}EXPECTED" ] && return 0
              done
              return 1
            }

            cleanup_stage() {
              T="${'$'}1"
              while "${'$'}T" -t filter -D OUTPUT -j "${'$'}STAGE" >/dev/null 2>&1; do :; done
              "${'$'}T" -t filter -F "${'$'}STAGE" >/dev/null 2>&1 || true
              "${'$'}T" -t filter -X "${'$'}STAGE" >/dev/null 2>&1 || true
            }

            cleanup_all() {
              T="${'$'}1"
              for C in "${'$'}STAGE" "${'$'}CHAIN"; do
                while "${'$'}T" -t filter -D OUTPUT -j "${'$'}C" >/dev/null 2>&1; do :; done
                "${'$'}T" -t filter -F "${'$'}C" >/dev/null 2>&1 || true
                "${'$'}T" -t filter -X "${'$'}C" >/dev/null 2>&1 || true
              done
            }

            prepare_stage() {
              T="${'$'}1"
              cleanup_stage "${'$'}T"
              "${'$'}T" -t filter -N "${'$'}STAGE" || {
                echo "Cannot create the temporary Lattice chain"
                return 1
              }

              WIFI_COUNT=0
              MOBILE_COUNT=0

              for IFACE_PATH in /sys/class/net/*; do
                [ -e "${'$'}IFACE_PATH" ] || continue
                IFACE="${'$'}{IFACE_PATH##*/}"

                if is_wifi_interface "${'$'}IFACE"; then
                  WIFI_COUNT=$((WIFI_COUNT + 1))
                  if [ "${'$'}WIFI_FLAG" = "1" ]; then
                    if [ "${'$'}WIFI_GLOBAL" = "true" ]; then
                      for UID in ${'$'}WIFI_EXCEPTIONS; do
                        "${'$'}T" -t filter -A "${'$'}STAGE" -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j RETURN || return 1
                      done
                      "${'$'}T" -t filter -A "${'$'}STAGE" -o "${'$'}IFACE" -m owner --uid-owner 10000-2147483647 -j DROP || return 1
                    else
                      for UID in ${'$'}WIFI_UIDS; do
                        "${'$'}T" -t filter -A "${'$'}STAGE" -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j DROP || return 1
                      done
                    fi
                  fi
                elif is_mobile_interface "${'$'}IFACE"; then
                  MOBILE_COUNT=$((MOBILE_COUNT + 1))
                  if [ "${'$'}MOBILE_FLAG" = "1" ]; then
                    if [ "${'$'}MOBILE_GLOBAL" = "true" ]; then
                      for UID in ${'$'}MOBILE_EXCEPTIONS; do
                        "${'$'}T" -t filter -A "${'$'}STAGE" -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j RETURN || return 1
                      done
                      "${'$'}T" -t filter -A "${'$'}STAGE" -o "${'$'}IFACE" -m owner --uid-owner 10000-2147483647 -j DROP || return 1
                    else
                      for UID in ${'$'}MOBILE_UIDS; do
                        "${'$'}T" -t filter -A "${'$'}STAGE" -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j DROP || return 1
                      done
                    fi
                  fi
                fi
              done

              if [ "${'$'}WIFI_FLAG" = "1" ] && [ "${'$'}WIFI_COUNT" -eq 0 ]; then
                echo "No supported Wi-Fi interface found under /sys/class/net"
                return 1
              fi
              if [ "${'$'}MOBILE_FLAG" = "1" ] && [ "${'$'}MOBILE_COUNT" -eq 0 ]; then
                echo "No supported cellular interface found under /sys/class/net"
                return 1
              fi
            }

            promote_stage() {
              T="${'$'}1"
              # OUTPUT already jumps to LATTICE_STAGE. Keep that name stable;
              # renaming it would leave OUTPUT targeting a missing chain.
              while "${'$'}T" -t filter -D OUTPUT -j "${'$'}CHAIN" >/dev/null 2>&1; do :; done
              "${'$'}T" -t filter -F "${'$'}CHAIN" >/dev/null 2>&1 || true
              "${'$'}T" -t filter -X "${'$'}CHAIN" >/dev/null 2>&1 || true
            }

            echo "Detected Wi-Fi interfaces: $WIFI_INTERFACES; mobile interfaces: $MOBILE_INTERFACES"

            if ! prepare_stage "${'$'}IPT"; then
              cleanup_stage "${'$'}IPT"
              cleanup_stage "${'$'}IP6T"
              echo "Could not prepare IPv4 firewall rules"
              exit 24
            fi
            if ! prepare_stage "${'$'}IP6T"; then
              cleanup_stage "${'$'}IPT"
              cleanup_stage "${'$'}IP6T"
              echo "Could not prepare IPv6 firewall rules"
              exit 25
            fi

            if ! "${'$'}IPT" -t filter -I OUTPUT 1 -j "${'$'}STAGE"; then
              cleanup_stage "${'$'}IPT"
              cleanup_stage "${'$'}IP6T"
              echo "Could not activate IPv4 rules"
              exit 26
            fi
            if ! "${'$'}IP6T" -t filter -I OUTPUT 1 -j "${'$'}STAGE"; then
              cleanup_all "${'$'}IPT"
              cleanup_all "${'$'}IP6T"
              echo "Could not activate IPv6 rules"
              exit 27
            fi

            if ! promote_stage "${'$'}IPT"; then
              cleanup_all "${'$'}IPT"
              cleanup_all "${'$'}IP6T"
              echo "Could not switch IPv4 rules into place"
              exit 28
            fi
            if ! promote_stage "${'$'}IP6T"; then
              cleanup_all "${'$'}IPT"
              cleanup_all "${'$'}IP6T"
              echo "Could not switch IPv6 rules into place"
              exit 29
            fi

            echo "Rules applied. Wi-Fi global: ${'$'}WIFI_GLOBAL; mobile global: ${'$'}MOBILE_GLOBAL; Wi-Fi UIDs: ${'$'}WIFI_UIDS; mobile UIDs: ${'$'}MOBILE_UIDS"
        """.trimIndent()
    }

    private fun runAsRoot(script: String): Result = try {
        val process = ProcessBuilder("su", "-c", script)
            .redirectErrorStream(true)
            .start()

        val output = CompletableFuture.supplyAsync {
            process.inputStream.bufferedReader().use { it.readText() }.trim()
        }

        if (!process.waitFor(35, TimeUnit.SECONDS)) {
            process.destroyForcibly()
            process.waitFor(2, TimeUnit.SECONDS)
            return Result(false, "Root command timed out.")
        }

        val log = runCatching { output.get(3, TimeUnit.SECONDS) }.getOrDefault("")
        val success = process.exitValue() == 0
        val message = if (success) {
            "Root command completed."
        } else {
            log.lineSequence().lastOrNull { it.isNotBlank() } ?: "Root command failed."
        }
        Result(success, message, log)
    } catch (error: Exception) {
        Result(false, error.message ?: "Could not start root shell.")
    }
}
}MOBILE_INTERFACES; do
                [ "${'$'}IFACE_NAME" = "${'$'}EXPECTED" ] && return 0
              done
              return 1
            }

            cleanup_stage() {
              T="${'$'}1"
              while "${'$'}T" -t filter -D OUTPUT -j "${'$'}STAGE" >/dev/null 2>&1; do :; done
              "${'$'}T" -t filter -F "${'$'}STAGE" >/dev/null 2>&1 || true
              "${'$'}T" -t filter -X "${'$'}STAGE" >/dev/null 2>&1 || true
            }

            cleanup_all() {
              T="${'$'}1"
              for C in "${'$'}STAGE" "${'$'}CHAIN"; do
                while "${'$'}T" -t filter -D OUTPUT -j "${'$'}C" >/dev/null 2>&1; do :; done
                "${'$'}T" -t filter -F "${'$'}C" >/dev/null 2>&1 || true
                "${'$'}T" -t filter -X "${'$'}C" >/dev/null 2>&1 || true
              done
            }

            prepare_stage() {
              T="${'$'}1"
              cleanup_stage "${'$'}T"
              "${'$'}T" -t filter -N "${'$'}STAGE" || {
                echo "Cannot create the temporary Lattice chain"
                return 1
              }

              WIFI_COUNT=0
              MOBILE_COUNT=0

              for IFACE_PATH in /sys/class/net/*; do
                [ -e "${'$'}IFACE_PATH" ] || continue
                IFACE="${'$'}{IFACE_PATH##*/}"

                if is_wifi_interface "${'$'}IFACE"; then
                  WIFI_COUNT=$((WIFI_COUNT + 1))
                  if [ "${'$'}WIFI_FLAG" = "1" ]; then
                    if [ "${'$'}WIFI_GLOBAL" = "true" ]; then
                      for UID in ${'$'}WIFI_EXCEPTIONS; do
                        "${'$'}T" -t filter -A "${'$'}STAGE" -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j RETURN || return 1
                      done
                      "${'$'}T" -t filter -A "${'$'}STAGE" -o "${'$'}IFACE" -m owner --uid-owner 10000-2147483647 -j DROP || return 1
                    else
                      for UID in ${'$'}WIFI_UIDS; do
                        "${'$'}T" -t filter -A "${'$'}STAGE" -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j DROP || return 1
                      done
                    fi
                  fi
                elif is_mobile_interface "${'$'}IFACE"; then
                  MOBILE_COUNT=$((MOBILE_COUNT + 1))
                  if [ "${'$'}MOBILE_FLAG" = "1" ]; then
                    if [ "${'$'}MOBILE_GLOBAL" = "true" ]; then
                      for UID in ${'$'}MOBILE_EXCEPTIONS; do
                        "${'$'}T" -t filter -A "${'$'}STAGE" -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j RETURN || return 1
                      done
                      "${'$'}T" -t filter -A "${'$'}STAGE" -o "${'$'}IFACE" -m owner --uid-owner 10000-2147483647 -j DROP || return 1
                    else
                      for UID in ${'$'}MOBILE_UIDS; do
                        "${'$'}T" -t filter -A "${'$'}STAGE" -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j DROP || return 1
                      done
                    fi
                  fi
                fi
              done

              if [ "${'$'}WIFI_FLAG" = "1" ] && [ "${'$'}WIFI_COUNT" -eq 0 ]; then
                echo "No supported Wi-Fi interface found under /sys/class/net"
                return 1
              fi
              if [ "${'$'}MOBILE_FLAG" = "1" ] && [ "${'$'}MOBILE_COUNT" -eq 0 ]; then
                echo "No supported cellular interface found under /sys/class/net"
                return 1
              fi
            }

            promote_stage() {
              T="${'$'}1"
              # OUTPUT already jumps to LATTICE_STAGE. Keep that name stable;
              # renaming it would leave OUTPUT targeting a missing chain.
              while "${'$'}T" -t filter -D OUTPUT -j "${'$'}CHAIN" >/dev/null 2>&1; do :; done
              "${'$'}T" -t filter -F "${'$'}CHAIN" >/dev/null 2>&1 || true
              "${'$'}T" -t filter -X "${'$'}CHAIN" >/dev/null 2>&1 || true
            }

            echo "Detected Wi-Fi interfaces: $WIFI_INTERFACES; mobile interfaces: $MOBILE_INTERFACES"

            if ! prepare_stage "${'$'}IPT"; then
              cleanup_stage "${'$'}IPT"
              cleanup_stage "${'$'}IP6T"
              echo "Could not prepare IPv4 firewall rules"
              exit 24
            fi
            if ! prepare_stage "${'$'}IP6T"; then
              cleanup_stage "${'$'}IPT"
              cleanup_stage "${'$'}IP6T"
              echo "Could not prepare IPv6 firewall rules"
              exit 25
            fi

            if ! "${'$'}IPT" -t filter -I OUTPUT 1 -j "${'$'}STAGE"; then
              cleanup_stage "${'$'}IPT"
              cleanup_stage "${'$'}IP6T"
              echo "Could not activate IPv4 rules"
              exit 26
            fi
            if ! "${'$'}IP6T" -t filter -I OUTPUT 1 -j "${'$'}STAGE"; then
              cleanup_all "${'$'}IPT"
              cleanup_all "${'$'}IP6T"
              echo "Could not activate IPv6 rules"
              exit 27
            fi

            if ! promote_stage "${'$'}IPT"; then
              cleanup_all "${'$'}IPT"
              cleanup_all "${'$'}IP6T"
              echo "Could not switch IPv4 rules into place"
              exit 28
            fi
            if ! promote_stage "${'$'}IP6T"; then
              cleanup_all "${'$'}IPT"
              cleanup_all "${'$'}IP6T"
              echo "Could not switch IPv6 rules into place"
              exit 29
            fi

            echo "Rules applied. Wi-Fi global: ${'$'}WIFI_GLOBAL; mobile global: ${'$'}MOBILE_GLOBAL; Wi-Fi UIDs: ${'$'}WIFI_UIDS; mobile UIDs: ${'$'}MOBILE_UIDS"
        """.trimIndent()
    }

    private fun runAsRoot(script: String): Result = try {
        val process = ProcessBuilder("su", "-c", script)
            .redirectErrorStream(true)
            .start()

        val output = CompletableFuture.supplyAsync {
            process.inputStream.bufferedReader().use { it.readText() }.trim()
        }

        if (!process.waitFor(35, TimeUnit.SECONDS)) {
            process.destroyForcibly()
            process.waitFor(2, TimeUnit.SECONDS)
            return Result(false, "Root command timed out.")
        }

        val log = runCatching { output.get(3, TimeUnit.SECONDS) }.getOrDefault("")
        val success = process.exitValue() == 0
        val message = if (success) {
            "Root command completed."
        } else {
            log.lineSequence().lastOrNull { it.isNotBlank() } ?: "Root command failed."
        }
        Result(success, message, log)
    } catch (error: Exception) {
        Result(false, error.message ?: "Could not start root shell.")
    }
}
}WIFI_INTERFACES; do
                [ "${'$'}IFACE_NAME" = "${'$'}EXPECTED" ] && return 0
              done
              return 1
            }

            is_mobile_interface() {
              IFACE_NAME="${'$'}1"
              case "${'$'}IFACE_NAME" in
                rmnet*|v4-rmnet*|v6-rmnet*|r_rmnet*|ccmni*|wwan*|pdp*|ccinet*) return 0 ;;
              esac
              for EXPECTED in $MOBILE_INTERFACES; do
                [ "${'$'}IFACE_NAME" = "${'$'}EXPECTED" ] && return 0
              done
              return 1
            }

            cleanup_stage() {
              T="${'$'}1"
              while "${'$'}T" -t filter -D OUTPUT -j "${'$'}STAGE" >/dev/null 2>&1; do :; done
              "${'$'}T" -t filter -F "${'$'}STAGE" >/dev/null 2>&1 || true
              "${'$'}T" -t filter -X "${'$'}STAGE" >/dev/null 2>&1 || true
            }

            cleanup_all() {
              T="${'$'}1"
              for C in "${'$'}STAGE" "${'$'}CHAIN"; do
                while "${'$'}T" -t filter -D OUTPUT -j "${'$'}C" >/dev/null 2>&1; do :; done
                "${'$'}T" -t filter -F "${'$'}C" >/dev/null 2>&1 || true
                "${'$'}T" -t filter -X "${'$'}C" >/dev/null 2>&1 || true
              done
            }

            prepare_stage() {
              T="${'$'}1"
              cleanup_stage "${'$'}T"
              "${'$'}T" -t filter -N "${'$'}STAGE" || {
                echo "Cannot create the temporary Lattice chain"
                return 1
              }

              WIFI_COUNT=0
              MOBILE_COUNT=0

              for IFACE_PATH in /sys/class/net/*; do
                [ -e "${'$'}IFACE_PATH" ] || continue
                IFACE="${'$'}{IFACE_PATH##*/}"

                if is_wifi_interface "${'$'}IFACE"; then
                  WIFI_COUNT=$((WIFI_COUNT + 1))
                  if [ "${'$'}WIFI_FLAG" = "1" ]; then
                    if [ "${'$'}WIFI_GLOBAL" = "true" ]; then
                      for UID in ${'$'}WIFI_EXCEPTIONS; do
                        "${'$'}T" -t filter -A "${'$'}STAGE" -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j RETURN || return 1
                      done
                      "${'$'}T" -t filter -A "${'$'}STAGE" -o "${'$'}IFACE" -m owner --uid-owner 10000-2147483647 -j DROP || return 1
                    else
                      for UID in ${'$'}WIFI_UIDS; do
                        "${'$'}T" -t filter -A "${'$'}STAGE" -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j DROP || return 1
                      done
                    fi
                  fi
                elif is_mobile_interface "${'$'}IFACE"; then
                  MOBILE_COUNT=$((MOBILE_COUNT + 1))
                  if [ "${'$'}MOBILE_FLAG" = "1" ]; then
                    if [ "${'$'}MOBILE_GLOBAL" = "true" ]; then
                      for UID in ${'$'}MOBILE_EXCEPTIONS; do
                        "${'$'}T" -t filter -A "${'$'}STAGE" -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j RETURN || return 1
                      done
                      "${'$'}T" -t filter -A "${'$'}STAGE" -o "${'$'}IFACE" -m owner --uid-owner 10000-2147483647 -j DROP || return 1
                    else
                      for UID in ${'$'}MOBILE_UIDS; do
                        "${'$'}T" -t filter -A "${'$'}STAGE" -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j DROP || return 1
                      done
                    fi
                  fi
                fi
              done

              if [ "${'$'}WIFI_FLAG" = "1" ] && [ "${'$'}WIFI_COUNT" -eq 0 ]; then
                echo "No supported Wi-Fi interface found under /sys/class/net"
                return 1
              fi
              if [ "${'$'}MOBILE_FLAG" = "1" ] && [ "${'$'}MOBILE_COUNT" -eq 0 ]; then
                echo "No supported cellular interface found under /sys/class/net"
                return 1
              fi
            }

            promote_stage() {
              T="${'$'}1"
              # OUTPUT already jumps to LATTICE_STAGE. Keep that name stable;
              # renaming it would leave OUTPUT targeting a missing chain.
              while "${'$'}T" -t filter -D OUTPUT -j "${'$'}CHAIN" >/dev/null 2>&1; do :; done
              "${'$'}T" -t filter -F "${'$'}CHAIN" >/dev/null 2>&1 || true
              "${'$'}T" -t filter -X "${'$'}CHAIN" >/dev/null 2>&1 || true
            }

            echo "Detected Wi-Fi interfaces: $WIFI_INTERFACES; mobile interfaces: $MOBILE_INTERFACES"

            if ! prepare_stage "${'$'}IPT"; then
              cleanup_stage "${'$'}IPT"
              cleanup_stage "${'$'}IP6T"
              echo "Could not prepare IPv4 firewall rules"
              exit 24
            fi
            if ! prepare_stage "${'$'}IP6T"; then
              cleanup_stage "${'$'}IPT"
              cleanup_stage "${'$'}IP6T"
              echo "Could not prepare IPv6 firewall rules"
              exit 25
            fi

            if ! "${'$'}IPT" -t filter -I OUTPUT 1 -j "${'$'}STAGE"; then
              cleanup_stage "${'$'}IPT"
              cleanup_stage "${'$'}IP6T"
              echo "Could not activate IPv4 rules"
              exit 26
            fi
            if ! "${'$'}IP6T" -t filter -I OUTPUT 1 -j "${'$'}STAGE"; then
              cleanup_all "${'$'}IPT"
              cleanup_all "${'$'}IP6T"
              echo "Could not activate IPv6 rules"
              exit 27
            fi

            if ! promote_stage "${'$'}IPT"; then
              cleanup_all "${'$'}IPT"
              cleanup_all "${'$'}IP6T"
              echo "Could not switch IPv4 rules into place"
              exit 28
            fi
            if ! promote_stage "${'$'}IP6T"; then
              cleanup_all "${'$'}IPT"
              cleanup_all "${'$'}IP6T"
              echo "Could not switch IPv6 rules into place"
              exit 29
            fi

            echo "Rules applied. Wi-Fi global: ${'$'}WIFI_GLOBAL; mobile global: ${'$'}MOBILE_GLOBAL; Wi-Fi UIDs: ${'$'}WIFI_UIDS; mobile UIDs: ${'$'}MOBILE_UIDS"
        """.trimIndent()
    }

    private fun runAsRoot(script: String): Result = try {
        val process = ProcessBuilder("su", "-c", script)
            .redirectErrorStream(true)
            .start()

        val output = CompletableFuture.supplyAsync {
            process.inputStream.bufferedReader().use { it.readText() }.trim()
        }

        if (!process.waitFor(35, TimeUnit.SECONDS)) {
            process.destroyForcibly()
            process.waitFor(2, TimeUnit.SECONDS)
            return Result(false, "Root command timed out.")
        }

        val log = runCatching { output.get(3, TimeUnit.SECONDS) }.getOrDefault("")
        val success = process.exitValue() == 0
        val message = if (success) {
            "Root command completed."
        } else {
            log.lineSequence().lastOrNull { it.isNotBlank() } ?: "Root command failed."
        }
        Result(success, message, log)
    } catch (error: Exception) {
        Result(false, error.message ?: "Could not start root shell.")
    }
}
}WIFI_INTERFACES; mobile interfaces: ${'

            if ! prepare_stage "${'$'}IPT"; then
              cleanup_stage "${'$'}IPT"
              cleanup_stage "${'$'}IP6T"
              echo "Could not prepare IPv4 firewall rules"
              exit 24
            fi
            if ! prepare_stage "${'$'}IP6T"; then
              cleanup_stage "${'$'}IPT"
              cleanup_stage "${'$'}IP6T"
              echo "Could not prepare IPv6 firewall rules"
              exit 25
            fi

            if ! "${'$'}IPT" -t filter -I OUTPUT 1 -j "${'$'}STAGE"; then
              cleanup_stage "${'$'}IPT"
              cleanup_stage "${'$'}IP6T"
              echo "Could not activate IPv4 rules"
              exit 26
            fi
            if ! "${'$'}IP6T" -t filter -I OUTPUT 1 -j "${'$'}STAGE"; then
              cleanup_all "${'$'}IPT"
              cleanup_all "${'$'}IP6T"
              echo "Could not activate IPv6 rules"
              exit 27
            fi

            if ! promote_stage "${'$'}IPT"; then
              cleanup_all "${'$'}IPT"
              cleanup_all "${'$'}IP6T"
              echo "Could not switch IPv4 rules into place"
              exit 28
            fi
            if ! promote_stage "${'$'}IP6T"; then
              cleanup_all "${'$'}IPT"
              cleanup_all "${'$'}IP6T"
              echo "Could not switch IPv6 rules into place"
              exit 29
            fi

            echo "Rules applied. Wi-Fi global: ${'$'}WIFI_GLOBAL; mobile global: ${'$'}MOBILE_GLOBAL; Wi-Fi UIDs: ${'$'}WIFI_UIDS; mobile UIDs: ${'$'}MOBILE_UIDS"
        """.trimIndent()
    }

    private fun runAsRoot(script: String): Result = try {
        val process = ProcessBuilder("su", "-c", script)
            .redirectErrorStream(true)
            .start()

        val output = CompletableFuture.supplyAsync {
            process.inputStream.bufferedReader().use { it.readText() }.trim()
        }

        if (!process.waitFor(35, TimeUnit.SECONDS)) {
            process.destroyForcibly()
            process.waitFor(2, TimeUnit.SECONDS)
            return Result(false, "Root command timed out.")
        }

        val log = runCatching { output.get(3, TimeUnit.SECONDS) }.getOrDefault("")
        val success = process.exitValue() == 0
        val message = if (success) {
            "Root command completed."
        } else {
            log.lineSequence().lastOrNull { it.isNotBlank() } ?: "Root command failed."
        }
        Result(success, message, log)
    } catch (error: Exception) {
        Result(false, error.message ?: "Could not start root shell.")
    }
}
}WIFI_INTERFACES; do
                [ "${'$'}IFACE_NAME" = "${'$'}EXPECTED" ] && return 0
              done
              return 1
            }

            is_mobile_interface() {
              IFACE_NAME="${'$'}1"
              case "${'$'}IFACE_NAME" in
                rmnet*|v4-rmnet*|v6-rmnet*|r_rmnet*|ccmni*|wwan*|pdp*|ccinet*) return 0 ;;
              esac
              for EXPECTED in $MOBILE_INTERFACES; do
                [ "${'$'}IFACE_NAME" = "${'$'}EXPECTED" ] && return 0
              done
              return 1
            }

            cleanup_stage() {
              T="${'$'}1"
              while "${'$'}T" -t filter -D OUTPUT -j "${'$'}STAGE" >/dev/null 2>&1; do :; done
              "${'$'}T" -t filter -F "${'$'}STAGE" >/dev/null 2>&1 || true
              "${'$'}T" -t filter -X "${'$'}STAGE" >/dev/null 2>&1 || true
            }

            cleanup_all() {
              T="${'$'}1"
              for C in "${'$'}STAGE" "${'$'}CHAIN"; do
                while "${'$'}T" -t filter -D OUTPUT -j "${'$'}C" >/dev/null 2>&1; do :; done
                "${'$'}T" -t filter -F "${'$'}C" >/dev/null 2>&1 || true
                "${'$'}T" -t filter -X "${'$'}C" >/dev/null 2>&1 || true
              done
            }

            prepare_stage() {
              T="${'$'}1"
              cleanup_stage "${'$'}T"
              "${'$'}T" -t filter -N "${'$'}STAGE" || {
                echo "Cannot create the temporary Lattice chain"
                return 1
              }

              WIFI_COUNT=0
              MOBILE_COUNT=0

              for IFACE_PATH in /sys/class/net/*; do
                [ -e "${'$'}IFACE_PATH" ] || continue
                IFACE="${'$'}{IFACE_PATH##*/}"

                if is_wifi_interface "${'$'}IFACE"; then
                  WIFI_COUNT=$((WIFI_COUNT + 1))
                  if [ "${'$'}WIFI_FLAG" = "1" ]; then
                    if [ "${'$'}WIFI_GLOBAL" = "true" ]; then
                      for UID in ${'$'}WIFI_EXCEPTIONS; do
                        "${'$'}T" -t filter -A "${'$'}STAGE" -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j RETURN || return 1
                      done
                      "${'$'}T" -t filter -A "${'$'}STAGE" -o "${'$'}IFACE" -m owner --uid-owner 10000-2147483647 -j DROP || return 1
                    else
                      for UID in ${'$'}WIFI_UIDS; do
                        "${'$'}T" -t filter -A "${'$'}STAGE" -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j DROP || return 1
                      done
                    fi
                  fi
                elif is_mobile_interface "${'$'}IFACE"; then
                  MOBILE_COUNT=$((MOBILE_COUNT + 1))
                  if [ "${'$'}MOBILE_FLAG" = "1" ]; then
                    if [ "${'$'}MOBILE_GLOBAL" = "true" ]; then
                      for UID in ${'$'}MOBILE_EXCEPTIONS; do
                        "${'$'}T" -t filter -A "${'$'}STAGE" -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j RETURN || return 1
                      done
                      "${'$'}T" -t filter -A "${'$'}STAGE" -o "${'$'}IFACE" -m owner --uid-owner 10000-2147483647 -j DROP || return 1
                    else
                      for UID in ${'$'}MOBILE_UIDS; do
                        "${'$'}T" -t filter -A "${'$'}STAGE" -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j DROP || return 1
                      done
                    fi
                  fi
                fi
              done

              if [ "${'$'}WIFI_FLAG" = "1" ] && [ "${'$'}WIFI_COUNT" -eq 0 ]; then
                echo "No supported Wi-Fi interface found under /sys/class/net"
                return 1
              fi
              if [ "${'$'}MOBILE_FLAG" = "1" ] && [ "${'$'}MOBILE_COUNT" -eq 0 ]; then
                echo "No supported cellular interface found under /sys/class/net"
                return 1
              fi
            }

            promote_stage() {
              T="${'$'}1"
              # OUTPUT already jumps to LATTICE_STAGE. Keep that name stable;
              # renaming it would leave OUTPUT targeting a missing chain.
              while "${'$'}T" -t filter -D OUTPUT -j "${'$'}CHAIN" >/dev/null 2>&1; do :; done
              "${'$'}T" -t filter -F "${'$'}CHAIN" >/dev/null 2>&1 || true
              "${'$'}T" -t filter -X "${'$'}CHAIN" >/dev/null 2>&1 || true
            }

            echo "Detected Wi-Fi interfaces: $WIFI_INTERFACES; mobile interfaces: $MOBILE_INTERFACES"

            if ! prepare_stage "${'$'}IPT"; then
              cleanup_stage "${'$'}IPT"
              cleanup_stage "${'$'}IP6T"
              echo "Could not prepare IPv4 firewall rules"
              exit 24
            fi
            if ! prepare_stage "${'$'}IP6T"; then
              cleanup_stage "${'$'}IPT"
              cleanup_stage "${'$'}IP6T"
              echo "Could not prepare IPv6 firewall rules"
              exit 25
            fi

            if ! "${'$'}IPT" -t filter -I OUTPUT 1 -j "${'$'}STAGE"; then
              cleanup_stage "${'$'}IPT"
              cleanup_stage "${'$'}IP6T"
              echo "Could not activate IPv4 rules"
              exit 26
            fi
            if ! "${'$'}IP6T" -t filter -I OUTPUT 1 -j "${'$'}STAGE"; then
              cleanup_all "${'$'}IPT"
              cleanup_all "${'$'}IP6T"
              echo "Could not activate IPv6 rules"
              exit 27
            fi

            if ! promote_stage "${'$'}IPT"; then
              cleanup_all "${'$'}IPT"
              cleanup_all "${'$'}IP6T"
              echo "Could not switch IPv4 rules into place"
              exit 28
            fi
            if ! promote_stage "${'$'}IP6T"; then
              cleanup_all "${'$'}IPT"
              cleanup_all "${'$'}IP6T"
              echo "Could not switch IPv6 rules into place"
              exit 29
            fi

            echo "Rules applied. Wi-Fi global: ${'$'}WIFI_GLOBAL; mobile global: ${'$'}MOBILE_GLOBAL; Wi-Fi UIDs: ${'$'}WIFI_UIDS; mobile UIDs: ${'$'}MOBILE_UIDS"
        """.trimIndent()
    }

    private fun runAsRoot(script: String): Result = try {
        val process = ProcessBuilder("su", "-c", script)
            .redirectErrorStream(true)
            .start()

        val output = CompletableFuture.supplyAsync {
            process.inputStream.bufferedReader().use { it.readText() }.trim()
        }

        if (!process.waitFor(35, TimeUnit.SECONDS)) {
            process.destroyForcibly()
            process.waitFor(2, TimeUnit.SECONDS)
            return Result(false, "Root command timed out.")
        }

        val log = runCatching { output.get(3, TimeUnit.SECONDS) }.getOrDefault("")
        val success = process.exitValue() == 0
        val message = if (success) {
            "Root command completed."
        } else {
            log.lineSequence().lastOrNull { it.isNotBlank() } ?: "Root command failed."
        }
        Result(success, message, log)
    } catch (error: Exception) {
        Result(false, error.message ?: "Could not start root shell.")
    }
}
}MOBILE_INTERFACES; do
                [ "${'$'}IFACE_NAME" = "${'$'}EXPECTED" ] && return 0
              done
              return 1
            }

            cleanup_stage() {
              T="${'$'}1"
              while "${'$'}T" -t filter -D OUTPUT -j "${'$'}STAGE" >/dev/null 2>&1; do :; done
              "${'$'}T" -t filter -F "${'$'}STAGE" >/dev/null 2>&1 || true
              "${'$'}T" -t filter -X "${'$'}STAGE" >/dev/null 2>&1 || true
            }

            cleanup_all() {
              T="${'$'}1"
              for C in "${'$'}STAGE" "${'$'}CHAIN"; do
                while "${'$'}T" -t filter -D OUTPUT -j "${'$'}C" >/dev/null 2>&1; do :; done
                "${'$'}T" -t filter -F "${'$'}C" >/dev/null 2>&1 || true
                "${'$'}T" -t filter -X "${'$'}C" >/dev/null 2>&1 || true
              done
            }

            prepare_stage() {
              T="${'$'}1"
              cleanup_stage "${'$'}T"
              "${'$'}T" -t filter -N "${'$'}STAGE" || {
                echo "Cannot create the temporary Lattice chain"
                return 1
              }

              WIFI_COUNT=0
              MOBILE_COUNT=0

              for IFACE_PATH in /sys/class/net/*; do
                [ -e "${'$'}IFACE_PATH" ] || continue
                IFACE="${'$'}{IFACE_PATH##*/}"

                if is_wifi_interface "${'$'}IFACE"; then
                  WIFI_COUNT=$((WIFI_COUNT + 1))
                  if [ "${'$'}WIFI_FLAG" = "1" ]; then
                    if [ "${'$'}WIFI_GLOBAL" = "true" ]; then
                      for UID in ${'$'}WIFI_EXCEPTIONS; do
                        "${'$'}T" -t filter -A "${'$'}STAGE" -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j RETURN || return 1
                      done
                      "${'$'}T" -t filter -A "${'$'}STAGE" -o "${'$'}IFACE" -m owner --uid-owner 10000-2147483647 -j DROP || return 1
                    else
                      for UID in ${'$'}WIFI_UIDS; do
                        "${'$'}T" -t filter -A "${'$'}STAGE" -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j DROP || return 1
                      done
                    fi
                  fi
                elif is_mobile_interface "${'$'}IFACE"; then
                  MOBILE_COUNT=$((MOBILE_COUNT + 1))
                  if [ "${'$'}MOBILE_FLAG" = "1" ]; then
                    if [ "${'$'}MOBILE_GLOBAL" = "true" ]; then
                      for UID in ${'$'}MOBILE_EXCEPTIONS; do
                        "${'$'}T" -t filter -A "${'$'}STAGE" -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j RETURN || return 1
                      done
                      "${'$'}T" -t filter -A "${'$'}STAGE" -o "${'$'}IFACE" -m owner --uid-owner 10000-2147483647 -j DROP || return 1
                    else
                      for UID in ${'$'}MOBILE_UIDS; do
                        "${'$'}T" -t filter -A "${'$'}STAGE" -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j DROP || return 1
                      done
                    fi
                  fi
                fi
              done

              if [ "${'$'}WIFI_FLAG" = "1" ] && [ "${'$'}WIFI_COUNT" -eq 0 ]; then
                echo "No supported Wi-Fi interface found under /sys/class/net"
                return 1
              fi
              if [ "${'$'}MOBILE_FLAG" = "1" ] && [ "${'$'}MOBILE_COUNT" -eq 0 ]; then
                echo "No supported cellular interface found under /sys/class/net"
                return 1
              fi
            }

            promote_stage() {
              T="${'$'}1"
              # OUTPUT already jumps to LATTICE_STAGE. Keep that name stable;
              # renaming it would leave OUTPUT targeting a missing chain.
              while "${'$'}T" -t filter -D OUTPUT -j "${'$'}CHAIN" >/dev/null 2>&1; do :; done
              "${'$'}T" -t filter -F "${'$'}CHAIN" >/dev/null 2>&1 || true
              "${'$'}T" -t filter -X "${'$'}CHAIN" >/dev/null 2>&1 || true
            }

            echo "Detected Wi-Fi interfaces: $WIFI_INTERFACES; mobile interfaces: $MOBILE_INTERFACES"

            if ! prepare_stage "${'$'}IPT"; then
              cleanup_stage "${'$'}IPT"
              cleanup_stage "${'$'}IP6T"
              echo "Could not prepare IPv4 firewall rules"
              exit 24
            fi
            if ! prepare_stage "${'$'}IP6T"; then
              cleanup_stage "${'$'}IPT"
              cleanup_stage "${'$'}IP6T"
              echo "Could not prepare IPv6 firewall rules"
              exit 25
            fi

            if ! "${'$'}IPT" -t filter -I OUTPUT 1 -j "${'$'}STAGE"; then
              cleanup_stage "${'$'}IPT"
              cleanup_stage "${'$'}IP6T"
              echo "Could not activate IPv4 rules"
              exit 26
            fi
            if ! "${'$'}IP6T" -t filter -I OUTPUT 1 -j "${'$'}STAGE"; then
              cleanup_all "${'$'}IPT"
              cleanup_all "${'$'}IP6T"
              echo "Could not activate IPv6 rules"
              exit 27
            fi

            if ! promote_stage "${'$'}IPT"; then
              cleanup_all "${'$'}IPT"
              cleanup_all "${'$'}IP6T"
              echo "Could not switch IPv4 rules into place"
              exit 28
            fi
            if ! promote_stage "${'$'}IP6T"; then
              cleanup_all "${'$'}IPT"
              cleanup_all "${'$'}IP6T"
              echo "Could not switch IPv6 rules into place"
              exit 29
            fi

            echo "Rules applied. Wi-Fi global: ${'$'}WIFI_GLOBAL; mobile global: ${'$'}MOBILE_GLOBAL; Wi-Fi UIDs: ${'$'}WIFI_UIDS; mobile UIDs: ${'$'}MOBILE_UIDS"
        """.trimIndent()
    }

    private fun runAsRoot(script: String): Result = try {
        val process = ProcessBuilder("su", "-c", script)
            .redirectErrorStream(true)
            .start()

        val output = CompletableFuture.supplyAsync {
            process.inputStream.bufferedReader().use { it.readText() }.trim()
        }

        if (!process.waitFor(35, TimeUnit.SECONDS)) {
            process.destroyForcibly()
            process.waitFor(2, TimeUnit.SECONDS)
            return Result(false, "Root command timed out.")
        }

        val log = runCatching { output.get(3, TimeUnit.SECONDS) }.getOrDefault("")
        val success = process.exitValue() == 0
        val message = if (success) {
            "Root command completed."
        } else {
            log.lineSequence().lastOrNull { it.isNotBlank() } ?: "Root command failed."
        }
        Result(success, message, log)
    } catch (error: Exception) {
        Result(false, error.message ?: "Could not start root shell.")
    }
}
}WIFI_INTERFACES; do
                [ "${'$'}IFACE_NAME" = "${'$'}EXPECTED" ] && return 0
              done
              return 1
            }

            is_mobile_interface() {
              IFACE_NAME="${'$'}1"
              case "${'$'}IFACE_NAME" in
                rmnet*|v4-rmnet*|v6-rmnet*|r_rmnet*|ccmni*|wwan*|pdp*|ccinet*) return 0 ;;
              esac
              for EXPECTED in $MOBILE_INTERFACES; do
                [ "${'$'}IFACE_NAME" = "${'$'}EXPECTED" ] && return 0
              done
              return 1
            }

            cleanup_stage() {
              T="${'$'}1"
              while "${'$'}T" -t filter -D OUTPUT -j "${'$'}STAGE" >/dev/null 2>&1; do :; done
              "${'$'}T" -t filter -F "${'$'}STAGE" >/dev/null 2>&1 || true
              "${'$'}T" -t filter -X "${'$'}STAGE" >/dev/null 2>&1 || true
            }

            cleanup_all() {
              T="${'$'}1"
              for C in "${'$'}STAGE" "${'$'}CHAIN"; do
                while "${'$'}T" -t filter -D OUTPUT -j "${'$'}C" >/dev/null 2>&1; do :; done
                "${'$'}T" -t filter -F "${'$'}C" >/dev/null 2>&1 || true
                "${'$'}T" -t filter -X "${'$'}C" >/dev/null 2>&1 || true
              done
            }

            prepare_stage() {
              T="${'$'}1"
              cleanup_stage "${'$'}T"
              "${'$'}T" -t filter -N "${'$'}STAGE" || {
                echo "Cannot create the temporary Lattice chain"
                return 1
              }

              WIFI_COUNT=0
              MOBILE_COUNT=0

              for IFACE_PATH in /sys/class/net/*; do
                [ -e "${'$'}IFACE_PATH" ] || continue
                IFACE="${'$'}{IFACE_PATH##*/}"

                if is_wifi_interface "${'$'}IFACE"; then
                  WIFI_COUNT=$((WIFI_COUNT + 1))
                  if [ "${'$'}WIFI_FLAG" = "1" ]; then
                    if [ "${'$'}WIFI_GLOBAL" = "true" ]; then
                      for UID in ${'$'}WIFI_EXCEPTIONS; do
                        "${'$'}T" -t filter -A "${'$'}STAGE" -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j RETURN || return 1
                      done
                      "${'$'}T" -t filter -A "${'$'}STAGE" -o "${'$'}IFACE" -m owner --uid-owner 10000-2147483647 -j DROP || return 1
                    else
                      for UID in ${'$'}WIFI_UIDS; do
                        "${'$'}T" -t filter -A "${'$'}STAGE" -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j DROP || return 1
                      done
                    fi
                  fi
                elif is_mobile_interface "${'$'}IFACE"; then
                  MOBILE_COUNT=$((MOBILE_COUNT + 1))
                  if [ "${'$'}MOBILE_FLAG" = "1" ]; then
                    if [ "${'$'}MOBILE_GLOBAL" = "true" ]; then
                      for UID in ${'$'}MOBILE_EXCEPTIONS; do
                        "${'$'}T" -t filter -A "${'$'}STAGE" -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j RETURN || return 1
                      done
                      "${'$'}T" -t filter -A "${'$'}STAGE" -o "${'$'}IFACE" -m owner --uid-owner 10000-2147483647 -j DROP || return 1
                    else
                      for UID in ${'$'}MOBILE_UIDS; do
                        "${'$'}T" -t filter -A "${'$'}STAGE" -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j DROP || return 1
                      done
                    fi
                  fi
                fi
              done

              if [ "${'$'}WIFI_FLAG" = "1" ] && [ "${'$'}WIFI_COUNT" -eq 0 ]; then
                echo "No supported Wi-Fi interface found under /sys/class/net"
                return 1
              fi
              if [ "${'$'}MOBILE_FLAG" = "1" ] && [ "${'$'}MOBILE_COUNT" -eq 0 ]; then
                echo "No supported cellular interface found under /sys/class/net"
                return 1
              fi
            }

            promote_stage() {
              T="${'$'}1"
              # OUTPUT already jumps to LATTICE_STAGE. Keep that name stable;
              # renaming it would leave OUTPUT targeting a missing chain.
              while "${'$'}T" -t filter -D OUTPUT -j "${'$'}CHAIN" >/dev/null 2>&1; do :; done
              "${'$'}T" -t filter -F "${'$'}CHAIN" >/dev/null 2>&1 || true
              "${'$'}T" -t filter -X "${'$'}CHAIN" >/dev/null 2>&1 || true
            }

            echo "Detected Wi-Fi interfaces: $WIFI_INTERFACES; mobile interfaces: $MOBILE_INTERFACES"

            if ! prepare_stage "${'$'}IPT"; then
              cleanup_stage "${'$'}IPT"
              cleanup_stage "${'$'}IP6T"
              echo "Could not prepare IPv4 firewall rules"
              exit 24
            fi
            if ! prepare_stage "${'$'}IP6T"; then
              cleanup_stage "${'$'}IPT"
              cleanup_stage "${'$'}IP6T"
              echo "Could not prepare IPv6 firewall rules"
              exit 25
            fi

            if ! "${'$'}IPT" -t filter -I OUTPUT 1 -j "${'$'}STAGE"; then
              cleanup_stage "${'$'}IPT"
              cleanup_stage "${'$'}IP6T"
              echo "Could not activate IPv4 rules"
              exit 26
            fi
            if ! "${'$'}IP6T" -t filter -I OUTPUT 1 -j "${'$'}STAGE"; then
              cleanup_all "${'$'}IPT"
              cleanup_all "${'$'}IP6T"
              echo "Could not activate IPv6 rules"
              exit 27
            fi

            if ! promote_stage "${'$'}IPT"; then
              cleanup_all "${'$'}IPT"
              cleanup_all "${'$'}IP6T"
              echo "Could not switch IPv4 rules into place"
              exit 28
            fi
            if ! promote_stage "${'$'}IP6T"; then
              cleanup_all "${'$'}IPT"
              cleanup_all "${'$'}IP6T"
              echo "Could not switch IPv6 rules into place"
              exit 29
            fi

            echo "Rules applied. Wi-Fi global: ${'$'}WIFI_GLOBAL; mobile global: ${'$'}MOBILE_GLOBAL; Wi-Fi UIDs: ${'$'}WIFI_UIDS; mobile UIDs: ${'$'}MOBILE_UIDS"
        """.trimIndent()
    }

    private fun runAsRoot(script: String): Result = try {
        val process = ProcessBuilder("su", "-c", script)
            .redirectErrorStream(true)
            .start()

        val output = CompletableFuture.supplyAsync {
            process.inputStream.bufferedReader().use { it.readText() }.trim()
        }

        if (!process.waitFor(35, TimeUnit.SECONDS)) {
            process.destroyForcibly()
            process.waitFor(2, TimeUnit.SECONDS)
            return Result(false, "Root command timed out.")
        }

        val log = runCatching { output.get(3, TimeUnit.SECONDS) }.getOrDefault("")
        val success = process.exitValue() == 0
        val message = if (success) {
            "Root command completed."
        } else {
            log.lineSequence().lastOrNull { it.isNotBlank() } ?: "Root command failed."
        }
        Result(success, message, log)
    } catch (error: Exception) {
        Result(false, error.message ?: "Could not start root shell.")
    }
}
}MOBILE_INTERFACES"

            if ! prepare_stage "${'$'}IPT"; then
              cleanup_stage "${'$'}IPT"
              cleanup_stage "${'$'}IP6T"
              echo "Could not prepare IPv4 firewall rules"
              exit 24
            fi
            if ! prepare_stage "${'$'}IP6T"; then
              cleanup_stage "${'$'}IPT"
              cleanup_stage "${'$'}IP6T"
              echo "Could not prepare IPv6 firewall rules"
              exit 25
            fi

            if ! "${'$'}IPT" -t filter -I OUTPUT 1 -j "${'$'}STAGE"; then
              cleanup_stage "${'$'}IPT"
              cleanup_stage "${'$'}IP6T"
              echo "Could not activate IPv4 rules"
              exit 26
            fi
            if ! "${'$'}IP6T" -t filter -I OUTPUT 1 -j "${'$'}STAGE"; then
              cleanup_all "${'$'}IPT"
              cleanup_all "${'$'}IP6T"
              echo "Could not activate IPv6 rules"
              exit 27
            fi

            if ! promote_stage "${'$'}IPT"; then
              cleanup_all "${'$'}IPT"
              cleanup_all "${'$'}IP6T"
              echo "Could not switch IPv4 rules into place"
              exit 28
            fi
            if ! promote_stage "${'$'}IP6T"; then
              cleanup_all "${'$'}IPT"
              cleanup_all "${'$'}IP6T"
              echo "Could not switch IPv6 rules into place"
              exit 29
            fi

            echo "Rules applied. Wi-Fi global: ${'$'}WIFI_GLOBAL; mobile global: ${'$'}MOBILE_GLOBAL; Wi-Fi UIDs: ${'$'}WIFI_UIDS; mobile UIDs: ${'$'}MOBILE_UIDS"
        """.trimIndent()
    }

    private fun runAsRoot(script: String): Result = try {
        val process = ProcessBuilder("su", "-c", script)
            .redirectErrorStream(true)
            .start()

        val output = CompletableFuture.supplyAsync {
            process.inputStream.bufferedReader().use { it.readText() }.trim()
        }

        if (!process.waitFor(35, TimeUnit.SECONDS)) {
            process.destroyForcibly()
            process.waitFor(2, TimeUnit.SECONDS)
            return Result(false, "Root command timed out.")
        }

        val log = runCatching { output.get(3, TimeUnit.SECONDS) }.getOrDefault("")
        val success = process.exitValue() == 0
        val message = if (success) {
            "Root command completed."
        } else {
            log.lineSequence().lastOrNull { it.isNotBlank() } ?: "Root command failed."
        }
        Result(success, message, log)
    } catch (error: Exception) {
        Result(false, error.message ?: "Could not start root shell.")
    }
}
}WIFI_INTERFACES; do
                [ "${'$'}IFACE_NAME" = "${'$'}EXPECTED" ] && return 0
              done
              return 1
            }

            is_mobile_interface() {
              IFACE_NAME="${'$'}1"
              case "${'$'}IFACE_NAME" in
                rmnet*|v4-rmnet*|v6-rmnet*|r_rmnet*|ccmni*|wwan*|pdp*|ccinet*) return 0 ;;
              esac
              for EXPECTED in $MOBILE_INTERFACES; do
                [ "${'$'}IFACE_NAME" = "${'$'}EXPECTED" ] && return 0
              done
              return 1
            }

            cleanup_stage() {
              T="${'$'}1"
              while "${'$'}T" -t filter -D OUTPUT -j "${'$'}STAGE" >/dev/null 2>&1; do :; done
              "${'$'}T" -t filter -F "${'$'}STAGE" >/dev/null 2>&1 || true
              "${'$'}T" -t filter -X "${'$'}STAGE" >/dev/null 2>&1 || true
            }

            cleanup_all() {
              T="${'$'}1"
              for C in "${'$'}STAGE" "${'$'}CHAIN"; do
                while "${'$'}T" -t filter -D OUTPUT -j "${'$'}C" >/dev/null 2>&1; do :; done
                "${'$'}T" -t filter -F "${'$'}C" >/dev/null 2>&1 || true
                "${'$'}T" -t filter -X "${'$'}C" >/dev/null 2>&1 || true
              done
            }

            prepare_stage() {
              T="${'$'}1"
              cleanup_stage "${'$'}T"
              "${'$'}T" -t filter -N "${'$'}STAGE" || {
                echo "Cannot create the temporary Lattice chain"
                return 1
              }

              WIFI_COUNT=0
              MOBILE_COUNT=0

              for IFACE_PATH in /sys/class/net/*; do
                [ -e "${'$'}IFACE_PATH" ] || continue
                IFACE="${'$'}{IFACE_PATH##*/}"

                if is_wifi_interface "${'$'}IFACE"; then
                  WIFI_COUNT=$((WIFI_COUNT + 1))
                  if [ "${'$'}WIFI_FLAG" = "1" ]; then
                    if [ "${'$'}WIFI_GLOBAL" = "true" ]; then
                      for UID in ${'$'}WIFI_EXCEPTIONS; do
                        "${'$'}T" -t filter -A "${'$'}STAGE" -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j RETURN || return 1
                      done
                      "${'$'}T" -t filter -A "${'$'}STAGE" -o "${'$'}IFACE" -m owner --uid-owner 10000-2147483647 -j DROP || return 1
                    else
                      for UID in ${'$'}WIFI_UIDS; do
                        "${'$'}T" -t filter -A "${'$'}STAGE" -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j DROP || return 1
                      done
                    fi
                  fi
                elif is_mobile_interface "${'$'}IFACE"; then
                  MOBILE_COUNT=$((MOBILE_COUNT + 1))
                  if [ "${'$'}MOBILE_FLAG" = "1" ]; then
                    if [ "${'$'}MOBILE_GLOBAL" = "true" ]; then
                      for UID in ${'$'}MOBILE_EXCEPTIONS; do
                        "${'$'}T" -t filter -A "${'$'}STAGE" -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j RETURN || return 1
                      done
                      "${'$'}T" -t filter -A "${'$'}STAGE" -o "${'$'}IFACE" -m owner --uid-owner 10000-2147483647 -j DROP || return 1
                    else
                      for UID in ${'$'}MOBILE_UIDS; do
                        "${'$'}T" -t filter -A "${'$'}STAGE" -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j DROP || return 1
                      done
                    fi
                  fi
                fi
              done

              if [ "${'$'}WIFI_FLAG" = "1" ] && [ "${'$'}WIFI_COUNT" -eq 0 ]; then
                echo "No supported Wi-Fi interface found under /sys/class/net"
                return 1
              fi
              if [ "${'$'}MOBILE_FLAG" = "1" ] && [ "${'$'}MOBILE_COUNT" -eq 0 ]; then
                echo "No supported cellular interface found under /sys/class/net"
                return 1
              fi
            }

            promote_stage() {
              T="${'$'}1"
              # OUTPUT already jumps to LATTICE_STAGE. Keep that name stable;
              # renaming it would leave OUTPUT targeting a missing chain.
              while "${'$'}T" -t filter -D OUTPUT -j "${'$'}CHAIN" >/dev/null 2>&1; do :; done
              "${'$'}T" -t filter -F "${'$'}CHAIN" >/dev/null 2>&1 || true
              "${'$'}T" -t filter -X "${'$'}CHAIN" >/dev/null 2>&1 || true
            }

            echo "Detected Wi-Fi interfaces: $WIFI_INTERFACES; mobile interfaces: $MOBILE_INTERFACES"

            if ! prepare_stage "${'$'}IPT"; then
              cleanup_stage "${'$'}IPT"
              cleanup_stage "${'$'}IP6T"
              echo "Could not prepare IPv4 firewall rules"
              exit 24
            fi
            if ! prepare_stage "${'$'}IP6T"; then
              cleanup_stage "${'$'}IPT"
              cleanup_stage "${'$'}IP6T"
              echo "Could not prepare IPv6 firewall rules"
              exit 25
            fi

            if ! "${'$'}IPT" -t filter -I OUTPUT 1 -j "${'$'}STAGE"; then
              cleanup_stage "${'$'}IPT"
              cleanup_stage "${'$'}IP6T"
              echo "Could not activate IPv4 rules"
              exit 26
            fi
            if ! "${'$'}IP6T" -t filter -I OUTPUT 1 -j "${'$'}STAGE"; then
              cleanup_all "${'$'}IPT"
              cleanup_all "${'$'}IP6T"
              echo "Could not activate IPv6 rules"
              exit 27
            fi

            if ! promote_stage "${'$'}IPT"; then
              cleanup_all "${'$'}IPT"
              cleanup_all "${'$'}IP6T"
              echo "Could not switch IPv4 rules into place"
              exit 28
            fi
            if ! promote_stage "${'$'}IP6T"; then
              cleanup_all "${'$'}IPT"
              cleanup_all "${'$'}IP6T"
              echo "Could not switch IPv6 rules into place"
              exit 29
            fi

            echo "Rules applied. Wi-Fi global: ${'$'}WIFI_GLOBAL; mobile global: ${'$'}MOBILE_GLOBAL; Wi-Fi UIDs: ${'$'}WIFI_UIDS; mobile UIDs: ${'$'}MOBILE_UIDS"
        """.trimIndent()
    }

    private fun runAsRoot(script: String): Result = try {
        val process = ProcessBuilder("su", "-c", script)
            .redirectErrorStream(true)
            .start()

        val output = CompletableFuture.supplyAsync {
            process.inputStream.bufferedReader().use { it.readText() }.trim()
        }

        if (!process.waitFor(35, TimeUnit.SECONDS)) {
            process.destroyForcibly()
            process.waitFor(2, TimeUnit.SECONDS)
            return Result(false, "Root command timed out.")
        }

        val log = runCatching { output.get(3, TimeUnit.SECONDS) }.getOrDefault("")
        val success = process.exitValue() == 0
        val message = if (success) {
            "Root command completed."
        } else {
            log.lineSequence().lastOrNull { it.isNotBlank() } ?: "Root command failed."
        }
        Result(success, message, log)
    } catch (error: Exception) {
        Result(false, error.message ?: "Could not start root shell.")
    }
}
}MOBILE_INTERFACES; do
                [ "${'$'}IFACE_NAME" = "${'$'}EXPECTED" ] && return 0
              done
              return 1
            }

            cleanup_stage() {
              T="${'$'}1"
              while "${'$'}T" -t filter -D OUTPUT -j "${'$'}STAGE" >/dev/null 2>&1; do :; done
              "${'$'}T" -t filter -F "${'$'}STAGE" >/dev/null 2>&1 || true
              "${'$'}T" -t filter -X "${'$'}STAGE" >/dev/null 2>&1 || true
            }

            cleanup_all() {
              T="${'$'}1"
              for C in "${'$'}STAGE" "${'$'}CHAIN"; do
                while "${'$'}T" -t filter -D OUTPUT -j "${'$'}C" >/dev/null 2>&1; do :; done
                "${'$'}T" -t filter -F "${'$'}C" >/dev/null 2>&1 || true
                "${'$'}T" -t filter -X "${'$'}C" >/dev/null 2>&1 || true
              done
            }

            prepare_stage() {
              T="${'$'}1"
              cleanup_stage "${'$'}T"
              "${'$'}T" -t filter -N "${'$'}STAGE" || {
                echo "Cannot create the temporary Lattice chain"
                return 1
              }

              WIFI_COUNT=0
              MOBILE_COUNT=0

              for IFACE_PATH in /sys/class/net/*; do
                [ -e "${'$'}IFACE_PATH" ] || continue
                IFACE="${'$'}{IFACE_PATH##*/}"

                if is_wifi_interface "${'$'}IFACE"; then
                  WIFI_COUNT=$((WIFI_COUNT + 1))
                  if [ "${'$'}WIFI_FLAG" = "1" ]; then
                    if [ "${'$'}WIFI_GLOBAL" = "true" ]; then
                      for UID in ${'$'}WIFI_EXCEPTIONS; do
                        "${'$'}T" -t filter -A "${'$'}STAGE" -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j RETURN || return 1
                      done
                      "${'$'}T" -t filter -A "${'$'}STAGE" -o "${'$'}IFACE" -m owner --uid-owner 10000-2147483647 -j DROP || return 1
                    else
                      for UID in ${'$'}WIFI_UIDS; do
                        "${'$'}T" -t filter -A "${'$'}STAGE" -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j DROP || return 1
                      done
                    fi
                  fi
                elif is_mobile_interface "${'$'}IFACE"; then
                  MOBILE_COUNT=$((MOBILE_COUNT + 1))
                  if [ "${'$'}MOBILE_FLAG" = "1" ]; then
                    if [ "${'$'}MOBILE_GLOBAL" = "true" ]; then
                      for UID in ${'$'}MOBILE_EXCEPTIONS; do
                        "${'$'}T" -t filter -A "${'$'}STAGE" -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j RETURN || return 1
                      done
                      "${'$'}T" -t filter -A "${'$'}STAGE" -o "${'$'}IFACE" -m owner --uid-owner 10000-2147483647 -j DROP || return 1
                    else
                      for UID in ${'$'}MOBILE_UIDS; do
                        "${'$'}T" -t filter -A "${'$'}STAGE" -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j DROP || return 1
                      done
                    fi
                  fi
                fi
              done

              if [ "${'$'}WIFI_FLAG" = "1" ] && [ "${'$'}WIFI_COUNT" -eq 0 ]; then
                echo "No supported Wi-Fi interface found under /sys/class/net"
                return 1
              fi
              if [ "${'$'}MOBILE_FLAG" = "1" ] && [ "${'$'}MOBILE_COUNT" -eq 0 ]; then
                echo "No supported cellular interface found under /sys/class/net"
                return 1
              fi
            }

            promote_stage() {
              T="${'$'}1"
              # OUTPUT already jumps to LATTICE_STAGE. Keep that name stable;
              # renaming it would leave OUTPUT targeting a missing chain.
              while "${'$'}T" -t filter -D OUTPUT -j "${'$'}CHAIN" >/dev/null 2>&1; do :; done
              "${'$'}T" -t filter -F "${'$'}CHAIN" >/dev/null 2>&1 || true
              "${'$'}T" -t filter -X "${'$'}CHAIN" >/dev/null 2>&1 || true
            }

            echo "Detected Wi-Fi interfaces: $WIFI_INTERFACES; mobile interfaces: $MOBILE_INTERFACES"

            if ! prepare_stage "${'$'}IPT"; then
              cleanup_stage "${'$'}IPT"
              cleanup_stage "${'$'}IP6T"
              echo "Could not prepare IPv4 firewall rules"
              exit 24
            fi
            if ! prepare_stage "${'$'}IP6T"; then
              cleanup_stage "${'$'}IPT"
              cleanup_stage "${'$'}IP6T"
              echo "Could not prepare IPv6 firewall rules"
              exit 25
            fi

            if ! "${'$'}IPT" -t filter -I OUTPUT 1 -j "${'$'}STAGE"; then
              cleanup_stage "${'$'}IPT"
              cleanup_stage "${'$'}IP6T"
              echo "Could not activate IPv4 rules"
              exit 26
            fi
            if ! "${'$'}IP6T" -t filter -I OUTPUT 1 -j "${'$'}STAGE"; then
              cleanup_all "${'$'}IPT"
              cleanup_all "${'$'}IP6T"
              echo "Could not activate IPv6 rules"
              exit 27
            fi

            if ! promote_stage "${'$'}IPT"; then
              cleanup_all "${'$'}IPT"
              cleanup_all "${'$'}IP6T"
              echo "Could not switch IPv4 rules into place"
              exit 28
            fi
            if ! promote_stage "${'$'}IP6T"; then
              cleanup_all "${'$'}IPT"
              cleanup_all "${'$'}IP6T"
              echo "Could not switch IPv6 rules into place"
              exit 29
            fi

            echo "Rules applied. Wi-Fi global: ${'$'}WIFI_GLOBAL; mobile global: ${'$'}MOBILE_GLOBAL; Wi-Fi UIDs: ${'$'}WIFI_UIDS; mobile UIDs: ${'$'}MOBILE_UIDS"
        """.trimIndent()
    }

    private fun runAsRoot(script: String): Result = try {
        val process = ProcessBuilder("su", "-c", script)
            .redirectErrorStream(true)
            .start()

        val output = CompletableFuture.supplyAsync {
            process.inputStream.bufferedReader().use { it.readText() }.trim()
        }

        if (!process.waitFor(35, TimeUnit.SECONDS)) {
            process.destroyForcibly()
            process.waitFor(2, TimeUnit.SECONDS)
            return Result(false, "Root command timed out.")
        }

        val log = runCatching { output.get(3, TimeUnit.SECONDS) }.getOrDefault("")
        val success = process.exitValue() == 0
        val message = if (success) {
            "Root command completed."
        } else {
            log.lineSequence().lastOrNull { it.isNotBlank() } ?: "Root command failed."
        }
        Result(success, message, log)
    } catch (error: Exception) {
        Result(false, error.message ?: "Could not start root shell.")
    }
}
}WIFI_INTERFACES; do
                [ "${'$'}IFACE_NAME" = "${'$'}EXPECTED" ] && return 0
              done
              return 1
            }

            is_mobile_interface() {
              IFACE_NAME="${'$'}1"
              case "${'$'}IFACE_NAME" in
                rmnet*|v4-rmnet*|v6-rmnet*|r_rmnet*|ccmni*|wwan*|pdp*|ccinet*) return 0 ;;
              esac
              for EXPECTED in $MOBILE_INTERFACES; do
                [ "${'$'}IFACE_NAME" = "${'$'}EXPECTED" ] && return 0
              done
              return 1
            }

            cleanup_stage() {
              T="${'$'}1"
              while "${'$'}T" -t filter -D OUTPUT -j "${'$'}STAGE" >/dev/null 2>&1; do :; done
              "${'$'}T" -t filter -F "${'$'}STAGE" >/dev/null 2>&1 || true
              "${'$'}T" -t filter -X "${'$'}STAGE" >/dev/null 2>&1 || true
            }

            cleanup_all() {
              T="${'$'}1"
              for C in "${'$'}STAGE" "${'$'}CHAIN"; do
                while "${'$'}T" -t filter -D OUTPUT -j "${'$'}C" >/dev/null 2>&1; do :; done
                "${'$'}T" -t filter -F "${'$'}C" >/dev/null 2>&1 || true
                "${'$'}T" -t filter -X "${'$'}C" >/dev/null 2>&1 || true
              done
            }

            prepare_stage() {
              T="${'$'}1"
              cleanup_stage "${'$'}T"
              "${'$'}T" -t filter -N "${'$'}STAGE" || {
                echo "Cannot create the temporary Lattice chain"
                return 1
              }

              WIFI_COUNT=0
              MOBILE_COUNT=0

              for IFACE_PATH in /sys/class/net/*; do
                [ -e "${'$'}IFACE_PATH" ] || continue
                IFACE="${'$'}{IFACE_PATH##*/}"

                if is_wifi_interface "${'$'}IFACE"; then
                  WIFI_COUNT=$((WIFI_COUNT + 1))
                  if [ "${'$'}WIFI_FLAG" = "1" ]; then
                    if [ "${'$'}WIFI_GLOBAL" = "true" ]; then
                      for UID in ${'$'}WIFI_EXCEPTIONS; do
                        "${'$'}T" -t filter -A "${'$'}STAGE" -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j RETURN || return 1
                      done
                      "${'$'}T" -t filter -A "${'$'}STAGE" -o "${'$'}IFACE" -m owner --uid-owner 10000-2147483647 -j DROP || return 1
                    else
                      for UID in ${'$'}WIFI_UIDS; do
                        "${'$'}T" -t filter -A "${'$'}STAGE" -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j DROP || return 1
                      done
                    fi
                  fi
                elif is_mobile_interface "${'$'}IFACE"; then
                  MOBILE_COUNT=$((MOBILE_COUNT + 1))
                  if [ "${'$'}MOBILE_FLAG" = "1" ]; then
                    if [ "${'$'}MOBILE_GLOBAL" = "true" ]; then
                      for UID in ${'$'}MOBILE_EXCEPTIONS; do
                        "${'$'}T" -t filter -A "${'$'}STAGE" -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j RETURN || return 1
                      done
                      "${'$'}T" -t filter -A "${'$'}STAGE" -o "${'$'}IFACE" -m owner --uid-owner 10000-2147483647 -j DROP || return 1
                    else
                      for UID in ${'$'}MOBILE_UIDS; do
                        "${'$'}T" -t filter -A "${'$'}STAGE" -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j DROP || return 1
                      done
                    fi
                  fi
                fi
              done

              if [ "${'$'}WIFI_FLAG" = "1" ] && [ "${'$'}WIFI_COUNT" -eq 0 ]; then
                echo "No supported Wi-Fi interface found under /sys/class/net"
                return 1
              fi
              if [ "${'$'}MOBILE_FLAG" = "1" ] && [ "${'$'}MOBILE_COUNT" -eq 0 ]; then
                echo "No supported cellular interface found under /sys/class/net"
                return 1
              fi
            }

            promote_stage() {
              T="${'$'}1"
              # OUTPUT already jumps to LATTICE_STAGE. Keep that name stable;
              # renaming it would leave OUTPUT targeting a missing chain.
              while "${'$'}T" -t filter -D OUTPUT -j "${'$'}CHAIN" >/dev/null 2>&1; do :; done
              "${'$'}T" -t filter -F "${'$'}CHAIN" >/dev/null 2>&1 || true
              "${'$'}T" -t filter -X "${'$'}CHAIN" >/dev/null 2>&1 || true
            }

            echo "Detected Wi-Fi interfaces: $WIFI_INTERFACES; mobile interfaces: $MOBILE_INTERFACES"

            if ! prepare_stage "${'$'}IPT"; then
              cleanup_stage "${'$'}IPT"
              cleanup_stage "${'$'}IP6T"
              echo "Could not prepare IPv4 firewall rules"
              exit 24
            fi
            if ! prepare_stage "${'$'}IP6T"; then
              cleanup_stage "${'$'}IPT"
              cleanup_stage "${'$'}IP6T"
              echo "Could not prepare IPv6 firewall rules"
              exit 25
            fi

            if ! "${'$'}IPT" -t filter -I OUTPUT 1 -j "${'$'}STAGE"; then
              cleanup_stage "${'$'}IPT"
              cleanup_stage "${'$'}IP6T"
              echo "Could not activate IPv4 rules"
              exit 26
            fi
            if ! "${'$'}IP6T" -t filter -I OUTPUT 1 -j "${'$'}STAGE"; then
              cleanup_all "${'$'}IPT"
              cleanup_all "${'$'}IP6T"
              echo "Could not activate IPv6 rules"
              exit 27
            fi

            if ! promote_stage "${'$'}IPT"; then
              cleanup_all "${'$'}IPT"
              cleanup_all "${'$'}IP6T"
              echo "Could not switch IPv4 rules into place"
              exit 28
            fi
            if ! promote_stage "${'$'}IP6T"; then
              cleanup_all "${'$'}IPT"
              cleanup_all "${'$'}IP6T"
              echo "Could not switch IPv6 rules into place"
              exit 29
            fi

            echo "Rules applied. Wi-Fi global: ${'$'}WIFI_GLOBAL; mobile global: ${'$'}MOBILE_GLOBAL; Wi-Fi UIDs: ${'$'}WIFI_UIDS; mobile UIDs: ${'$'}MOBILE_UIDS"
        """.trimIndent()
    }

    private fun runAsRoot(script: String): Result = try {
        val process = ProcessBuilder("su", "-c", script)
            .redirectErrorStream(true)
            .start()

        val output = CompletableFuture.supplyAsync {
            process.inputStream.bufferedReader().use { it.readText() }.trim()
        }

        if (!process.waitFor(35, TimeUnit.SECONDS)) {
            process.destroyForcibly()
            process.waitFor(2, TimeUnit.SECONDS)
            return Result(false, "Root command timed out.")
        }

        val log = runCatching { output.get(3, TimeUnit.SECONDS) }.getOrDefault("")
        val success = process.exitValue() == 0
        val message = if (success) {
            "Root command completed."
        } else {
            log.lineSequence().lastOrNull { it.isNotBlank() } ?: "Root command failed."
        }
        Result(success, message, log)
    } catch (error: Exception) {
        Result(false, error.message ?: "Could not start root shell.")
    }
}
