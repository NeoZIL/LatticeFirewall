package dev.lattice.firewall.firewall

import android.content.Context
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

        val wifiUids = if (profile.blockAllWifi) {
            groupedByUid
                .filterValues { group -> group.none { it.packageName in profile.wifiExceptions } }
                .keys
        } else {
            profile.blockedWifiPackages.mapNotNull(uidByPackage::get).toSet()
        }.intersect(allAppUids)

        val mobileUids = if (profile.blockAllMobile) {
            groupedByUid
                .filterValues { group -> group.none { it.packageName in profile.mobileExceptions } }
                .keys
        } else {
            profile.blockedMobilePackages.mapNotNull(uidByPackage::get).toSet()
        }.intersect(allAppUids)

        return runAsRoot(
            buildApplyScript(
                wifiUids = wifiUids.sorted().joinToString(" "),
                mobileUids = mobileUids.sorted().joinToString(" "),
                needsWifi = wifiUids.isNotEmpty(),
                needsMobile = mobileUids.isNotEmpty()
            )
        )
    }

    /**
     * Removes only Lattice-owned jumps and chains. Other firewall chains are
     * deliberately left untouched.
     */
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
    fun readBlockedPackets(): Pair<Result, Map<Int, Long>> {
        val result = runAsRoot(
            """
            V4="$(command -v iptables-save 2>/dev/null || true)"
            V6="$(command -v ip6tables-save 2>/dev/null || true)"
            [ -n "${'$'}V4" ] && "${'$'}V4" -c -t filter 2>/dev/null | grep LATTICE_OUT || true
            [ -n "${'$'}V6" ] && "${'$'}V6" -c -t filter 2>/dev/null | grep LATTICE_OUT || true
            """.trimIndent()
        )
        if (!result.success) return result to emptyMap()

        val regex = Regex("""\[(\d+):\d+\]\s+-A LATTICE_OUT.*?--uid-owner\s+(\d+)""")
        val counts = mutableMapOf<Int, Long>()
        result.output.lineSequence().forEach { line ->
            val match = regex.find(line) ?: return@forEach
            val uid = match.groupValues[2].toIntOrNull() ?: return@forEach
            val packets = match.groupValues[1].toLongOrNull() ?: return@forEach
            counts[uid] = (counts[uid] ?: 0L) + packets
        }
        return result to counts
    }

    private fun buildApplyScript(
        wifiUids: String,
        mobileUids: String,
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
            WIFI_UIDS="$wifiUids"
            MOBILE_UIDS="$mobileUids"

            cleanup_stage() {
              T="${'$'}1"
              while "${'$'}T" -t filter -D OUTPUT -j ${'$'}STAGE >/dev/null 2>&1; do :; done
              "${'$'}T" -t filter -F ${'$'}STAGE >/dev/null 2>&1 || true
              "${'$'}T" -t filter -X ${'$'}STAGE >/dev/null 2>&1 || true
            }

            cleanup_all() {
              T="${'$'}1"
              for C in ${'$'}STAGE ${'$'}CHAIN; do
                while "${'$'}T" -t filter -D OUTPUT -j "${'$'}C" >/dev/null 2>&1; do :; done
                "${'$'}T" -t filter -F "${'$'}C" >/dev/null 2>&1 || true
                "${'$'}T" -t filter -X "${'$'}C" >/dev/null 2>&1 || true
              done
            }

            prepare_stage() {
              T="${'$'}1"
              cleanup_stage "${'$'}T"
              "${'
              MOBILE_COUNT=0

              for IFACE_PATH in /sys/class/net/*; do
                [ -e "${'$'}IFACE_PATH" ] || continue
                IFACE="${'$'}{IFACE_PATH##*/}"

                case "${'$'}IFACE" in
                  wlan*|swlan*)
                    WIFI_COUNT=$((WIFI_COUNT + 1))
                    if [ "${'$'}WIFI_FLAG" = "1" ]; then
                      for UID in ${'$'}WIFI_UIDS; do
                        "${'
                      done
                    fi
                    ;;
                  rmnet*|v4-rmnet*|v6-rmnet*|r_rmnet*|ccmni*|wwan*|pdp*|ccinet*)
                    MOBILE_COUNT=$((MOBILE_COUNT + 1))
                    if [ "${'$'}MOBILE_FLAG" = "1" ]; then
                      for UID in ${'$'}MOBILE_UIDS; do
                        "${'$'}T" -t filter -A ${'$'}STAGE -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j DROP
                      done
                    fi
                    ;;
                esac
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
              while "${'$'}T" -t filter -D OUTPUT -j ${'$'}CHAIN >/dev/null 2>&1; do :; done
              "${'$'}T" -t filter -F ${'$'}CHAIN >/dev/null 2>&1 || true
              "${'$'}T" -t filter -X ${'$'}CHAIN >/dev/null 2>&1 || true
              "${'$'}T" -t filter -E ${'$'}STAGE ${'$'}CHAIN
            }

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

            if ! "${'$'}IPT" -t filter -I OUTPUT 1 -j ${'$'}STAGE; then
              cleanup_stage "${'$'}IPT"
              cleanup_stage "${'$'}IP6T"
              echo "Could not activate IPv4 rules"
              exit 26
            fi
            if ! "${'$'}IP6T" -t filter -I OUTPUT 1 -j ${'$'}STAGE; then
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

            echo "Rules applied. Wi-Fi UIDs: ${'$'}WIFI_UIDS; mobile UIDs: ${'$'}MOBILE_UIDS"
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
}T" -t filter -N ${'
              MOBILE_COUNT=0

              for IFACE_PATH in /sys/class/net/*; do
                [ -e "${'$'}IFACE_PATH" ] || continue
                IFACE="${'$'}{IFACE_PATH##*/}"

                case "${'$'}IFACE" in
                  wlan*|swlan*)
                    WIFI_COUNT=$((WIFI_COUNT + 1))
                    if [ "${'$'}WIFI_FLAG" = "1" ]; then
                      for UID in ${'$'}WIFI_UIDS; do
                        "${'$'}T" -t filter -A ${'$'}STAGE -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j DROP
                      done
                    fi
                    ;;
                  rmnet*|v4-rmnet*|v6-rmnet*|r_rmnet*|ccmni*|wwan*|pdp*|ccinet*)
                    MOBILE_COUNT=$((MOBILE_COUNT + 1))
                    if [ "${'$'}MOBILE_FLAG" = "1" ]; then
                      for UID in ${'$'}MOBILE_UIDS; do
                        "${'$'}T" -t filter -A ${'$'}STAGE -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j DROP
                      done
                    fi
                    ;;
                esac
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
              while "${'$'}T" -t filter -D OUTPUT -j ${'$'}CHAIN >/dev/null 2>&1; do :; done
              "${'$'}T" -t filter -F ${'$'}CHAIN >/dev/null 2>&1 || true
              "${'$'}T" -t filter -X ${'$'}CHAIN >/dev/null 2>&1 || true
              "${'$'}T" -t filter -E ${'$'}STAGE ${'$'}CHAIN
            }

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

            if ! "${'$'}IPT" -t filter -I OUTPUT 1 -j ${'$'}STAGE; then
              cleanup_stage "${'$'}IPT"
              cleanup_stage "${'$'}IP6T"
              echo "Could not activate IPv4 rules"
              exit 26
            fi
            if ! "${'$'}IP6T" -t filter -I OUTPUT 1 -j ${'$'}STAGE; then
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

            echo "Rules applied. Wi-Fi UIDs: ${'$'}WIFI_UIDS; mobile UIDs: ${'$'}MOBILE_UIDS"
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
}STAGE || {
                echo "Cannot create the temporary Lattice chain"
                return 1
              }

              WIFI_COUNT=0
              MOBILE_COUNT=0

              for IFACE_PATH in /sys/class/net/*; do
                [ -e "${'$'}IFACE_PATH" ] || continue
                IFACE="${'$'}{IFACE_PATH##*/}"

                case "${'$'}IFACE" in
                  wlan*|swlan*)
                    WIFI_COUNT=$((WIFI_COUNT + 1))
                    if [ "${'$'}WIFI_FLAG" = "1" ]; then
                      for UID in ${'$'}WIFI_UIDS; do
                        "${'$'}T" -t filter -A ${'$'}STAGE -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j DROP
                      done
                    fi
                    ;;
                  rmnet*|v4-rmnet*|v6-rmnet*|r_rmnet*|ccmni*|wwan*|pdp*|ccinet*)
                    MOBILE_COUNT=$((MOBILE_COUNT + 1))
                    if [ "${'$'}MOBILE_FLAG" = "1" ]; then
                      for UID in ${'$'}MOBILE_UIDS; do
                        "${'$'}T" -t filter -A ${'$'}STAGE -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j DROP
                      done
                    fi
                    ;;
                esac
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
              while "${'$'}T" -t filter -D OUTPUT -j ${'$'}CHAIN >/dev/null 2>&1; do :; done
              "${'$'}T" -t filter -F ${'$'}CHAIN >/dev/null 2>&1 || true
              "${'$'}T" -t filter -X ${'$'}CHAIN >/dev/null 2>&1 || true
              "${'$'}T" -t filter -E ${'$'}STAGE ${'$'}CHAIN
            }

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

            if ! "${'$'}IPT" -t filter -I OUTPUT 1 -j ${'$'}STAGE; then
              cleanup_stage "${'$'}IPT"
              cleanup_stage "${'$'}IP6T"
              echo "Could not activate IPv4 rules"
              exit 26
            fi
            if ! "${'$'}IP6T" -t filter -I OUTPUT 1 -j ${'$'}STAGE; then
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

            echo "Rules applied. Wi-Fi UIDs: ${'$'}WIFI_UIDS; mobile UIDs: ${'$'}MOBILE_UIDS"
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
}T" -t filter -A ${'
                      done
                    fi
                    ;;
                  rmnet*|v4-rmnet*|v6-rmnet*|r_rmnet*|ccmni*|wwan*|pdp*|ccinet*)
                    MOBILE_COUNT=$((MOBILE_COUNT + 1))
                    if [ "${'$'}MOBILE_FLAG" = "1" ]; then
                      for UID in ${'$'}MOBILE_UIDS; do
                        "${'$'}T" -t filter -A ${'$'}STAGE -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j DROP
                      done
                    fi
                    ;;
                esac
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
              while "${'$'}T" -t filter -D OUTPUT -j ${'$'}CHAIN >/dev/null 2>&1; do :; done
              "${'$'}T" -t filter -F ${'$'}CHAIN >/dev/null 2>&1 || true
              "${'$'}T" -t filter -X ${'$'}CHAIN >/dev/null 2>&1 || true
              "${'$'}T" -t filter -E ${'$'}STAGE ${'$'}CHAIN
            }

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

            if ! "${'$'}IPT" -t filter -I OUTPUT 1 -j ${'$'}STAGE; then
              cleanup_stage "${'$'}IPT"
              cleanup_stage "${'$'}IP6T"
              echo "Could not activate IPv4 rules"
              exit 26
            fi
            if ! "${'$'}IP6T" -t filter -I OUTPUT 1 -j ${'$'}STAGE; then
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

            echo "Rules applied. Wi-Fi UIDs: ${'$'}WIFI_UIDS; mobile UIDs: ${'$'}MOBILE_UIDS"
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
}T" -t filter -N ${'
              MOBILE_COUNT=0

              for IFACE_PATH in /sys/class/net/*; do
                [ -e "${'$'}IFACE_PATH" ] || continue
                IFACE="${'$'}{IFACE_PATH##*/}"

                case "${'$'}IFACE" in
                  wlan*|swlan*)
                    WIFI_COUNT=$((WIFI_COUNT + 1))
                    if [ "${'$'}WIFI_FLAG" = "1" ]; then
                      for UID in ${'$'}WIFI_UIDS; do
                        "${'$'}T" -t filter -A ${'$'}STAGE -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j DROP
                      done
                    fi
                    ;;
                  rmnet*|v4-rmnet*|v6-rmnet*|r_rmnet*|ccmni*|wwan*|pdp*|ccinet*)
                    MOBILE_COUNT=$((MOBILE_COUNT + 1))
                    if [ "${'$'}MOBILE_FLAG" = "1" ]; then
                      for UID in ${'$'}MOBILE_UIDS; do
                        "${'$'}T" -t filter -A ${'$'}STAGE -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j DROP
                      done
                    fi
                    ;;
                esac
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
              while "${'$'}T" -t filter -D OUTPUT -j ${'$'}CHAIN >/dev/null 2>&1; do :; done
              "${'$'}T" -t filter -F ${'$'}CHAIN >/dev/null 2>&1 || true
              "${'$'}T" -t filter -X ${'$'}CHAIN >/dev/null 2>&1 || true
              "${'$'}T" -t filter -E ${'$'}STAGE ${'$'}CHAIN
            }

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

            if ! "${'$'}IPT" -t filter -I OUTPUT 1 -j ${'$'}STAGE; then
              cleanup_stage "${'$'}IPT"
              cleanup_stage "${'$'}IP6T"
              echo "Could not activate IPv4 rules"
              exit 26
            fi
            if ! "${'$'}IP6T" -t filter -I OUTPUT 1 -j ${'$'}STAGE; then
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

            echo "Rules applied. Wi-Fi UIDs: ${'$'}WIFI_UIDS; mobile UIDs: ${'$'}MOBILE_UIDS"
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
}STAGE || {
                echo "Cannot create the temporary Lattice chain"
                return 1
              }

              WIFI_COUNT=0
              MOBILE_COUNT=0

              for IFACE_PATH in /sys/class/net/*; do
                [ -e "${'$'}IFACE_PATH" ] || continue
                IFACE="${'$'}{IFACE_PATH##*/}"

                case "${'$'}IFACE" in
                  wlan*|swlan*)
                    WIFI_COUNT=$((WIFI_COUNT + 1))
                    if [ "${'$'}WIFI_FLAG" = "1" ]; then
                      for UID in ${'$'}WIFI_UIDS; do
                        "${'$'}T" -t filter -A ${'$'}STAGE -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j DROP
                      done
                    fi
                    ;;
                  rmnet*|v4-rmnet*|v6-rmnet*|r_rmnet*|ccmni*|wwan*|pdp*|ccinet*)
                    MOBILE_COUNT=$((MOBILE_COUNT + 1))
                    if [ "${'$'}MOBILE_FLAG" = "1" ]; then
                      for UID in ${'$'}MOBILE_UIDS; do
                        "${'$'}T" -t filter -A ${'$'}STAGE -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j DROP
                      done
                    fi
                    ;;
                esac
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
              while "${'$'}T" -t filter -D OUTPUT -j ${'$'}CHAIN >/dev/null 2>&1; do :; done
              "${'$'}T" -t filter -F ${'$'}CHAIN >/dev/null 2>&1 || true
              "${'$'}T" -t filter -X ${'$'}CHAIN >/dev/null 2>&1 || true
              "${'$'}T" -t filter -E ${'$'}STAGE ${'$'}CHAIN
            }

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

            if ! "${'$'}IPT" -t filter -I OUTPUT 1 -j ${'$'}STAGE; then
              cleanup_stage "${'$'}IPT"
              cleanup_stage "${'$'}IP6T"
              echo "Could not activate IPv4 rules"
              exit 26
            fi
            if ! "${'$'}IP6T" -t filter -I OUTPUT 1 -j ${'$'}STAGE; then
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

            echo "Rules applied. Wi-Fi UIDs: ${'$'}WIFI_UIDS; mobile UIDs: ${'$'}MOBILE_UIDS"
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
}STAGE -o "${'
                      done
                    fi
                    ;;
                  rmnet*|v4-rmnet*|v6-rmnet*|r_rmnet*|ccmni*|wwan*|pdp*|ccinet*)
                    MOBILE_COUNT=$((MOBILE_COUNT + 1))
                    if [ "${'$'}MOBILE_FLAG" = "1" ]; then
                      for UID in ${'$'}MOBILE_UIDS; do
                        "${'$'}T" -t filter -A ${'$'}STAGE -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j DROP
                      done
                    fi
                    ;;
                esac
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
              while "${'$'}T" -t filter -D OUTPUT -j ${'$'}CHAIN >/dev/null 2>&1; do :; done
              "${'$'}T" -t filter -F ${'$'}CHAIN >/dev/null 2>&1 || true
              "${'$'}T" -t filter -X ${'$'}CHAIN >/dev/null 2>&1 || true
              "${'$'}T" -t filter -E ${'$'}STAGE ${'$'}CHAIN
            }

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

            if ! "${'$'}IPT" -t filter -I OUTPUT 1 -j ${'$'}STAGE; then
              cleanup_stage "${'$'}IPT"
              cleanup_stage "${'$'}IP6T"
              echo "Could not activate IPv4 rules"
              exit 26
            fi
            if ! "${'$'}IP6T" -t filter -I OUTPUT 1 -j ${'$'}STAGE; then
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

            echo "Rules applied. Wi-Fi UIDs: ${'$'}WIFI_UIDS; mobile UIDs: ${'$'}MOBILE_UIDS"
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
}T" -t filter -N ${'
              MOBILE_COUNT=0

              for IFACE_PATH in /sys/class/net/*; do
                [ -e "${'$'}IFACE_PATH" ] || continue
                IFACE="${'$'}{IFACE_PATH##*/}"

                case "${'$'}IFACE" in
                  wlan*|swlan*)
                    WIFI_COUNT=$((WIFI_COUNT + 1))
                    if [ "${'$'}WIFI_FLAG" = "1" ]; then
                      for UID in ${'$'}WIFI_UIDS; do
                        "${'$'}T" -t filter -A ${'$'}STAGE -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j DROP
                      done
                    fi
                    ;;
                  rmnet*|v4-rmnet*|v6-rmnet*|r_rmnet*|ccmni*|wwan*|pdp*|ccinet*)
                    MOBILE_COUNT=$((MOBILE_COUNT + 1))
                    if [ "${'$'}MOBILE_FLAG" = "1" ]; then
                      for UID in ${'$'}MOBILE_UIDS; do
                        "${'$'}T" -t filter -A ${'$'}STAGE -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j DROP
                      done
                    fi
                    ;;
                esac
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
              while "${'$'}T" -t filter -D OUTPUT -j ${'$'}CHAIN >/dev/null 2>&1; do :; done
              "${'$'}T" -t filter -F ${'$'}CHAIN >/dev/null 2>&1 || true
              "${'$'}T" -t filter -X ${'$'}CHAIN >/dev/null 2>&1 || true
              "${'$'}T" -t filter -E ${'$'}STAGE ${'$'}CHAIN
            }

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

            if ! "${'$'}IPT" -t filter -I OUTPUT 1 -j ${'$'}STAGE; then
              cleanup_stage "${'$'}IPT"
              cleanup_stage "${'$'}IP6T"
              echo "Could not activate IPv4 rules"
              exit 26
            fi
            if ! "${'$'}IP6T" -t filter -I OUTPUT 1 -j ${'$'}STAGE; then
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

            echo "Rules applied. Wi-Fi UIDs: ${'$'}WIFI_UIDS; mobile UIDs: ${'$'}MOBILE_UIDS"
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
}STAGE || {
                echo "Cannot create the temporary Lattice chain"
                return 1
              }

              WIFI_COUNT=0
              MOBILE_COUNT=0

              for IFACE_PATH in /sys/class/net/*; do
                [ -e "${'$'}IFACE_PATH" ] || continue
                IFACE="${'$'}{IFACE_PATH##*/}"

                case "${'$'}IFACE" in
                  wlan*|swlan*)
                    WIFI_COUNT=$((WIFI_COUNT + 1))
                    if [ "${'$'}WIFI_FLAG" = "1" ]; then
                      for UID in ${'$'}WIFI_UIDS; do
                        "${'$'}T" -t filter -A ${'$'}STAGE -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j DROP
                      done
                    fi
                    ;;
                  rmnet*|v4-rmnet*|v6-rmnet*|r_rmnet*|ccmni*|wwan*|pdp*|ccinet*)
                    MOBILE_COUNT=$((MOBILE_COUNT + 1))
                    if [ "${'$'}MOBILE_FLAG" = "1" ]; then
                      for UID in ${'$'}MOBILE_UIDS; do
                        "${'$'}T" -t filter -A ${'$'}STAGE -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j DROP
                      done
                    fi
                    ;;
                esac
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
              while "${'$'}T" -t filter -D OUTPUT -j ${'$'}CHAIN >/dev/null 2>&1; do :; done
              "${'$'}T" -t filter -F ${'$'}CHAIN >/dev/null 2>&1 || true
              "${'$'}T" -t filter -X ${'$'}CHAIN >/dev/null 2>&1 || true
              "${'$'}T" -t filter -E ${'$'}STAGE ${'$'}CHAIN
            }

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

            if ! "${'$'}IPT" -t filter -I OUTPUT 1 -j ${'$'}STAGE; then
              cleanup_stage "${'$'}IPT"
              cleanup_stage "${'$'}IP6T"
              echo "Could not activate IPv4 rules"
              exit 26
            fi
            if ! "${'$'}IP6T" -t filter -I OUTPUT 1 -j ${'$'}STAGE; then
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

            echo "Rules applied. Wi-Fi UIDs: ${'$'}WIFI_UIDS; mobile UIDs: ${'$'}MOBILE_UIDS"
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
}IFACE" -m owner --uid-owner "${'
                      done
                    fi
                    ;;
                  rmnet*|v4-rmnet*|v6-rmnet*|r_rmnet*|ccmni*|wwan*|pdp*|ccinet*)
                    MOBILE_COUNT=$((MOBILE_COUNT + 1))
                    if [ "${'$'}MOBILE_FLAG" = "1" ]; then
                      for UID in ${'$'}MOBILE_UIDS; do
                        "${'$'}T" -t filter -A ${'$'}STAGE -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j DROP
                      done
                    fi
                    ;;
                esac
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
              while "${'$'}T" -t filter -D OUTPUT -j ${'$'}CHAIN >/dev/null 2>&1; do :; done
              "${'$'}T" -t filter -F ${'$'}CHAIN >/dev/null 2>&1 || true
              "${'$'}T" -t filter -X ${'$'}CHAIN >/dev/null 2>&1 || true
              "${'$'}T" -t filter -E ${'$'}STAGE ${'$'}CHAIN
            }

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

            if ! "${'$'}IPT" -t filter -I OUTPUT 1 -j ${'$'}STAGE; then
              cleanup_stage "${'$'}IPT"
              cleanup_stage "${'$'}IP6T"
              echo "Could not activate IPv4 rules"
              exit 26
            fi
            if ! "${'$'}IP6T" -t filter -I OUTPUT 1 -j ${'$'}STAGE; then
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

            echo "Rules applied. Wi-Fi UIDs: ${'$'}WIFI_UIDS; mobile UIDs: ${'$'}MOBILE_UIDS"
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
}T" -t filter -N ${'
              MOBILE_COUNT=0

              for IFACE_PATH in /sys/class/net/*; do
                [ -e "${'$'}IFACE_PATH" ] || continue
                IFACE="${'$'}{IFACE_PATH##*/}"

                case "${'$'}IFACE" in
                  wlan*|swlan*)
                    WIFI_COUNT=$((WIFI_COUNT + 1))
                    if [ "${'$'}WIFI_FLAG" = "1" ]; then
                      for UID in ${'$'}WIFI_UIDS; do
                        "${'$'}T" -t filter -A ${'$'}STAGE -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j DROP
                      done
                    fi
                    ;;
                  rmnet*|v4-rmnet*|v6-rmnet*|r_rmnet*|ccmni*|wwan*|pdp*|ccinet*)
                    MOBILE_COUNT=$((MOBILE_COUNT + 1))
                    if [ "${'$'}MOBILE_FLAG" = "1" ]; then
                      for UID in ${'$'}MOBILE_UIDS; do
                        "${'$'}T" -t filter -A ${'$'}STAGE -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j DROP
                      done
                    fi
                    ;;
                esac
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
              while "${'$'}T" -t filter -D OUTPUT -j ${'$'}CHAIN >/dev/null 2>&1; do :; done
              "${'$'}T" -t filter -F ${'$'}CHAIN >/dev/null 2>&1 || true
              "${'$'}T" -t filter -X ${'$'}CHAIN >/dev/null 2>&1 || true
              "${'$'}T" -t filter -E ${'$'}STAGE ${'$'}CHAIN
            }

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

            if ! "${'$'}IPT" -t filter -I OUTPUT 1 -j ${'$'}STAGE; then
              cleanup_stage "${'$'}IPT"
              cleanup_stage "${'$'}IP6T"
              echo "Could not activate IPv4 rules"
              exit 26
            fi
            if ! "${'$'}IP6T" -t filter -I OUTPUT 1 -j ${'$'}STAGE; then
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

            echo "Rules applied. Wi-Fi UIDs: ${'$'}WIFI_UIDS; mobile UIDs: ${'$'}MOBILE_UIDS"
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
}STAGE || {
                echo "Cannot create the temporary Lattice chain"
                return 1
              }

              WIFI_COUNT=0
              MOBILE_COUNT=0

              for IFACE_PATH in /sys/class/net/*; do
                [ -e "${'$'}IFACE_PATH" ] || continue
                IFACE="${'$'}{IFACE_PATH##*/}"

                case "${'$'}IFACE" in
                  wlan*|swlan*)
                    WIFI_COUNT=$((WIFI_COUNT + 1))
                    if [ "${'$'}WIFI_FLAG" = "1" ]; then
                      for UID in ${'$'}WIFI_UIDS; do
                        "${'$'}T" -t filter -A ${'$'}STAGE -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j DROP
                      done
                    fi
                    ;;
                  rmnet*|v4-rmnet*|v6-rmnet*|r_rmnet*|ccmni*|wwan*|pdp*|ccinet*)
                    MOBILE_COUNT=$((MOBILE_COUNT + 1))
                    if [ "${'$'}MOBILE_FLAG" = "1" ]; then
                      for UID in ${'$'}MOBILE_UIDS; do
                        "${'$'}T" -t filter -A ${'$'}STAGE -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j DROP
                      done
                    fi
                    ;;
                esac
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
              while "${'$'}T" -t filter -D OUTPUT -j ${'$'}CHAIN >/dev/null 2>&1; do :; done
              "${'$'}T" -t filter -F ${'$'}CHAIN >/dev/null 2>&1 || true
              "${'$'}T" -t filter -X ${'$'}CHAIN >/dev/null 2>&1 || true
              "${'$'}T" -t filter -E ${'$'}STAGE ${'$'}CHAIN
            }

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

            if ! "${'$'}IPT" -t filter -I OUTPUT 1 -j ${'$'}STAGE; then
              cleanup_stage "${'$'}IPT"
              cleanup_stage "${'$'}IP6T"
              echo "Could not activate IPv4 rules"
              exit 26
            fi
            if ! "${'$'}IP6T" -t filter -I OUTPUT 1 -j ${'$'}STAGE; then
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

            echo "Rules applied. Wi-Fi UIDs: ${'$'}WIFI_UIDS; mobile UIDs: ${'$'}MOBILE_UIDS"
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
}UID" -j DROP || return 1
                      done
                    fi
                    ;;
                  rmnet*|v4-rmnet*|v6-rmnet*|r_rmnet*|ccmni*|wwan*|pdp*|ccinet*)
                    MOBILE_COUNT=$((MOBILE_COUNT + 1))
                    if [ "${'$'}MOBILE_FLAG" = "1" ]; then
                      for UID in ${'$'}MOBILE_UIDS; do
                        "${'$'}T" -t filter -A ${'$'}STAGE -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j DROP
                      done
                    fi
                    ;;
                esac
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
              while "${'$'}T" -t filter -D OUTPUT -j ${'$'}CHAIN >/dev/null 2>&1; do :; done
              "${'$'}T" -t filter -F ${'$'}CHAIN >/dev/null 2>&1 || true
              "${'$'}T" -t filter -X ${'$'}CHAIN >/dev/null 2>&1 || true
              "${'$'}T" -t filter -E ${'$'}STAGE ${'$'}CHAIN
            }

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

            if ! "${'$'}IPT" -t filter -I OUTPUT 1 -j ${'$'}STAGE; then
              cleanup_stage "${'$'}IPT"
              cleanup_stage "${'$'}IP6T"
              echo "Could not activate IPv4 rules"
              exit 26
            fi
            if ! "${'$'}IP6T" -t filter -I OUTPUT 1 -j ${'$'}STAGE; then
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

            echo "Rules applied. Wi-Fi UIDs: ${'$'}WIFI_UIDS; mobile UIDs: ${'$'}MOBILE_UIDS"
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
}T" -t filter -N ${'
              MOBILE_COUNT=0

              for IFACE_PATH in /sys/class/net/*; do
                [ -e "${'$'}IFACE_PATH" ] || continue
                IFACE="${'$'}{IFACE_PATH##*/}"

                case "${'$'}IFACE" in
                  wlan*|swlan*)
                    WIFI_COUNT=$((WIFI_COUNT + 1))
                    if [ "${'$'}WIFI_FLAG" = "1" ]; then
                      for UID in ${'$'}WIFI_UIDS; do
                        "${'$'}T" -t filter -A ${'$'}STAGE -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j DROP
                      done
                    fi
                    ;;
                  rmnet*|v4-rmnet*|v6-rmnet*|r_rmnet*|ccmni*|wwan*|pdp*|ccinet*)
                    MOBILE_COUNT=$((MOBILE_COUNT + 1))
                    if [ "${'$'}MOBILE_FLAG" = "1" ]; then
                      for UID in ${'$'}MOBILE_UIDS; do
                        "${'$'}T" -t filter -A ${'$'}STAGE -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j DROP
                      done
                    fi
                    ;;
                esac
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
              while "${'$'}T" -t filter -D OUTPUT -j ${'$'}CHAIN >/dev/null 2>&1; do :; done
              "${'$'}T" -t filter -F ${'$'}CHAIN >/dev/null 2>&1 || true
              "${'$'}T" -t filter -X ${'$'}CHAIN >/dev/null 2>&1 || true
              "${'$'}T" -t filter -E ${'$'}STAGE ${'$'}CHAIN
            }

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

            if ! "${'$'}IPT" -t filter -I OUTPUT 1 -j ${'$'}STAGE; then
              cleanup_stage "${'$'}IPT"
              cleanup_stage "${'$'}IP6T"
              echo "Could not activate IPv4 rules"
              exit 26
            fi
            if ! "${'$'}IP6T" -t filter -I OUTPUT 1 -j ${'$'}STAGE; then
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

            echo "Rules applied. Wi-Fi UIDs: ${'$'}WIFI_UIDS; mobile UIDs: ${'$'}MOBILE_UIDS"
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
}STAGE || {
                echo "Cannot create the temporary Lattice chain"
                return 1
              }

              WIFI_COUNT=0
              MOBILE_COUNT=0

              for IFACE_PATH in /sys/class/net/*; do
                [ -e "${'$'}IFACE_PATH" ] || continue
                IFACE="${'$'}{IFACE_PATH##*/}"

                case "${'$'}IFACE" in
                  wlan*|swlan*)
                    WIFI_COUNT=$((WIFI_COUNT + 1))
                    if [ "${'$'}WIFI_FLAG" = "1" ]; then
                      for UID in ${'$'}WIFI_UIDS; do
                        "${'$'}T" -t filter -A ${'$'}STAGE -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j DROP
                      done
                    fi
                    ;;
                  rmnet*|v4-rmnet*|v6-rmnet*|r_rmnet*|ccmni*|wwan*|pdp*|ccinet*)
                    MOBILE_COUNT=$((MOBILE_COUNT + 1))
                    if [ "${'$'}MOBILE_FLAG" = "1" ]; then
                      for UID in ${'$'}MOBILE_UIDS; do
                        "${'$'}T" -t filter -A ${'$'}STAGE -o "${'$'}IFACE" -m owner --uid-owner "${'$'}UID" -j DROP
                      done
                    fi
                    ;;
                esac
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
              while "${'$'}T" -t filter -D OUTPUT -j ${'$'}CHAIN >/dev/null 2>&1; do :; done
              "${'$'}T" -t filter -F ${'$'}CHAIN >/dev/null 2>&1 || true
              "${'$'}T" -t filter -X ${'$'}CHAIN >/dev/null 2>&1 || true
              "${'$'}T" -t filter -E ${'$'}STAGE ${'$'}CHAIN
            }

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

            if ! "${'$'}IPT" -t filter -I OUTPUT 1 -j ${'$'}STAGE; then
              cleanup_stage "${'$'}IPT"
              cleanup_stage "${'$'}IP6T"
              echo "Could not activate IPv4 rules"
              exit 26
            fi
            if ! "${'$'}IP6T" -t filter -I OUTPUT 1 -j ${'$'}STAGE; then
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

            echo "Rules applied. Wi-Fi UIDs: ${'$'}WIFI_UIDS; mobile UIDs: ${'$'}MOBILE_UIDS"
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
