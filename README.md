# Lattice Firewall

**A root-only, per-app Android firewall. No VPNService, no TUN interface, and no DNS proxy.**

Lattice Firewall is an early-alpha Android project built with Kotlin, Jetpack Compose, and Material 3 Expressive. It targets rooted Android devices using KernelSU / KernelSU Next through the standard `su` interface.

> **Status: unbuilt, untested alpha source.** This repository has not yet passed an Android compilation or real-device testing. Do not rely on it as your only network protection, and do not enable global blocking until you have tested recovery and disabling the firewall on your own device.

## Scope

- Root-only network filtering; no VPN-based filtering.
- Independent per-app Wi-Fi and mobile-data controls.
- Global Wi-Fi and mobile-data block controls in Settings, with per-app exceptions.
- Custom profiles, managed in Settings.
- Optional visibility of system apps.
- Recommended-app warnings and an optional online-updatable catalogue with offline fallback.
- Blocked-packet counters for troubleshooting (they show blocked attempts, not proven app dependencies).
- One master Quick Settings tile.
- Material 3 Expressive styling, dynamic colour, and expressive motion throughout.

## Build

The project uses Gradle Kotlin DSL and a version catalog. Open the root folder in Android Studio and sync it. A local Gradle installation can build the debug variant with:

```bash
gradle :app:assembleDebug
```

The output, if the build succeeds, is:

```text
app/build/outputs/apk/debug/app-debug.apk
```

The Android SDK / Gradle toolchain used by CI must match the compile SDK and plugin versions configured in `app/build.gradle.kts` and `gradle/libs.versions.toml`.

## Firewall implementation

The current backend invokes `su -c` and manages dedicated `LATTICE_*` chains in the IPv4 and IPv6 `filter/OUTPUT` tables. Rules match app UIDs using the Linux `owner` match and match egress interfaces to distinguish Wi-Fi and cellular traffic. The code does not start `VpnService` or create a TUN interface.

Configured interface prefixes currently include:

- Wi-Fi: `wlan+`, `swlan+`
- Cellular: `rmnet+`, `v4-rmnet+`, `v6-rmnet+`, `r_rmnet+`, `ccmni+`, `wwan+`, `pdp+`, `ccinet+`

These names are assumptions for common Android vendor configurations, not a guarantee for every ROM. In particular, validate the actual POCO F6 / HyperOS interface names before trusting mobile-data restrictions.

## Known limitations and safety notes

1. **Do not run alongside AFWall+ or another firewall manager** that also changes the `OUTPUT` chains. Multiple firewall managers can conflict.
2. The current backend uses `iptables` and `ip6tables` command interfaces. It does not yet contain an independent native `nft` implementation.
3. Both IPv4 and IPv6 tools and compatible owner/interface matches are required. Missing IPv6 support must be treated as incomplete filtering because IPv6 traffic could otherwise bypass rules.
4. Netfilter rules see UIDs, not package names. Packages sharing a UID cannot be controlled independently; exceptions can affect the entire shared-UID group.
5. The current global block is scoped to installed application UIDs (UID 10000 and above). It does not comprehensively firewall every Android system daemon below that range.
6. A separate VPN app may use a TUN interface. Lattice does not implement VPN/TUN filtering.
7. Packet counters indicate blocked traffic attempts. They do not establish that the traffic was a required dependency or that a particular app feature failed because of it.
8. Disable the firewall from the app or QS tile before uninstalling it. Test that disabling removes only Lattice's own chains and restores access.
9. Android multi-user/work-profile behavior has not been validated.
10. No APK has been compiled or tested on a POCO F6 / HyperOS / KernelSU device yet.

## First device-test checklist

Before enabling global blocks on a daily-use device:

- Grant root access to Lattice in KernelSU / KernelSU Next.
- Confirm `iptables`, `ip6tables`, and the owner match are available.
- Inspect `/sys/class/net` and verify the Wi-Fi and cellular interface names match the configured prefixes.
- Test one app blocked on Wi-Fi while still allowed on cellular data.
- Test one app blocked on cellular data while still allowed on Wi-Fi.
- Repeat with IPv4 and IPv6 traffic.
- Test global block plus one exception.
- Test profile switching, reboot restoration, package install/remove updates, and the QS tile.
- Confirm disabling the firewall restores connectivity.
- Keep a recovery method available before testing.

## Repository layout

```text
app/src/main/java/dev/lattice/firewall/
  data/        app catalogue, profiles, recommendations, persistence
  firewall/    root-only iptables / ip6tables rules
  receivers/   boot and package-change rule restoration
  tile/        master Quick Settings tile
  ui/          Material 3 Expressive interface
catalog/       bundled recommended-system-app catalogue
.github/       Android build workflow
```

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).
