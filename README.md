# Lattice Firewall

**A root-only, per-app Android firewall. No VPNService, no TUN interface, and no DNS proxy.**

Lattice Firewall is an early-alpha Android project built with Kotlin, Jetpack Compose, and Material 3 Expressive. It targets rooted Android devices using KernelSU / KernelSU Next through the standard `su` interface.

> **Status: alpha04.** GitHub Actions built and signed both debug and non-debuggable release APKs; APK signature verification passed. The alpha signing key is stored in the default-branch Actions cache for future manual builds. This is a test key, not a Play Store or production signing key. Global and per-app filtering still require live testing on POCO F6 / HyperOS / KernelSU. Do not rely on this alpha as your only network protection.

## Finalized scope

- Root-only network filtering; no VPN-based filtering.
- Independent per-app Wi-Fi and mobile-data controls.
- Global Wi-Fi and mobile-data block controls in Settings, with per-app exceptions.
- Custom profiles created, named, saved, and switched in Settings.
- Optional visibility and control of system apps.
- A curated recommended-app catalogue with offline fallback and optional online updates.
- Blocked-attempt counters to help identify UIDs that generated traffic blocked by Lattice.
- One master Quick Settings tile for firewall on/off.
- Material 3 Expressive styling, dynamic colour, and expressive motion.

## Build

The project uses Gradle Kotlin DSL and a version catalog. Its configured toolchain is:

- JDK 17
- Android Gradle Plugin 9.4.1
- Gradle 9.8.1
- Android SDK platform 37.2 / Build Tools 36.0.0
- Kotlin 2.5.0
- Jetpack Compose 1.13.1 and Material 3 1.5.0

Install the matching Android SDK and JDK 17, configure `ANDROID_HOME`, then run the bundled Gradle wrapper. The CI workflow also builds both variants:

```bash
# Linux / macOS
./gradlew :app:assembleDebug :app:assembleRelease

# Windows
gradlew.bat :app:assembleDebug :app:assembleRelease
```

The expected outputs, if compilation succeeds, are:

```text
app/build/outputs/apk/release/app-release.apk  # release variant
app/build/outputs/apk/debug/app-debug.apk    # debug variant
```

The repository includes the Gradle wrapper launcher and JAR; the wrapper downloads the configured Gradle 9.8.1 distribution. The release variant is signed by the cache-managed Lattice alpha test key through `apksigner`. It is not a production/Play signing key. Preserve the CI signing-key cache on the persistent build branch; losing it means future APKs will have a different signing identity and may require uninstalling the previous build.

## Firewall implementation

The backend invokes `su -c` and manages dedicated `LATTICE_*` chains in the IPv4 and IPv6 `filter/OUTPUT` tables. Rules match app UIDs using the Linux `owner` match. Wi-Fi and cellular interface names are discovered from Android `ConnectivityManager` link properties, with interface-name-family fallbacks for rooted ROMs. The app does not start `VpnService`, create a TUN interface, or run a DNS proxy.

At rule-application time the backend enumerates `/sys/class/net` and classifies these interface-name families:

- Wi-Fi: `wlan*`, `swlan*`
- Cellular: `rmnet*`, `v4-rmnet*`, `v6-rmnet*`, `r_rmnet*`, `ccmni*`, `wwan*`, `pdp*`, `ccinet*`

When a requested network type has no matching interface, rule application fails rather than claiming that traffic is blocked. Interface names still vary by device and ROM; confirm the POCO F6 / HyperOS names before trusting the restrictions.

## Dependency assistant: what it can and cannot tell you

The assistant combines a small curated advisory list with Netfilter counters. Counters identify a UID whose traffic was blocked. They do **not** reveal Android IPC relationships, prove that another app depends on that UID, or establish that a feature failed because of the block. Recommendation notes are warnings to help testing, not confirmed dependency declarations.

The bundled list includes common Android/Google components. It can be updated from the repository's JSON catalogue and is cached for offline use.

## Known limitations and safety notes

1. Do not run Lattice alongside AFWall+ or another firewall manager that also modifies the `OUTPUT` chains.
2. The current backend uses `iptables` and `ip6tables`; it does not have an independent native `nft` backend. Individual blocks use exact UID rules. Global Wi-Fi/mobile blocks use one owner-UID range DROP rule per matching egress interface, preceded by explicit UID `RETURN` exceptions. This avoids generating one DROP rule for every installed app. The range targets app UIDs from 10000 upward; core Android UIDs below 10000 remain outside the global app block.
3. Both IPv4 and IPv6 command tools and compatible owner/interface matches are required. Missing IPv6 support is treated as incomplete filtering.
4. Netfilter rules see UIDs, not package names. Packages sharing a UID cannot be controlled independently; an exception affects the whole shared-UID group.
5. Android core processes with UIDs below 10000 are not covered by the app-UID rules.
6. A separate VPN app may route traffic through a TUN interface. Lattice does not filter VPN/TUN traffic.
7. Work-profile and multi-user behavior have not been validated.
8. The root backend and interface classification have not been tested on a POCO F6 / HyperOS / KernelSU device.
9. Disable the firewall from the app or QS tile before uninstalling it. Verify that disabling removes only Lattice's own chains and restores connectivity.
10. Keep a recovery method available before testing any global block.

## First device-test checklist

Before using global blocks on a daily-use device:

- Grant root access to Lattice in KernelSU / KernelSU Next.
- Confirm `iptables`, `ip6tables`, and the owner match are available.
- Compare `/sys/class/net` on the device with the supported interface-name families above.
- Test one app blocked on Wi-Fi while still allowed on cellular data.
- Test one app blocked on cellular data while still allowed on Wi-Fi.
- Repeat with IPv4 and IPv6 traffic.
- Test global block plus an individual app exception.
- Test profile switching, reboot restoration, package install/remove updates, and the QS tile.
- Confirm disabling the firewall restores connectivity.

## Repository layout

```text
app/src/main/java/dev/lattice/firewall/
  data/        app catalogue, profiles, recommendations, persistence
  firewall/    root-only iptables / ip6tables rules
  receivers/   boot and package-change rule restoration
  tile/        master Quick Settings tile
  ui/          Material 3 Expressive interface
catalog/       bundled recommended-system-app catalogue
```

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).
