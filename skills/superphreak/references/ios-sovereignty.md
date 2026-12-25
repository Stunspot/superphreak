# iOS Sovereignty Reference (Stock, Non-Jailbroken)

SuperPhreak treats iPhone and iPad as first-class citizens without jailbreaks, Xcode, or fragile exploit tweaks, pairing Tier-0 pure-Python Apple parsers with live `pymobiledevice3` USB execution (`IosMuscle`).

## Live Execution & Evidence Engines on Stock iOS

1. **Live Wire-Level Tracker Sniffer (`ios_sniff_live_trackers` / `superphreak ios sniff <UDID>`):**
   - Runs a bounded live capture over Apple's `com.apple.pcapd` via `pymobiledevice3 pcap`, decodes **Apple PKTAP per-process attribution** (including Darwin cellular `DLT_RAW = 12`) alongside DNS queries and TLS ClientHello SNI, matches against tracker domains, and optionally installs an Encrypted DNS `.mobileconfig` profile in one shot (`--auto-dns mullvad-adblock`).
2. **Multi-Payload Sovereignty `.mobileconfig` Forge & USB Install (`ios_forge_sovereignty_profile` / `superphreak ios profile`):**
   - Generates an inspectable Apple XML plist combining `com.apple.dnsSettings.managed` (Quad9, Mullvad Adblock, AdGuard, NextDNS, Control D, or custom DoH/DoT with Wi-Fi SSID exclusions) and `com.apple.applicationaccess` anti-telemetry/ad-tracking/lockscreen/USB-restricted-mode keys.
   - Pass `--udid <UDID> --install` to push directly over USB via `pymobiledevice3 profile install` with pre-flight standalone `undo.sh` / `undo.ps1` and `undo_transaction` rollback (`pymobiledevice3 profile remove`).
3. **Honest Storage Cache Ranking, AFC Media & Crash Cleaner (`ios_audit_storage_and_crashes` / `superphreak ios storage <UDID>`):**
   - Calls `pymobiledevice3 apps list --calculate-sizes` to rank every installed User app by exact `DynamicDiskUsage` (caches & documents MB) and `StaticDiskUsage` (binary MB)—so the user sees exactly which bloated social/messaging app is squatting on 14 GB of cache.
   - Inspects AFC media directories (`/DCIM`, `/Downloads`, `/Recordings`) and pulls, parses (`inspect_ios_ips`), and optionally clears (`--clear-crashes`) `.ips` crash logs.
4. **Real SQLite `TCC.db` Permission Audit (`ios_audit_backup_tcc` / `superphreak ios tcc-backup <DIR>`):**
   - Queries Apple's actual `HomeDomain:Library/TCC/TCC.db` from a local unencrypted backup (with strict hex `fileID` + path-containment validation) to expose every app granted Camera, Microphone, Contacts, Photos, Calendar, Reminders, Bluetooth, or Motion access.
5. **Apple App Privacy Report (`audit_ios_privacy_report` / `superphreak ios-report <NDJSON>`):**
   - Works completely offline on Apple's 7-day `App_Privacy_Report_*.ndjson` export, surfacing `domainType == 1` cross-app trackers, background `AppInitiated` traffic, and deduplicated TCC sensor access timelines.
6. **SpringBoard Home Screen Backup & Calm Declutter (`ios_backup_springboard`, `ios_declutter_springboard`):**
   - Snapshots the iPhone's exact icon & folder layout via `springboard state get`, then moves distracting social/shopping apps off Home Screen pages into a Quarantine folder via `springboard state set` (always writing a restorable JSON backup first!).
7. **Batch USB App Removal & Amnesty MVT Spyware Forensics:**
   - `ios_uninstall_batch` removes user-selected apps through Brick Guard (protecting `find_my_iphone`, `apple_pay`, `carplay`, etc.).
   - `tools_run_mvt` (`superphreak tools mvt ios --backup-dir <DIR>`) invokes `mvt-ios check-backup` directly and ingests any `*_detected.json` IOC hits.

## Honest Safe-Lane Boundaries
- iOS 17+ developer services requiring an Apple RemoteXPC/RSD tunnel rely on the user starting `pymobiledevice3 remote tunneld`; SuperPhreak never silently elevates privileges or spawns hidden daemons.
- Stock iOS restricts arbitrary USB writes to Settings.app toggles; SuperPhreak uses signed/inspectable `.mobileconfig` payloads and version-clean guided checklists (`ios.hardening.day1_privacy`, `ios.ux.calm_phone_focus`, `ios.lifecycle.resale_wipe_checklist`) instead of exploit-based MobileGestalt tampering.
