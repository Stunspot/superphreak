# Android Sovereignty Reference

## Non-root leverage via ADB (`AndroidMuscle` + `ToolsManager`)

SuperPhreak requires **zero root** and **never unlocks bootloaders**. Enable USB Debugging (or Android 11+ Wireless Debugging) and check readiness with `doctor` + `list_devices` (or install official Platform Tools via `superphreak tools install adb`).

### 1. Multi-OEM Bloatware Ripper & App Freezer
- `android_debloat_batch` (`superphreak android debloat <SERIAL> [--oem samsung|xiaomi|meta|carrier|...] [--tier recommended|advanced] [--execute]`): classifies live packages against ~105+ built-in multi-OEM rules + any user-synced UAD-NG feed, runs every candidate through **Brick Guard**, writes standalone `undo.sh` / `undo.ps1`, and executes reversible `pm uninstall --user 0` (revert: `cmd package install-existing --user 0`) or `pm disable-user --user 0` (revert: `pm enable --user 0`).
- `android_freeze_app` / `android_unfreeze_app` (`superphreak android freeze <SERIAL> <PKG>`): uses `pm suspend --user 0` to gray out and freeze occasional spyware apps cleanly (or `--mode disable`).
- **Brick Guard traps:** Hard-blocks `com.miui.securitycenter`, `com.xiaomi.finddevice`, `com.android.systemui`, `com.android.permissioncontroller`, `com.android.webview`, the sole enabled launcher, and every dependency of user-declared capabilities (`android_auto`, `banking_play_integrity`, `galaxy_watch`, `rcs_messaging`, `work_profile`, etc.).

### 2. Live Tracker Hunter & 5-Layer Spyware Cage
- `android_scan_trackers` (`superphreak android scan-trackers <SERIAL>`): pulls installed third-party APKs over ADB into a SHA-256 local cache, runs pure-Python DEX + binary AXML + `dumpsys package` tracker component analysis, and ranks a **Spyware Leaderboard**.
- `android_cage_app` (`superphreak android cage <SERIAL> <PKG> [--level balanced|strict]`): locks down a keep-installed spyware app across five layers—**AppOps** (`RUN_ANY_IN_BACKGROUND`, `RUN_IN_BACKGROUND`, `WAKE_LOCK`, `READ_CLIPBOARD`, `ACCESS_BACKGROUND_LOCATION`, plus strict extras), **App Standby Bucket** (`am set-standby-bucket <pkg> restricted`), **Doze whitelist strip** (`dumpsys deviceidle whitelist -<pkg>`), **NetPolicy background network UID blacklist** (`cmd netpolicy add restrict-background-blacklist <uid>`), and **`am force-stop`**—with full Undo script + `undo_transaction` revert coverage. Release via `android_uncage_app` or `undo_transaction`.

### 3. Honest CCleaner & App Maintenance (Zero RAM-Booster Snake Oil)
- `android_deep_clean_scan` & `android_execute_clean` (`superphreak android clean <SERIAL> [--execute]`): profiles top `/sdcard` folders via `du -ks`, finds size-ranked uninstalled app corpses under `/sdcard/Android/{data,obb,media}`, orphan `.apk`/`.apks`/`.xapk` installers in `/sdcard/Download`, and >50MB files, then deletes strictly allowlisted targets (POSIX-quoted for remote `/system/bin/sh`) plus `/sdcard/DCIM/.thumbnails` and runs `pm trim-caches 10G`.
- `android_find_dormant_apps` (`superphreak android dormant <SERIAL> --days 90`): parses `dumpsys usagestats` `lastTimeUsed` timestamps.
- `android_audit_battery_hogs` (`superphreak android battery <SERIAL>`): parses Doze whitelist exemptions and `dumpsys batterystats --charged` wakelocks.
- `android_audit_notifications` & `android_audit_supply_chain`: ranks noisy notification spammers (`dumpsys notification --noredact`) and flags sideloaded apps + granted high-risk permissions.

### 4. Full UI/UX Switchboard, Roles & Untethered FOSS Kit
- `android_apply_ui_tweaks` (`superphreak android ui <SERIAL> ...`): snaps animations (`0.5x`/`0.0x`), sets bounded DPI (`160..720` or `reset`), font scale (`0.75..1.50`), refresh rate (`60`/`90`/`120`/`144`Hz), dark mode (`cmd uimode night`), monochrome grayscale, Night Light, screen timeout, haptics, touch sounds, status-bar clock seconds, battery %, additive `secure/icon_blacklist`, gestural/3-button navigation overlays, lockscreen private notifications, and Private DNS (`mullvad`, `quad9`, `adguard`, `cloudflare`, custom DoT)—all guarded and Undo-recorded.
- `android_set_default_role` (`superphreak android role <SERIAL> browser|home|sms|dialer|assistant <PKG>`): switches default roles via `cmd role add-role-holder`.
- `tools_bootstrap_android_kit` (`superphreak android bootstrap-kit <SERIAL>`): downloads official GitHub APKs for **Shizuku**, **Canta**, **SD Maid SE**, **RethinkDNS**, **App Manager**, **Obtainium**, **Hail**, and **Olauncher**, verifies SHA-256, installs via `adb install -r`, and starts Shizuku over USB so the user retains untethered on-device sovereignty.
- Direct upstream execution: `superphreak tools rea <APK>`, `superphreak tools mvt android --serial <SERIAL>`, and `superphreak tools scrcpy <SERIAL>`.
