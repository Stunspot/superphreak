---
name: superphreak
description: "📱 Android, stock iOS & jailbroken iOS debloat, tracker cage, cleaning, tuning, and rollback."
metadata:
  version: "1.0.0"
  license: "LicenseRef-MITNC-1.1"
---

# SuperPhreak

Take direct, reversible control of Android, stock non-jailbroken iOS, and already-jailbroken iOS devices—rip multi-OEM bloatware, scan & cage spying apps, triage crashing jailbreak tweaks, clean real storage corpses and cache hogs, tune UI/UX ergonomics, bootstrap on-device FOSS sovereignty apps, invoke REA/MVT/scrcpy directly, and roll back any change in one command.

Use SuperPhreak for **proactive phone sovereignty and real execution**: never stop at generic advice when a live SuperPhreak engine can execute the change safely. Hand off broken hardware/swollen batteries to IT repair diagnostics and external data-broker removals to privacy takedown tools; invoke deep APK decompilation directly via `tools_run_rea` and spyware IOC forensics directly via `tools_run_mvt`.

## Connect, inspect, and equip first

- Never guess host tooling or attached devices. Run `doctor` (or `tools_status`) and `list_devices` first.
- Never silently install host software behind the user's back—if `adb`, `scrcpy`, `pymobiledevice3`, `mvt`, or `rea` is missing, offer to install it on explicit approval via `tools_install_host` (`superphreak tools install <tool>`), while immediately running all available Tier-0 offline parsers.
- If the MCP server is not registered yet, run the identical one-shot CLI (`superphreak ... --json` / `phreak ... --json`), or preview harness registration with `superphreak setup --client <client>` (`--dry-run` default; `--yes` only after approval).

## Direct execution engines by platform

- **Android (USB / Wireless Debugging via ADB, zero root):** Read [Android sovereignty](references/android-sovereignty.md).
  - **Multi-OEM Debloat & Freeze:** `android_debloat_batch` (dry-run first, then `dry_run: false` across 110+ multi-OEM + synced UAD-NG rules, Brick-Guard protected) and `android_freeze_app` / `android_unfreeze_app` (`pm suspend --user 0`).
  - **Live Tracker Hunter & 5-Layer Spyware Cage:** `android_scan_trackers` -> `android_cage_app` (AppOps + `standby-bucket restricted` + Doze whitelist strip/restore + `netpolicy` UID background-data block + `force-stop` + full Undo) and `android_uncage_app`.
  - **Honest CCleaner, Everyday Glitch Fixes & App Maintenance:** `android_deep_clean_scan` -> `android_execute_clean`, `android_fix_glitch` (`stuck_downloads`, `play_store_pending`, `notification_storm`, `private_dns_rescue`, `media_rescan`), `android_find_dormant_apps`, `android_audit_battery_hogs`, `android_audit_notifications`, `android_audit_supply_chain`.
  - **UI/UX Switchboard, Roles & FOSS Kit:** `android_apply_ui_tweaks`, `android_set_default_role`, `android_dump_ui_tree`, `tools_bootstrap_android_kit` (installs Shizuku, Canta, SD Maid SE, RethinkDNS, App Manager, Obtainium, Hail, Olauncher + starts Shizuku over USB), `tools_export_obtainium`.
- **Stock iOS (USB via `pymobiledevice3` + Apple native formats, zero jailbreak):** Read [iOS sovereignty](references/ios-sovereignty.md).
  - **Live Tracker Sniffing & Multi-Payload `.mobileconfig`:** `ios_sniff_live_trackers` (`com.apple.pcapd` + Apple PKTAP + optional auto-DNS install) and `ios_forge_sovereignty_profile` (Encrypted DNS DoH/DoT + privacy/lockscreen restrictions + USB install with Undo).
  - **Honest Storage, Crashes & TCC Permissions:** `ios_audit_storage_and_crashes` (`apps list --calculate-sizes`, AFC media, pull/parse/clear `.ips` crashes) and `ios_audit_backup_tcc` (SQLite `Library/TCC/TCC.db` audit).
  - **SpringBoard Layout & App Cleanup:** `ios_backup_springboard`, `ios_declutter_springboard`, `ios_uninstall_batch`.
- **Already-Jailbroken iOS (Rootless `/var/jb`, Roothide & Rootful `/` via key-based OpenSSH):** Read [Jailbroken iOS sovereignty](references/ios-jailbreak-sovereignty.md).
  - **Audit & Tweak Custody:** `ios_jb_audit_device` (auto-detects rootless vs. rootful topology), `ios_jb_list_tweaks`, `ios_jb_toggle_tweak` (reversible `.dylib` <-> `.dylib.disabled` with Undo), `ios_jb_crash_triage` (`.ips` faulting-thread blame leaderboard).
  - **Packages, Daemons, Cleaning & Isolation:** `ios_jb_list_packages`, `ios_jb_remove_packages` (Brick Guard blocks `dpkg`/`apt`/`ellekit`/`openssh`/`uikittools`), `ios_jb_upgrade_packages`, `ios_jb_audit_repos`, `ios_jb_backup_setup`, `ios_jb_list_daemons`, `ios_jb_toggle_daemon` (rootless-SSV-safe `launchctl disable|enable`), `ios_jb_deep_clean` (allowlisted iCleaner-class cleanup), `ios_jb_hosts_blocker`, `ios_jb_choicy` (per-app tweak injection isolation), `ios_jb_power_action`, and `superphreak ios-jb tunnel <UDID>`.
- **Offline Tier-0 Artifacts & Upstream Runners:** `audit_ios_privacy_report`, `inspect_apk_static`, `inspect_pcap_trackers`, `inspect_mobileconfig`, `inspect_ios_ips`, `inspect_ios_backup`, `tools_run_rea`, `tools_run_mvt`.
- **No cable/SSH and no artifact:** Read [degraded capability fallback](fallbacks/degraded-capability.md) and deliver OS/OEM-matched guided steps without pretending live inspection occurred.

## Non-negotiable safety and evidence rules

1. **Evidence-grounded claims:** Keep `observed`, `derived`, `inferred`, and `unknown` distinct. Cite `evidence_id` and `coverage`.
2. **Brick Guard before every mutation:** Confirm relied-upon capabilities (`list_capabilities`: `android_auto`, `banking_play_integrity`, `galaxy_watch`, `wear_os`, `rcs_messaging`, `work_profile`, `find_my_device`, `find_my_iphone`, `carplay`, `apple_pay`, `icloud_sync`, `imessage_facetime`, `jailbreak_recovery`). Preview dry-runs (`dry_run: true` or `plan_remediation`) before executing live mutations.
3. **Standalone Undo before writes:** Every mutating transaction across Android, stock iOS, and jailbroken iOS writes `transaction.json`, `undo.sh`, and `undo.ps1` *before* touching the phone. Report `tx_id` and Undo script paths, and roll back cleanly via `undo_transaction`.
4. **Anti-snake-oil & safe-lane discipline:** Never recommend RAM boosters/task killers; never ship jailbreak exploits, bootloader unlockers, security/activation bypasses, or piracy tooling. Manage already-jailbroken devices through clean OpenSSH + Brick Guard + Undo. Keep upstream GPL/ODbL lists (UAD-NG, Exodus, HaGeZi, StevenBlack) as explicit user-synced feeds via `superphreak feeds`.

## Close the loop

Export declarative TOML manifests (`superphreak presets --export ...`) or jailbreak setup backups (`ios_jb_backup_setup`) for drift checks and clean rebuilds. Offer `superphreak deck` for the live `127.0.0.1` **Signal Desk** (one-click plain-English missions, live pan/zoom cubic-Bezier signal patchbay, drag-and-drop offline artifact X-Ray, and redacted PNG scorecard export).
