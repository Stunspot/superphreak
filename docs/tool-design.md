# SuperPhreak Tool Design & Contracts

## Inward dependency flow

Dependencies flow strictly inward: `adapters (cli, mcp_server, deck)` -> `engines (android_muscle, ios_muscle, ios_jb_muscle, tools_manager)` & `application` -> `providers / parsers / ledger` -> `domain`. No provider command syntax or MCP transport boilerplate leaks into `domain/`.

## Evidence discipline

Every observation, tool installation, and device mutation returns a canonical `EvidenceRecord`:
- **Content-addressed identity:** `evidence_id` (`ev-<16-hex>`) derived from the SHA-256 of canonical `(operation, subject, producer, claim_basis, coverage, mutates_target, limitations, unknowns, normalized_result)`.
- **Epistemic separation:** `claim_basis` (`observed` | `derived` | `inferred` | `unknown`) and `coverage` (`complete` | `partial` | `unknown`) stay explicit. Static APK DEX presence never claims observed network transmission; `faulting_thread_hits` in jailbreak crash triage stays distinct from weaker `loaded_only_hits`; absent or restricted fields stay in `unknowns`/`limitations`.
- **Summary-first paging:** Large tool results default to `detail="summary"` returning `parent_evidence_id`, collection totals, and top samples while retaining the complete record in SQLite (`ledger.sqlite3`). Call `inspect_evidence_view` with `collection`, `offset`, `limit`, and `query` to drill down without re-running device commands.

## Tool families and compact schemas

SuperPhreak v1.0.0 ships **72 surgical tools across 8 families**:
- `core` (5): `doctor`, `list_devices`, `list_recipes`, `list_presets`, `list_capabilities`
- `android` (21): live audits, package/setting inspection, `android_debloat_batch`, `android_freeze_app`/`unfreeze_app`, `android_scan_trackers`, `android_cage_app`/`uncage_app`, `android_deep_clean_scan`/`execute_clean`, `android_find_dormant_apps`, `android_audit_battery_hogs`, `android_apply_ui_tweaks`, `android_audit_notifications`, `android_set_default_role`, `android_audit_supply_chain`, `android_dump_ui_tree`, `android_fix_glitch`
- `ios` (11): stock non-jailbreak live audits, battery cycles/health, profile listing, `.mobileconfig` generators, `ios_sniff_live_trackers`, `ios_forge_sovereignty_profile`, `ios_audit_storage_and_crashes`, `ios_audit_backup_tcc`, `ios_backup_springboard`, `ios_declutter_springboard`, `ios_uninstall_batch`
- `ios_jb` (15): already-jailbroken iOS over key-based OpenSSH (rootless `/var/jb`, roothide, & rootful `/`): `ios_jb_audit_device`, `ios_jb_list_tweaks`, `ios_jb_toggle_tweak`, `ios_jb_crash_triage`, `ios_jb_list_packages`, `ios_jb_remove_packages`, `ios_jb_upgrade_packages`, `ios_jb_audit_repos`, `ios_jb_backup_setup`, `ios_jb_list_daemons`, `ios_jb_toggle_daemon`, `ios_jb_deep_clean`, `ios_jb_hosts_blocker`, `ios_jb_choicy`, `ios_jb_power_action`
- `artifacts` (6): offline pure-Python `inspect_apk_static`, `audit_ios_privacy_report`, `inspect_pcap_trackers`, `inspect_ios_ips`, `inspect_ios_backup`, `inspect_mobileconfig`
- `sovereignty` (5): `plan_remediation`, `apply_remediation`, `undo_transaction`, `check_ota_drift`, `prepare_handoff`
- `tools` (6): `tools_status`, `tools_install_host`, `tools_bootstrap_android_kit`, `tools_export_obtainium`, `tools_run_mvt`, `tools_run_rea`
- `ledger` (3): `list_evidence`, `inspect_evidence_view`, `list_transactions`

Filterable via `SUPERPHREAK_MCP_TOOL_FAMILIES` and selectable between `compact` (default) and `full` input schemas via `SUPERPHREAK_MCP_SCHEMA_PROFILE`.

## Brick Guard, execution safety, and full rollback invariants

1. Every mutating plan, Android batch debloat/freeze/Spyware Cage/UI switchboard change, stock iOS uninstall, and jailbroken iOS dpkg removal/LaunchDaemon toggle/tweak toggle/Choicy toggle passes `domain.brick_guard.evaluate_actions` before execution.
2. Hard-blocked traps include:
   - Android boot-critical packages, Xiaomi MIUI/HyperOS bootloop traps (`com.miui.securitycenter`, `com.xiaomi.finddevice`), sole enabled launcher, out-of-range DPI/animation/font/refresh-rate values.
   - Jailbroken iOS boot-critical Apple & SSH LaunchDaemons (`com.apple.SpringBoard`, `com.apple.backboardd`, `com.apple.CommCenter`, `com.apple.securityd`, `com.apple.lockdownd`, `com.apple.tccd`, `com.apple.apsd`, `com.openssh.sshd`, etc.), core `dpkg` bootstrap packages (`dpkg`, `apt`, `base`, `coreutils`, `openssh-server`, `ellekit`, `mobilesubstrate`, `uikittools`, `sileo`, etc.), and core tweak loaders (`ElleKit`, `SubstrateLoader`, `libhooker`, `Substitute`, `TweakInject`).
   - Every package, bundle ID, or daemon protected by user-declared capabilities (`android_auto`, `banking_play_integrity`, `galaxy_watch`, `rcs_messaging`, `find_my_iphone`, `icloud_sync`, `carplay`, `apple_pay`, `imessage_facetime`, `jailbreak_recovery`).
3. Every remote `adb shell` and `ssh` free-form argument is validated against strict `\Z`-anchored regexes and POSIX-single-quoted (`android_shell_quote` / `posix_sh_quote`), with OpenSSH using `BatchMode=yes`, explicit `--`, and zero password storage. All downloaded zips/tar.gz archives, GitHub release tags/assets, pulled APKs, app cache containers, and iOS `Manifest.db` `TCC.db` `fileID`s enforce strict path containment.
4. Before the first mutation executes, `ledger.transactions.prepare_transaction_artifacts` captures prior state (Android settings, AppOps, prior Doze whitelist membership, dark mode, prior DPI override, active nav overlay; jailbroken iOS hosts & Choicy plist backups) and writes `transaction.json`, `undo.sh`, and `undo.ps1` (UTF-8 BOM, escaping all five PowerShell single-quote delimiters) covering Android (`install_existing`, `enable_package`, settings, AppOps, DPI, `set_standby_bucket`, `restore_doze_whitelist`, `remove_netpolicy_bg_blacklist`, `set_dark_mode`, `set_nav_overlay`), stock iOS (`remove_ios_profile`), and jailbroken iOS (`jb_toggle_tweak`, `jb_toggle_daemon`, `jb_install_dpkg`, `jb_restore_hosts`, `jb_restore_choicy`). Partial failures trim Undo scripts strictly to executed actions and always persist transaction custody.
