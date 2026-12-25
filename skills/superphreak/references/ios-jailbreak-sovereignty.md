# Jailbroken iOS Sovereignty Reference (Rootless `/var/jb`, Roothide & Rootful `/`)

SuperPhreak provides competent, Brick-Guard-protected, reversible management for **people who already own a jailbroken iPhone or iPad** (Dopamine, palera1n, checkra1n, Taurine, unc0ver). **Non-negotiable boundary:** SuperPhreak never ships jailbreak exploits, never bypasses Activation Lock or Apple security checks, and never touches piracy repos or cracked packages.

## Connect safely via OpenSSH (USB Tunnel or LAN)

- **Key-based OpenSSH only (`BatchMode=yes`):** SuperPhreak never stores or transmits SSH passwords on the command line. Always verify you have changed both `root` and `mobile` passwords away from legacy `alpine` and installed your SSH public key into `~/.ssh/authorized_keys`.
- **Over USB (no Wi-Fi IP needed):** Start a local tunnel via `superphreak ios-jb tunnel <UDID> --local-port 2222` (uses `pymobiledevice3 usbmux forward` or `iproxy`), then target `mobile@127.0.0.1:2222` or `root@127.0.0.1:2222`.
- **Auto-detected topology:** Every `ios_jb_*` tool automatically detects whether the device runs modern **rootless** (`/var/jb`, Dopamine/palera1n-rootless, Procursus), **roothide** (`.jbroot-*`), or legacy **rootful** (`/`) plus the tweak injector (`ElleKit`, `libhooker`, `Substitute`, `Substrate`).

## Execution capabilities (`superphreak ios-jb ...` / `ios_jb` MCP family)

1. **Full Audit (`ios_jb_audit_device` / `ios-jb audit`):** Probes topology, active vs. disabled `.dylib` tweaks, installed `dpkg` count, APT repo hygiene (flags insecure `http://` & duplicate sources), `/etc/hosts` blocklist state, and disk usage.
2. **Tweak `.dylib` Toggling (`ios_jb_list_tweaks`, `ios_jb_toggle_tweak`):** Inspects each tweak's `.plist` `Filter.Bundles` (flagging heavy global `com.apple.UIKit` injectors) and reversibly toggles `.dylib` <-> `.dylib.disabled` (iCleaner Pro mechanism) with standalone `undo.sh` / `undo.ps1` and optional `--respring`. Hard-blocks disabling core tweak loaders (`ElleKit`, `SubstrateLoader`, `libhooker`, `Substitute`, `TweakInject`).
3. **Crash-to-Tweak Blame Triage (`ios_jb_crash_triage` / `ios-jb crash-triage`):** Parses recent `/var/mobile/Library/Logs/CrashReporter/*.ips` crash logs over SSH and cross-references `faultingThread` stack frames and `usedImages` against installed `DynamicLibraries` tweaks, outputting a ranked **Suspect Tweak Blame Leaderboard** (distinguishing direct `faulting_thread_hits` from weaker `loaded_only_hits`).
4. **APT / `dpkg` Maintenance & Setup Backup (`ios_jb_list_packages`, `ios_jb_remove_packages`, `ios_jb_upgrade_packages`, `ios_jb_audit_repos`, `ios_jb_backup_setup`):**
   - Brick Guard hard-blocks removing essential bootstrap & SSH recovery packages (`dpkg`, `apt`, `base`, `coreutils`, `bash`, `zsh`, `openssh-server`, `ellekit`, `mobilesubstrate`, `uikittools`, `sileo`, `zebra`, `procursus-keyring`, etc.).
   - `backup-setup` exports a portable JSON manifest of topology, APT repos, installed packages, and tweak states.
5. **Rootless-SSV-Safe LaunchDaemon Control (`ios_jb_list_daemons`, `ios_jb_toggle_daemon`):**
   - Never touches sealed `/System/Library/LaunchDaemons/*.plist` on rootless SSV builds—uses Apple's native persistent `launchctl disable|enable system/<label>` with standalone Undo scripts and `undo_transaction` replay.
   - Hard-blocks boot-critical Apple & SSH daemons (`SpringBoard`, `backboardd`, `CommCenter`, `securityd`, `lockdownd`, `cfprefsd`, `mDNSResponder`, `runningboardd`, `tccd`, `keybagd`, `apsd`, `sshd`, etc.) plus capability-protected daemons (`icloud_sync` -> `cloudd`/`bird`/`cloudphotod`, `find_my_iphone` -> `findmydeviced`/`fmfd`/`searchpartyd`, `apple_pay` -> `passd`/`nfcd`, `imessage_facetime` -> `identityservicesd`/`imagent`).
   - Curated safe optional telemetry/OTA daemons: `com.apple.analyticsd`, `com.apple.SubmitDiagInfo`, `com.apple.mobile.softwareupdated`, `com.apple.OTACrashCopier`, `com.apple.DiagnosticReportCleanUp`, `com.apple.gamed`, `com.apple.tipsd`, `com.apple.parsec-fbf`.
6. **Honest iCleaner-Class Storage Cleaner (`ios_jb_deep_clean` / `ios-jb clean`):** Dry-run by default; cleans strictly allowlisted `<jb_root>/var/cache/apt/archives/*.deb`, `/var/mobile/Library/Logs/CrashReporter/*.ips`, and opt-in UUID-validated app container `Library/Caches` & `tmp`, while surfacing non-Apple preference `.plist` files read-only. Never touches Photos, Messages, Notes, or Keychain.
7. **Managed Hosts Blocker, Choicy Injection Control & Power Actions (`ios_jb_hosts_blocker`, `ios_jb_choicy`, `ios_jb_power_action`):**
   - Writes/restores a cleanly delimited `# >>> SUPERPHREAK BLOCKLIST START/END` block without touching `localhost` or custom entries.
   - Audits or toggles per-app `tweakInjectionDisabled` inside Choicy (`com.opa334.choicyprefs.plist`) to keep banking apps stable and reduce battery drain, backing up the original plist for one-click Undo.
   - Explicit `respring` (`sbreload`), `uicache -a`, and `launchctl reboot userspace` strictly on user request.
