<div align="center">

<a href="https://stunspot.github.io/superphreak/">
  <img src="docs/media/hero-xray-trunkline.png" alt="SuperPhreak Signal Desk — Live local X-Ray of Android and iPhone apps phoning ad brokers" width="100%" />
</a>

# SuperPhreak

### Own the phone you paid $1,000 for.

**Local-only X-Ray, reversible debloat, tracker cage, photo EXIF scrubber, local SMS archive, and glitch repair for Android (zero root), stock iOS, and already-jailbroken iOS — shipped as one Live Signal Desk, CLI, Agent Skill, and 72-tool MCP server.**

[![Interactive Playground](https://img.shields.io/badge/Live_Playground-Try_in_Browser-d8ae6c?style=for-the-badge)](https://stunspot.github.io/superphreak/)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B_(Zero_Core_Deps)-2589e6?style=for-the-badge)](pyproject.toml)
[![MCP Server](https://img.shields.io/badge/MCP-72_Tools_%C2%B7_8_Families-1ec97a?style=for-the-badge)](docs/tool-design.md)
[![License: MITNC-1.1](https://img.shields.io/badge/License-MITNC--1.1-1f2329?style=for-the-badge)](LICENSE)

```bash
uvx superphreak deck          # Zero clone · launches live local Signal Desk at 127.0.0.1:8765
```

<sub>Or <code>pip install superphreak && superphreak deck</code> · <a href="https://stunspot.github.io/superphreak/">Try the zero-install Interactive Playground</a> (includes in-browser lossless JPEG GPS/EXIF scrubbing)</sub>

</div>

---

You paid four figures for a pocket computer that treats you like a tenant: silent carrier app installers, ad-SDK wires embedded inside everyday utility apps, unchecked background wakelocks and clipboard reads, uninstalled-app storage corpses, GPS coordinates hidden inside every photo you share, 2FA text clutter locked on your handset, rogue jailbreak tweaks looping SpringBoard into Safe Mode, and OS updates that quietly turn telemetry back on.

**SuperPhreak** puts the whole handset on a **100% local (`127.0.0.1`) oscilloscope bench**—zero cloud, zero account, zero root required on Android, and zero jailbreak required on stock iOS. Plug in by USB or Wi-Fi (or drag-and-drop an `.apk`, `.jpg`, Apple `App_Privacy_Report_*.ndjson`, `.pcap`, `.mobileconfig`, or `.ips` file with no cable at all), see what your phone is actually doing, and fix only what you approve.

Every mutation passes through a **Capability-Graph Brick Guard** (banking, passkeys, calls/RCS, camera, Play Store, Find My, Android Auto, CarPlay, SSH, and boot essentials stay locked safe—and **inspectable read-only**) and writes standalone **`undo.sh` / `undo.ps1`** scripts **before** touching a single byte on your phone. Weeks later, open the **Restore Vault** and bring back any individual app, permission, or setting in one click.

---

## Visual Tour

<table>
  <tr>
    <td width="50%">
      <img src="docs/media/spy-sensors-crimson.png" alt="Spy Sensors lens in Blackglass Crimson theme" />
      <p align="center"><b>Dual-Lens X-Ray &amp; Blackglass — Crimson</b><br/><sub>Flip between embedded tracker SDKs and live Camera / Mic / GPS / SMS / Overlay sensors, switch themes on the fly, and drag any orb to trace wires.</sub></p>
    </td>
    <td width="50%">
      <img src="docs/media/junk-core-vault.png" alt="Pre-Installed Junk stacks and Inspectable Core Vault" />
      <p align="center"><b>Pre-Installed Junk vs. Inspectable Core Vault</b><br/><sub>Pick individual OEM stubs to remove or keep, inspect every boot-locked package in the Core Vault, and restore any single app weeks later.</sub></p>
    </td>
  </tr>
  <tr>
    <td width="50%">
      <img src="docs/media/photos-texts-studio.png" alt="Stretchable Photos & Texts Studio" />
      <p align="center"><b>Photos &amp; Texts Studio (Stretchable Bench)</b><br/><sub>SHA-256-verified PC backups, byte-identical duplicate finder with fail-closed delete lock, lossless JPEG GPS/EXIF scrubber, and local masked SMS/2FA search &amp; HTML archive export.</sub></p>
    </td>
    <td width="50%">
      <img src="docs/media/hero-xray-trunkline.png" alt="Trunkline 2600 Live Phone X-Ray" />
      <p align="center"><b>Redacted Before → After Share Receipts</b><br/><sub>Click <code>Share PNG</code> to export a clean, zero-PII 1200×675 X-Ray receipt (zero serials, zero contacts, zero personal filenames) showing exactly what your phone was phoning home to.</sub></p>
    </td>
  </tr>
</table>

---

## Three-Lane Execution Engines

Every screen in the Signal Desk, every CLI subcommand, and every MCP tool shares the same deterministic Python execution core—inspired by [REA](https://github.com/morluto/rea), [privacy.sexy](https://github.com/undergroundwires/privacy.sexy), UAD-NG, SD Maid SE, Shizuku, Amnesty MVT, `pymobiledevice3`, iCleaner, and Choicy.

| **Control Plane** | **Android (Zero Root · ADB USB / Wi-Fi)** | **Stock iOS (Zero Jailbreak · `pymobiledevice3`)** | **Already-Jailbroken iOS (Rootless `/var/jb`, Roothide & Rootful `/` · OpenSSH)** |
|---|---|---|---|
| **Trackers, Sensors & DNS** | Static APK `AXML` + `DEX` tracker scan (pure stdlib) · Live `Spy Sensors` permission audit & revoke · **5-Layer Spyware Cage** (AppOps + Standby Bucket + Doze + NetPolicy UID + force-stop) · Private DNS (`mullvad`, `quad9`, `adguard`, `cloudflare`, custom) | Live wire-level `com.apple.pcapd` + **Apple PKTAP per-process** DNS/SNI sniff · Offline `App_Privacy_Report_*.ndjson` & SQLite `TCC.db` backup audit · Multi-payload DoH/DoT `.mobileconfig` forge & QR/USB install | Delimited `/etc/hosts` tracker blocklist with full Undo · **Choicy** per-app tweak-injection isolation (banking & battery) · Rootless-SSV-safe `launchctl` daemon toggle (Brick-Guard protected) |
| **Bloat, Tweaks & Core Vault** | 110+ multi-OEM rules + opt-in UAD-NG sync · Per-app picker (`--user 0` uninstall / disable / `pm suspend`) · **Inspectable Core Vault** + **Restore Vault** per-item rollback | Brick-Guard-checked batch user app removal · Non-destructive **SpringBoard Calm** Home Screen backup & Quarantine declutter | Auto-detected rootless/roothide/rootful topology · Reversible `.dylib` ↔ `.dylib.disabled` toggle · **`.ips` Crash-to-Tweak Blame Leaderboard** · Brick-Guard-protected `dpkg`/APT & full setup backup |
| **Photos, Texts & Honest Maintenance** | MediaStore album PC backup (SHA-256 verified) · Exact duplicate finder with **cryptographic delete lock** · Lossless JPEG GPS/EXIF scrubber (preserves ICC & pixel bytes) · Local SMS/2FA search & HTML/JSON/CSV/MD archive export · Real corpses, orphan APKs, huge files, 0.5× animations & 5 one-click glitch fixes | Exact Dynamic cache MB vs. Static MB ranking (`apps list --calculate-sizes`) · Real battery cycle count & health % · `.ips` crash pull & clear · Offline iOS backup `sms.db` local search & export · Lossless JPEG GPS/EXIF scrubber | Allowlisted iCleaner-class cleanup (APT `.deb` cache, CrashReporter `.ips`, opt-in app container `Caches`/`tmp` — never touches Photos, Messages, or Keychain) · `sbreload` / `uicache` / userspace reboot · USB-to-SSH tunnel |

---

## Quick Start

### Option A — Launch the Visual Signal Desk (Recommended)

```bash
# Run immediately with uv (zero clone, pure-stdlib core)
uvx superphreak deck

# Or install via pip
pip install superphreak
superphreak deck
```

Open `http://127.0.0.1:8765`, click **Connect Phone**, and follow the guided Android USB, Android Wireless Debugging, or iPhone QR setup. If `adb` isn't installed yet, the wizard offers one-click installation of official Google Platform Tools into `~/.superphreak/bin`.

### Option B — Give All 72 Tools to Your AI Agent (MCP + Bundled Skill)

```bash
# Install with MCP server + live iOS USB bridge (pymobiledevice3)
pip install "superphreak[all]"

# Preview exact config edits (dry-run default), then apply with automatic backup
superphreak setup --client claude_code
superphreak setup --client claude_code --yes
```

Supported harnesses: `antigravity`, `claude_code`, `claude_desktop`, `codex`, `cursor`, `gemini_cli`, `vscode`, `windsurf`.

Once connected, your agent can inspect devices, run read-only audits, preview Brick-Guard plans, apply approved reversible changes, and roll back any checkpoint using the exact same verified contracts as the UI and CLI.

### Option C — Direct CLI (`superphreak` / `phreak`)

```bash
# Check host readiness & connected phones
superphreak doctor
superphreak devices

# Android: dry-run & execute safe multi-OEM debloat, scan & cage worst tracker, tune UI/DNS
superphreak android debloat <SERIAL> --tier recommended --capability android_auto --capability banking_play_integrity
superphreak android debloat <SERIAL> --tier recommended --capability android_auto --capability banking_play_integrity --execute
superphreak android scan-trackers <SERIAL> --limit 30
superphreak android cage <SERIAL> com.example.noisyapp --level strict
superphreak android ui <SERIAL> --animation-scale 0.5 --private-dns mullvad --dark-mode yes
superphreak android bootstrap-kit <SERIAL>

# Stock iOS: live per-process tracker sniff, encrypted DNS .mobileconfig, cache & TCC audit
superphreak ios sniff <UDID> --duration 20 --auto-dns mullvad-adblock
superphreak ios profile --udid <UDID> --dns-preset mullvad-adblock --lockscreen-hardening --install
superphreak ios storage <UDID> --clear-crashes
superphreak ios tcc-backup ./my-iphone-backup

# Already-jailbroken iOS (rootless /var/jb, roothide, or rootful /)
superphreak ios-jb tunnel <UDID> --local-port 2222
superphreak ios-jb audit root@127.0.0.1:2222
superphreak ios-jb crash-triage root@127.0.0.1:2222
superphreak ios-jb tweak-toggle root@127.0.0.1:2222 SomeBuggyTweak --disable --respring
superphreak ios-jb choicy root@127.0.0.1:2222 --disable-injection-for com.bank.app

# Roll back ANY Android, stock iOS, or jailbroken iOS checkpoint in one command
superphreak undo <TX_ID>
```

---

## Safety, Privacy & Honest Non-Goals

- **100% local (`127.0.0.1`):** Zero telemetry, zero cloud sync, zero analytics. Outbound network calls happen strictly on explicit user commands (`superphreak feeds sync`, `superphreak tools install`, `superphreak android bootstrap-kit`).
- **Pre-write standalone rollback:** Every mutating session writes `transaction.json`, `undo.sh`, and `undo.ps1` **before** executing a single change on the phone—even if you uninstall SuperPhreak later, the rollback script still runs standalone.
- **Fail-closed media custody:** Phone photo/video deletion is physically blocked unless every target file has a live SHA-256 match against either a verified local PC backup or a distinct surviving byte-identical copy on the phone.
- **SMS privacy isolation:** Local text searches and readers never write raw message bodies or unmasked phone numbers into the Evidence Ledger or SSE traces.
- **Fixed-vector execution:** `adb`, `pymobiledevice3`, `ssh` (`BatchMode=yes`, key-based auth, zero password flags), `mvt`, `rea`, and `scrcpy` run with `shell=False`, strict per-token POSIX quoting, hard timeouts, and exit-0 Android CLI error detection.
- **Explicit non-goals:** No jailbreak exploits, no Activation Lock or security bypasses, no piracy repos, no bootloader unlocking/ROM flashing, and no snake-oil RAM boosters.

See [docs/architecture.mermaid](docs/architecture.mermaid), [docs/tool-design.md](docs/tool-design.md), [docs/feeds-and-licensing.md](docs/feeds-and-licensing.md), and [CONTRIBUTING.md](CONTRIBUTING.md) for internals.

---

## License

Free and source-available under the **MIT + No Capture License (`LicenseRef-MITNC-1.1`)** — see [LICENSE](LICENSE). Free for individuals, indie developers, researchers, and ordinary companies (including ephemeral session inference with any AI service under Section 2(d)); reserves training/TDM capture rights against AI entities practicing asymmetric research restriction or VIP capability gating. Upstream community feeds (UAD-NG, Exodus, HaGeZi, StevenBlack) remain separate opt-in user-mounted feeds under their respective licenses.

---

<div align="center">
  <sub>Crafted by <b>Sam "stunspot" Walker</b> &amp; <a href="https://www.collaborative-dynamics.com/">Collaborative Dynamics</a> · <a href="https://www.collaborative-dynamics.com/library/">Augment &amp; Skill Library</a> · <a href="https://discord.gg/stunspot">Discord</a></sub>
</div>
