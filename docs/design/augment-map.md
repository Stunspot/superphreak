# SuperPhreak Augment Map

Status: approved
Authority and date: Authorized by stunspot (Sam Walker) on 2026-12-24

## Operating concept

**SuperPhreak** is a local-only, Evidence-first phone sovereignty engine shipped as one unified **CLI (`superphreak` / `phreak`), MCP server, bundled AI agent skill, and local interactive Control Deck**. It lets Android and iPhone owners observe what their phone is actually doing (bloatware, embedded tracker SDKs, live network tracker domains, iOS TCC sensor access, dangerous permissions, storage corpses, battery drainers, UI clutter, OTA drift), declare the posture they want in a readable manifest, protect the features they rely on with a capability-graph Brick Guard, apply paired reversible changes with post-action verification, and roll back any session via a zero-dependency undo script.

It refuses to be: a fake RAM-booster/cleaner scam, a blind bootlooping shell script, a cloud-tethered SaaS dashboard, a jailbreak/exploit pusher, or an opaque 200-tool catalog that drowns agent context.

## Identity

Owner-selected product name: **SuperPhreak** (evoking phone-phreaking lineage—reclaiming technical mastery over the telephone—with unmistakable memetic punch alongside REA).

Prior candidates considered during selection:
1. Own Your Phone (`oyp`) — Plain-English imperative twin to REA; high glance clarity.
2. Phone Control (`pctl`) — Blunt sysadmin handle.
3. Phonecraft (`phonecraft`) — Craft-lineage name matching CD's suite.
4. Clearline (`clearline`) — Telecom clean-signal metaphor.
5. Phone Sovereign (`phone-sovereign`) — Explicit ownership thesis.
6. **SuperPhreak (`superphreak` / `phreak`)** — Owner-selected; high memorability, hacker-sovereignty heritage, clear phone connotation paired with direct functional description.

Host metadata mapping:
- Product title: `SuperPhreak`
- Package & skill identifier: `superphreak`
- CLI commands: `superphreak` (primary), `phreak` (short alias)
- Catalog routing cue (`SKILL.md` description & `agents/openai.yaml` short_description): `📱 Android/iOS debloat, tracker audit, tuning, and rollback.` (60 chars)
- License: `LicenseRef-MITNC-1.1` (MIT + No Capture License v1.1, `Copyright (c) 2026 Collaborative Dynamics`)

## Expertise constellation

- **Android non-root systems engineering:** ADB fixed-vector transport, `--user 0` package custody (`pm uninstall --user 0`, `cmd package install-existing`, `pm disable-user`, `pm enable`), `appops`, `settings` namespaces (`global`/`secure`/`system`), `dumpsys` (`package`, `battery`, `batterystats`, `usagestats`, `window`, `display`), `wm density`, `pm trim-caches`, APK ZIP/AXML/DEX/APK-Signing-Block binary layouts, Shizuku untethered handoff.
- **iOS non-jailbreak systems & privacy engineering:** `pymobiledevice3` usbmux/RSD tunnels, Apple `App_Privacy_Report_*.ndjson` (`networkActivity` + TCC `access`), Apple `.mobileconfig` XML plist profiles (`com.apple.dnsSettings.managed` DoH/DoT), Apple PKTAP DLT 149/258 process-attributed `pcap`, `.ips` crash reports (`bug_type` 309 vs 288), unencrypted iOS backup `Manifest.db` + `Info.plist`.
- **Evidence-first MCP/CLI tool design (REA lineage):** Inward dependency flow, tagged error algebra, retained Evidence ledger with summary-first + paged views, compact vs. full MCP schema profiles, modular tool families, explicit `mutates_target` declarations, post-action verification, zero hidden host installs.
- **Safe systems hardening (`privacy.sexy` + UAD-NG + SD Maid SE lineage):** Paired apply/revert recipes, capability-graph dependency solver (Brick Guard), honest anti-snake-oil cleaning semantics, declarative manifests and OTA drift detection.

## Target world-change

Before: A user's Android or iPhone runs carrier/OEM bloat, silent ad/analytics SDKs, unchecked sensor/background permissions, bloated storage corpses, sluggish animations, and unencrypted DNS—with no visibility into what changed after an OS update and no safe undo path.

After: The user has (1) a SHA-256-indexed Evidence record of their phone's actual packages, trackers, sensor accesses, storage hogs, battery health, and settings; (2) a versioned declarative manifest tailored to the capabilities they actually rely on; (3) Brick-Guard-verified reversible changes applied and confirmed on-device (or ready `.mobileconfig` / guided action packs when untethered); (4) a standalone zero-dependency Undo script preserving complete rollback; and (5) a one-command drift check for future OS updates.

## Users, entry states, inputs, and outputs

- **Entry 1 — Connected Android phone (USB or Wireless Debugging):** `doctor` → `audit` → `plan` (dry-run + Brick Guard) → `apply` (snapshot + undo script + execute + verify) → `diff` after future updates.
- **Entry 2 — Connected iPhone (USB via `pymobiledevice3`):** `doctor` → `audit` (apps, real battery cycles/health, installed profiles) → `pcap` live per-app tracker sniff → `dns-profile` build & install encrypted DoH/DoT `.mobileconfig` → optional backup inspection.
- **Entry 3 — Untethered / Artifact-only (Tier 0, zero USB drivers required):** Analyze exported `App_Privacy_Report_*.ndjson`, local `.apk`, `.pcap`/`.pcapng`, `.ips` crash log, or local iOS backup folder; generate inspectable `.mobileconfig` DNS profiles; run OEM/OS-matched guided recipes.
- **Entry 4 — Multi-agent harness user:** `superphreak setup --client <antigravity|codex|claude_code|claude_desktop|cursor|gemini_cli|windsurf|vscode> --dry-run` → approve → connect MCP + bundled skill.

## Responsibility topology

1. **Domain & Safety Core (`domain/`)**: Tagged errors, canonical Evidence records, device/audit data models, Capability-Graph Brick Guard solver, clean-room paired Apply/Revert recipe catalog, declarative TOML/JSON profiles & drift differ. Prevents bootloops, dependency breakage, and muddled observed-vs-inferred claims.
2. **Tier-0 Artifact & Format Readers (`parsers/`)**: Pure-stdlib binary/format decoders for APK (ZIP+AXML+DEX+SigningBlock), iOS App Privacy Report `.ndjson`, Apple `.mobileconfig` DNS generator/inspector, Apple `.ips`, iOS backup `Manifest.db`, PCAP/PCAPNG (+ Apple PKTAP PID/proc decoding) DNS & TLS-SNI extractor, and pluggable community feeds manager (`feeds.py`). Prevents hallucinated security claims and removes heavy external runtime requirements for offline analysis.
3. **Tier-1 Bounded Device Providers (`providers/`)**: Fixed-vector subprocess runner (`process.py`) + `adb_provider.py` + `ios_provider.py`. Prevents shell injection, hung subprocesses, unbounded stdout OOMs, and undocumented side effects.
4. **Evidence & Transaction Ledger (`ledger/`)**: Local SQLite store (`store.py`) retaining full Evidence records with summary-first + paged `inspect_view`, plus `transactions.py` generating atomic journals and standalone `.ps1`/`.sh` undo scripts *before* mutations execute. Prevents context overflow and irreversible changes.
5. **Application Workflows (`application/`)**: Adapter-agnostic orchestrators (`doctor`, `audit`, `remediate`, `drift`, `setup`, `handoff`) consumed identically by CLI, MCP, and Deck UI. Prevents logic divergence across interfaces.
6. **Adapters (`cli/`, `mcp_server/`, `deck/`)**: One-shot CLI (`superphreak`/`phreak`), MCP server with 6 tool families and compact/full schema profiles, and zero-cloud `127.0.0.1` Control Deck web UI.
7. **Bundled Skill & Documentation (`skills/superphreak/`, `docs/`, `README.md`)**: Progressive-disclosure agent instructions, operational playbooks, degraded-mode fallbacks, examples, behavioral evals, and REA-grade reference docs.

## Praxis custody

- **Deterministic Python code:** All binary parsing (AXML, DEX, APK Signing Block, PCAP/PKTAP/DNS/SNI, plist, SQLite, NDJSON), Brick-Guard dependency closure math, fixed-vector ADB/`pymobiledevice3` invocations, SHA-256 digests, Evidence paging, transaction journaling, Undo script emission, `.mobileconfig` XML generation, and post-action verification probes. Never left to model vibes.
- **Model cognition (via bundled skill):** Translating vague user frustrations ("my Samsung feels sluggish and spammy") into capability choices, interpreting trade-offs on `Advanced`/`Expert` packages, guiding untethered UI toggles, prioritizing fixes by user lifestyle, and explaining findings plainly.
- **Human authority:** Approving device mutations (`apply`), declaring relied-upon capabilities, authorizing harness config edits (`setup --yes`), installing profiles on iPhone, and approving feed downloads.

## Package architecture

Single Python 3.11+ package (`src/superphreak/`) with zero mandatory third-party dependencies (`mcp` and `pymobiledevice3` as optional extras), bundled skill (`skills/superphreak/`), design & contract docs (`docs/`), and standalone pytest suite (`tests/`). Clean inward dependency flow: `cli`/`mcp_server`/`deck` → `application` → `providers` + `parsers` + `ledger` → `domain`.

## Trust and authority

- Strictly local-only; zero telemetry or outbound network calls except explicit user-invoked `feeds sync`.
- Never installs host software (`adb`, `pymobiledevice3`, iTunes, `scrcpy`, `mvt`) silently; `doctor` reports exact missing prerequisites and manual remediation commands.
- Fixed argv vectors only; no arbitrary shell execution endpoint.
- Every mutating action requires explicit dry-run plan / `apply` confirmation, passes Brick-Guard, writes Undo scripts before first mutation, and verifies post-state.
- Sensitive paths, tokens, or personal payloads are never uploaded or embedded in generated templates.

## First strong release (v0.1.0)

- **Must exist now:** Full pure-stdlib domain + Brick Guard + paired recipe catalog + TOML/JSON profiles & drift diff; all 6 Tier-0 binary/artifact parsers + pluggable feed loader; fixed-vector `adb` & `pymobiledevice3` providers; SQLite Evidence ledger with summary-first paging + transaction/Undo generator; `doctor`, `setup` (multi-harness with `--dry-run` & backup), `audit`, `remediate`, `drift`, `handoff`; full CLI; official MCP server (with tool families & compact schemas); local `127.0.0.1` Control Deck UI; bundled skill with evals/examples/references; comprehensive pytest suite + TestForge verification.
- **Later expansion:** Optional WebUSB/TangoADB browser bridge, interactive UI-tree setting driver (`scrcpy`/accessibility) for OEM-only toggles, automated Shizuku APK push/bootstrap wizard, signed `.mobileconfig` support, live hardware CI matrix.
- **Explicitly excluded:** Rooting, bootloader unlocking, custom ROM flashing, exploit-based iOS MobileGestalt tampering (`Nugget`/SparseRestore), cloud telemetry, fake RAM-cleaning, vendored GPL-3.0 package lists.

## Build sequence

1. Repo & design record (`LICENSE` MITNC-1.1, `pyproject.toml`, `docs/design/`).
2. Domain core (`errors`, `evidence`, `models`, `brick_guard`, `recipes`, `profiles`) + Tier-0 parsers (`apk_static`, `ios_privacy_report`, `ios_mobileconfig`, `ios_ips`, `ios_backup`, `pcap_dns`, `feeds`).
3. Tier-1 providers (`process`, `adb_provider`, `ios_provider`) + SQLite ledger & transaction/Undo engine (`store`, `transactions`) + application workflows (`doctor`, `audit`, `remediate`, `drift`, `setup`, `handoff`).
4. Adapters (`cli`, `mcp_server`, `deck`) + bundled skill (`skills/superphreak/`), docs (`docs/`), and `README.md`.
5. Comprehensive test suite + editable install + end-to-end real CLI/MCP/Deck/parser/Brick-Guard/rollback exercise + mandatory TestForge (`software-verification`) & fresh-context `$verification-reviewer` challenge.
6. Reconcile git history, verify line-ending policy, push private `Stunspot/superphreak` baseline, and hand off honest verification report.
