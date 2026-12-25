# Pluggable Community Feeds & Licensing Architecture

SuperPhreak's core codebase, clean-room recipe catalog, Brick-Guard dependency graph, binary/format parsers, MCP server, CLI, and Control Deck UI are licensed under the **MIT + No Capture License (`LicenseRef-MITNC-1.1`)** (see [LICENSE](../LICENSE)).

## Why community lists are pluggable feeds (not vendored)

Several outstanding community mobile-privacy projects use copyleft or open-database licenses with distinct terms:
- **Universal Android Debloater Next Generation (`uad_lists.json`)** — GPL-3.0
- **Exodus Privacy tracker database** — ODbL-1.0 / DbCL-1.0 (and public API terms prohibit embedding keys in end-user products)
- **HaGeZi DNS Blocklists** — GPL-3.0

Rather than vendoring copyleft datasets into a `LicenseRef-MITNC-1.1` repository (or shipping stale snapshots), SuperPhreak:
1. Ships an original, clean-room built-in baseline of high-signal carrier bloat rules, tracker SDK prefixes, tracker domains, and high-risk Android permissions.
2. Provides `superphreak feeds import` and `superphreak feeds sync` so **the user** can mount or fetch upstream community feeds locally into `~/.superphreak/feeds/`, complete with SHA-256 digests and explicit upstream license attribution in `index.json`.

No network call is ever made automatically; feed syncing occurs strictly on explicit user command.
