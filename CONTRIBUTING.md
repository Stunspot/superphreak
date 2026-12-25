# Contributing to SuperPhreak

Thank you for helping people reclaim control over their phones. SuperPhreak is built around deterministic local execution, fail-closed safety interlocks, and zero snake oil.

## Development Setup

```bash
git clone https://github.com/Stunspot/superphreak.git
cd superphreak
pip install -e ".[dev,all]"
python -B -m pytest -v
```

## House Rules for Pull Requests

1. **Fixed-vector execution only:** Never call `subprocess` with `shell=True`. Route Android shell commands through `AdbProvider.run_shell_argv(..., check_cli_error=True)` (or `android_shell_quote()` for explicit shell pipelines) and remote iOS SSH commands through `SshIosProvider.run_remote()` with `posix_sh_quote()`.
2. **Brick Guard + Undo before every mutation:** Any new mutating action must pass through `domain/brick_guard.py`, capture exact prior state, emit paired revert instructions for `undo.sh`, `undo.ps1`, and `undo_transaction()`, and verify post-state cleanly.
3. **Zero HTML injection sinks in the Signal Desk:** `src/superphreak/deck/ui.html` must remain 100% DOM-constructed (`createElement` / `textContent`) with zero `innerHTML`, `outerHTML`, `insertAdjacentHTML`, or `document.write`.
4. **Regenerate the static Playground when changing `ui.html`:** Run `python -B scripts/build_demo.py` so `docs/index.html` stays in lockstep with `src/superphreak/deck/ui.html`.
5. **Line endings & privacy hygiene:** Use strict LF (`\n`) with no UTF-8 BOM across all source, test, and skill files. Never commit real device serials, personal LAN IPs, or personal media/SMS samples in test fixtures—use RFC 5737 test addresses (`192.0.2.x`) and synthetic fixtures.
6. **Honest non-goals:** PRs adding jailbreak exploits, security/activation bypasses, piracy repos, bootloader unlockers, or fake RAM boosters will be declined.
