"""Multi-harness additive MCP & bundled-skill installer (`superphreak setup --client ...`)."""

from __future__ import annotations

import json
import os
import re
import shutil
import sys
import tomllib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from superphreak.domain.errors import ErrorCategory, SuperPhreakError
from superphreak.domain.evidence import ClaimBasis, CoverageStatus, EvidenceRecord, make_evidence
from superphreak.ledger.store import EvidenceLedger


def _home() -> Path:
    return Path.home()


def _client_paths(client: str, *, home_override: Path | None = None) -> dict[str, Any]:
    home = (home_override or _home()).resolve()
    if home_override is not None:
        appdata = home / "AppData" / "Roaming"
    else:
        appdata = Path(os.environ.get("APPDATA", str(home / "AppData" / "Roaming")))
    mapping: dict[str, dict[str, Any]] = {
        "antigravity": {
            "config_path": home / ".gemini" / "antigravity" / "mcp_config.json",
            "config_format": "json",
            "config_key": "mcpServers",
            "skill_dir": home / ".gemini" / "config" / "skills" / "superphreak",
        },
        "claude_code": {
            "config_path": home / ".claude.json",
            "config_format": "json",
            "config_key": "mcpServers",
            "skill_dir": home / ".claude" / "skills" / "superphreak",
        },
        "claude_desktop": {
            "config_path": (
                appdata / "Claude" / "claude_desktop_config.json"
                if sys.platform == "win32"
                else home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json"
                if sys.platform == "darwin"
                else home / ".config" / "Claude" / "claude_desktop_config.json"
            ),
            "config_format": "json",
            "config_key": "mcpServers",
            "skill_dir": None,
        },
        "codex": {
            "config_path": home / ".codex" / "config.toml",
            "config_format": "toml",
            "config_key": "mcp_servers",
            "skill_dir": home / ".codex" / "skills" / "superphreak",
        },
        "cursor": {
            "config_path": home / ".cursor" / "mcp.json",
            "config_format": "json",
            "config_key": "mcpServers",
            "skill_dir": home / ".cursor" / "skills" / "superphreak",
        },
        "gemini_cli": {
            "config_path": home / ".gemini" / "settings.json",
            "config_format": "json",
            "config_key": "mcpServers",
            "skill_dir": home / ".gemini" / "skills" / "superphreak",
        },
        "windsurf": {
            "config_path": home / ".codeium" / "windsurf" / "mcp_config.json",
            "config_format": "json",
            "config_key": "mcpServers",
            "skill_dir": None,
        },
        "vscode": {
            "config_path": home / ".vscode" / "mcp.json",
            "config_format": "json",
            "config_key": "servers",
            "skill_dir": None,
        },
    }
    if client not in mapping:
        raise SuperPhreakError(
            category=ErrorCategory.INVALID_REQUEST,
            operation="setup",
            message=f"Unsupported client '{client}'. Supported: {', '.join(sorted(mapping))}",
        )
    return mapping[client]


SUPPORTED_CLIENTS: tuple[str, ...] = (
    "antigravity",
    "claude_code",
    "claude_desktop",
    "codex",
    "cursor",
    "gemini_cli",
    "vscode",
    "windsurf",
)


def _locate_bundled_skill_source() -> Path | None:
    pkg_bundled = Path(__file__).resolve().parent.parent / "bundled_skill" / "superphreak"
    if (pkg_bundled / "SKILL.md").exists():
        return pkg_bundled
    repo_skill = Path(__file__).resolve().parents[3] / "skills" / "superphreak"
    if (repo_skill / "SKILL.md").exists():
        return repo_skill
    return None


def _render_codex_toml_block(command: str, env_block: dict[str, str]) -> str:
    lines = [
        "[mcp_servers.superphreak]",
        f"command = {json.dumps(command)}",
        'args = ["mcp"]',
        "",
        "[mcp_servers.superphreak.env]",
    ]
    for k, v in sorted(env_block.items()):
        lines.append(f"{k} = {json.dumps(v)}")
    return "\n".join(lines) + "\n"


def _parse_toml_header_line(line: str) -> tuple[bool, str] | None:
    """Quote-aware TOML header detector returning (is_single_table, header_body) or None."""
    s = line.lstrip()
    if not s.startswith("["):
        return None
    is_array = s.startswith("[[")
    close_tok = "]]" if is_array else "]"
    i = 2 if is_array else 1
    in_dq = False
    in_sq = False
    escaped = False
    while i < len(s):
        ch = s[i]
        if in_dq:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_dq = False
        elif in_sq:
            if ch == "'":
                in_sq = False
        else:
            if ch == '"':
                in_dq = True
            elif ch == "'":
                in_sq = True
            elif s.startswith(close_tok, i):
                tail = s[i + len(close_tok) :].strip()
                if not tail or tail.startswith("#"):
                    body = s[(2 if is_array else 1) : i].strip()
                    return (not is_array), body
                return None
        i += 1
    return None


def _merge_codex_toml(existing_text: str, command: str, env_block: dict[str, str]) -> str:
    """Idempotently replace or append `[mcp_servers.superphreak]` in Codex config.toml preserving [[arrays]], comments, and quoted paths."""
    if existing_text.strip():
        try:
            tomllib.loads(existing_text)
        except Exception as exc:
            raise SuperPhreakError(
                category=ErrorCategory.UNREADABLE_OUTPUT,
                operation="setup",
                message=f"Existing Codex config.toml is not valid TOML; refusing to overwrite: {exc}",
            ) from exc

    out_lines: list[str] = []
    skipping = False
    for line in existing_text.splitlines():
        hdr = _parse_toml_header_line(line)
        if hdr is not None:
            is_single, sec_name = hdr
            skipping = (
                is_single
                and sec_name in {"mcp_servers.superphreak", "mcp_servers.superphreak.env"}
            )
        if not skipping:
            out_lines.append(line)

    base = "\n".join(out_lines).rstrip()
    block = _render_codex_toml_block(command, env_block)
    merged = (base + "\n\n" + block) if base else block
    try:
        tomllib.loads(merged)
    except Exception as exc:
        raise SuperPhreakError(
            category=ErrorCategory.UNREADABLE_OUTPUT,
            operation="setup",
            message=f"Merged Codex config.toml failed TOML validation; refusing to write: {exc}",
        ) from exc
    return merged


def run_setup(
    *,
    client: str,
    dry_run: bool = True,
    command: str = "superphreak",
    tool_families: str | None = None,
    schema_profile: str = "compact",
    home_override: Path | None = None,
    ledger: EvidenceLedger | None = None,
) -> EvidenceRecord:
    """Preview (default dry-run) or apply additive MCP + bundled skill registration with automatic backup."""
    store = ledger or EvidenceLedger()
    spec = _client_paths(client, home_override=home_override)
    cfg_path: Path = spec["config_path"]
    cfg_fmt: str = spec["config_format"]
    cfg_key: str = spec["config_key"]
    skill_dest: Path | None = spec["skill_dir"]
    skill_src = _locate_bundled_skill_source()

    env_block: dict[str, str] = {"SUPERPHREAK_MCP_SCHEMA_PROFILE": schema_profile}
    if tool_families:
        env_block["SUPERPHREAK_MCP_TOOL_FAMILIES"] = tool_families

    server_entry: dict[str, Any] = {
        "command": command,
        "args": ["mcp"],
        "env": env_block,
    }
    if cfg_key == "servers":  # VS Code schema uses explicit type=stdio
        server_entry["type"] = "stdio"

    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    backup_path = cfg_path.with_suffix(cfg_path.suffix + f".superphreak-backup-{ts}")

    plan = {
        "client": client,
        "dry_run": dry_run,
        "config_path": str(cfg_path),
        "config_format": cfg_fmt,
        "config_exists": cfg_path.exists(),
        "backup_path": str(backup_path) if cfg_path.exists() else None,
        "config_key": cfg_key,
        "server_name": "superphreak",
        "server_entry": server_entry,
        "skill_source": str(skill_src) if skill_src else None,
        "skill_destination": str(skill_dest) if (skill_dest and skill_src) else None,
        "applied": False,
    }

    if not dry_run:
        cfg_path.parent.mkdir(parents=True, exist_ok=True)
        if cfg_path.exists():
            shutil.copy2(cfg_path, backup_path)

        if cfg_fmt == "toml":
            existing_text = cfg_path.read_text(encoding="utf-8") if cfg_path.exists() else ""
            merged_toml = _merge_codex_toml(existing_text, command, env_block)
            cfg_path.write_text(merged_toml, encoding="utf-8")
        else:
            existing_data: dict[str, Any] = {}
            if cfg_path.exists():
                try:
                    existing_data = json.loads(cfg_path.read_text(encoding="utf-8"))
                except json.JSONDecodeError as exc:
                    raise SuperPhreakError(
                        category=ErrorCategory.UNREADABLE_OUTPUT,
                        operation="setup",
                        message=f"Existing config '{cfg_path}' is not valid JSON; refusing to overwrite (backup preserved at {backup_path}): {exc}",
                    ) from exc
                if not isinstance(existing_data, dict):
                    raise SuperPhreakError(
                        category=ErrorCategory.UNREADABLE_OUTPUT,
                        operation="setup",
                        message=f"Existing config '{cfg_path}' root must be a JSON object.",
                    )
            servers_obj = existing_data.setdefault(cfg_key, {})
            if not isinstance(servers_obj, dict):
                raise SuperPhreakError(
                    category=ErrorCategory.UNREADABLE_OUTPUT,
                    operation="setup",
                    message=f"Expected '{cfg_key}' in '{cfg_path}' to be a JSON object.",
                )
            servers_obj["superphreak"] = server_entry
            cfg_path.write_text(json.dumps(existing_data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

        if skill_dest and skill_src:
            if skill_dest.exists():
                shutil.rmtree(skill_dest)
            skill_dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copytree(skill_src, skill_dest)
            plan["skill_installed"] = True

        plan["applied"] = True

    rec = make_evidence(
        operation="setup",
        subject={"kind": "agent_client", "client": client},
        normalized_result=plan,
        provider="superphreak-setup",
        claim_basis=ClaimBasis.OBSERVED if not dry_run else ClaimBasis.DERIVED,
        coverage=CoverageStatus.COMPLETE,
        mutates_target=not dry_run,
    )
    store.save_evidence(rec)
    return rec
