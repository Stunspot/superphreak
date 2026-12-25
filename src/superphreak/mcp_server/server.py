"""Official MCP stdio server adapter for SuperPhreak (compatible with mcp 2.x and 1.x)."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
from typing import Any

from superphreak import __version__
from superphreak.domain.errors import ErrorCategory, SuperPhreakError
from superphreak.ledger.store import EvidenceLedger
from superphreak.mcp_server.catalog import get_tool_catalog, handle_tool_call

GUIDED_PROMPTS: dict[str, dict[str, Any]] = {
    "debloat-my-phone": {
        "description": "Guided safe workflow to audit an attached Android or iPhone, declare Brick-Guard capabilities, dry-run a manifest, apply reversibly, and keep an undo script.",
        "arguments": [
            {"name": "os", "description": "android or ios", "required": True},
        ],
        "template": (
            "Guide the user through reclaiming their {os} phone using SuperPhreak:\n"
            "1. Run `doctor` and `list_devices` (never guess host readiness or device serials).\n"
            "2. Run `audit_{os}_device` with `detail: \"summary\"` and summarize real bloat, DNS, battery, and storage findings.\n"
            "3. Ask the user which capabilities they rely on (from `list_capabilities`) so Brick Guard protects them.\n"
            "4. Run `plan_remediation` first to present exact safe vs. blocked actions.\n"
            "5. Only after explicit user confirmation, call `apply_remediation` (which writes standalone undo scripts before mutating) and report verified post-state + undo path."
        ),
    },
    "audit-ios-trackers": {
        "description": "Audit a stock non-jailbroken iPhone for trackers and silent sensor access using Apple App Privacy Report (.ndjson), optional live pcap, and a native .mobileconfig Encrypted DNS profile.",
        "arguments": [
            {"name": "report_path", "description": "Optional path to App_Privacy_Report_*.ndjson", "required": False},
        ],
        "template": (
            "Perform an evidence-backed iOS tracker and sensor audit:\n"
            "1. If a report path ({report_path}) is provided, run `audit_ios_privacy_report` and highlight top background AppInitiated tracker domains and TCC sensor accesses (Contacts/Location/Camera/Photos/Mic).\n"
            "2. If no report path is provided yet, guide the user to Settings -> Privacy & Security -> App Privacy Report -> Save App Privacy Report.\n"
            "3. Offer `generate_ios_dns_profile` (Quad9, Mullvad Adblock, AdGuard, NextDNS, or Control D) to block tracker domains natively via Apple .mobileconfig without a battery-draining VPN app."
        ),
    },
    "check-ota-drift": {
        "description": "Detect bloatware re-enables, setting regressions, or removed DNS profiles after an Android or iOS OS update.",
        "arguments": [
            {"name": "device_id", "description": "ADB serial or iOS UDID", "required": True},
            {"name": "preset", "description": "Manifest preset name", "required": False},
        ],
        "template": (
            "Run `check_ota_drift` for device `{device_id}` against manifest preset `{preset}` (or user's manifest path). "
            "Report every re-enabled bloat package, drifted setting, missing iOS profile, or newly installed unreviewed app, "
            "then dry-run `plan_remediation` before asking permission to re-apply."
        ),
    },
    "day1-hardening": {
        "description": "Harden a brand-new Android or iPhone before signing into everyday accounts.",
        "arguments": [
            {"name": "os", "description": "android or ios", "required": True},
        ],
        "template": (
            "Walk the user through Day-1 hardening for a new {os} phone:\n"
            "1. Check `list_presets` and `list_recipes` for `{os}`.\n"
            "2. Confirm Brick-Guard capabilities, preview `plan_remediation`, and apply encrypted DNS + telemetry/carrier-installer cleanup with standalone Undo scripts.\n"
            "3. For Android, run `check_shizuku` and offer `prepare_handoff` (`shizuku`) for untethered ongoing maintenance."
        ),
    },
}


def build_mcp_server(
    *,
    state_dir: Path | None = None,
    families: list[str] | None = None,
    schema_profile: str | None = None,
) -> Any:
    """Construct the official MCP Server object wired to SuperPhreak's canonical catalog."""
    try:
        from mcp import types
        from mcp.server.lowlevel import Server
    except ImportError as exc:
        raise SuperPhreakError(
            category=ErrorCategory.CAPABILITY_UNAVAILABLE,
            operation="mcp.build_server",
            message="The optional `mcp` Python package is required to run `superphreak mcp`.",
            remediation="Install with `pip install 'superphreak[mcp]'` or `uvx --with mcp superphreak mcp`.",
        ) from exc

    env_fams = os.environ.get("SUPERPHREAK_MCP_TOOL_FAMILIES", "").strip()
    active_families = families or ([f.strip() for f in env_fams.split(",") if f.strip()] if env_fams else None)
    active_profile = schema_profile or os.environ.get("SUPERPHREAK_MCP_SCHEMA_PROFILE", "compact").strip() or "compact"

    ledger = EvidenceLedger(state_dir)
    catalog = get_tool_catalog(families=active_families, schema_profile=active_profile)

    def _build_tools() -> list[Any]:
        tools = []
        v2_fields = "input_schema" in getattr(types.Tool, "model_fields", {})
        for item in catalog:
            if v2_fields:
                ann = types.ToolAnnotations(
                    read_only_hint=not item["mutates_target"],
                    destructive_hint=False,
                    idempotent_hint=not item["mutates_target"],
                    open_world_hint=False,
                )
                tools.append(
                    types.Tool(
                        name=item["name"],
                        description=item["description"],
                        input_schema=item["inputSchema"],
                        annotations=ann,
                    )
                )
            else:
                ann = types.ToolAnnotations(
                    readOnlyHint=not item["mutates_target"],
                    destructiveHint=False,
                    idempotentHint=not item["mutates_target"],
                    openWorldHint=False,
                )
                tools.append(
                    types.Tool(
                        name=item["name"],
                        description=item["description"],
                        inputSchema=item["inputSchema"],
                        annotations=ann,
                    )
                )
        return tools

    def _build_prompts() -> list[Any]:
        prompts = []
        for pname, spec in GUIDED_PROMPTS.items():
            pargs = [
                types.PromptArgument(
                    name=a["name"],
                    description=a["description"],
                    required=bool(a.get("required", False)),
                )
                for a in spec.get("arguments", [])
            ]
            prompts.append(
                types.Prompt(name=pname, description=spec["description"], arguments=pargs)
            )
        return prompts

    def _render_prompt(name: str, arguments: dict[str, str] | None) -> Any:
        spec = GUIDED_PROMPTS.get(name)
        if not spec:
            raise ValueError(f"Unknown prompt: {name}")
        vals = {
            "os": (arguments or {}).get("os", "android"),
            "report_path": (arguments or {}).get("report_path", "(not supplied)"),
            "device_id": (arguments or {}).get("device_id", "(device_id)"),
            "preset": (arguments or {}).get("preset", "android-everyday-clean"),
        }
        text = spec["template"].format(**vals)
        return types.GetPromptResult(
            description=spec["description"],
            messages=[
                types.PromptMessage(
                    role="user",
                    content=types.TextContent(type="text", text=text),
                )
            ],
        )

    def _dispatch_tool(name: str, arguments: dict[str, Any] | None) -> Any:
        result = handle_tool_call(name, arguments or {}, ledger=ledger)
        is_error = isinstance(result, dict) and result.get("ok") is False and "error" in result
        text = json.dumps(result, indent=2, ensure_ascii=False, default=str)
        structured = result if isinstance(result, dict) else {"result": result}
        if "is_error" in getattr(types.CallToolResult, "model_fields", {}):
            return types.CallToolResult(
                content=[types.TextContent(type="text", text=text)],
                structured_content=structured,
                is_error=is_error,
            )
        return types.CallToolResult(
            content=[types.TextContent(type="text", text=text)],
            structuredContent=structured,
            isError=is_error,
        )

    # MCP SDK 2.x uses constructor callbacks; 1.x uses decorators.
    if not hasattr(Server, "list_tools"):
        async def _on_list_tools(_ctx: Any, _params: Any) -> Any:
            return types.ListToolsResult(tools=_build_tools())

        async def _on_call_tool(_ctx: Any, params: Any) -> Any:
            return _dispatch_tool(params.name, dict(params.arguments or {}))

        async def _on_list_prompts(_ctx: Any, _params: Any) -> Any:
            return types.ListPromptsResult(prompts=_build_prompts())

        async def _on_get_prompt(_ctx: Any, params: Any) -> Any:
            return _render_prompt(params.name, dict(params.arguments or {}))

        return Server(
            name="superphreak",
            version=__version__,
            instructions=(
                "SuperPhreak provides local-only, evidence-backed Android and iOS device sovereignty. "
                "Start with doctor/list_devices or Tier-0 artifact tools, work summary-first using "
                "inspect_evidence_view for large collections, run plan_remediation through Brick Guard "
                "before apply_remediation, and always preserve standalone undo script paths."
            ),
            on_list_tools=_on_list_tools,
            on_call_tool=_on_call_tool,
            on_list_prompts=_on_list_prompts,
            on_get_prompt=_on_get_prompt,
        )

    # MCP SDK 1.x fallback
    server = Server("superphreak")

    @server.list_tools()
    async def _list_tools_v1() -> list[Any]:
        return _build_tools()

    @server.call_tool()
    async def _call_tool_v1(name: str, arguments: dict[str, Any]) -> Any:
        return _dispatch_tool(name, arguments)

    @server.list_prompts()
    async def _list_prompts_v1() -> list[Any]:
        return _build_prompts()

    @server.get_prompt()
    async def _get_prompt_v1(name: str, arguments: dict[str, str] | None) -> Any:
        return _render_prompt(name, arguments)

    return server


def run_mcp_stdio(
    *,
    state_dir: Path | None = None,
    families: list[str] | None = None,
    schema_profile: str | None = None,
) -> None:
    """Serve SuperPhreak over stdio transport."""
    from mcp.server.stdio import stdio_server

    server = build_mcp_server(
        state_dir=state_dir, families=families, schema_profile=schema_profile
    )

    async def _serve() -> None:
        async with stdio_server() as (read_stream, write_stream):
            await server.run(
                read_stream,
                write_stream,
                server.create_initialization_options(),
            )

    asyncio.run(_serve())
