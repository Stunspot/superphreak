"""End-to-end tests for CLI commands, MCP tool catalog & live SDK 2.x server handlers, and 127.0.0.1 Control Deck API."""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from superphreak.cli.main import main as cli_main
from superphreak.deck.server import create_deck_server
from superphreak.domain.errors import ErrorCategory, SuperPhreakError
from superphreak.ledger.store import EvidenceLedger
from superphreak.mcp_server.catalog import get_tool_catalog, handle_tool_call
from superphreak.mcp_server.server import build_mcp_server


def test_cli_end_to_end_commands(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    state_dir = tmp_path / "state"

    rc = cli_main(["--json", "--state-dir", str(state_dir), "doctor"])
    assert rc == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["operation"] == "doctor"
    assert doc["normalized_result"]["capabilities"]["tier0_offline_parsers"] is True

    rc = cli_main(["--json", "--state-dir", str(state_dir), "plan", "--preset", "android-everyday-clean", "--disable-package", "com.miui.securitycenter"])
    assert rc == 0
    plan = json.loads(capsys.readouterr().out)
    assert plan["normalized_result"]["brick_guard"]["passed"] is False
    assert plan["normalized_result"]["brick_guard"]["blocked_count"] == 1

    dns_out = tmp_path / "quad9.mobileconfig"
    rc = cli_main(["--json", "--state-dir", str(state_dir), "dns-profile", "--preset", "quad9", "--output", str(dns_out)])
    assert rc == 0
    assert dns_out.exists()
    _ = capsys.readouterr()

    rc = cli_main(["--json", "--state-dir", str(state_dir), "handoff", "rea", "--artifact", str(dns_out)])
    assert rc == 0
    ho = json.loads(capsys.readouterr().out)
    assert ho["normalized_result"]["target_tool"] == "rea"
    assert ho["normalized_result"]["artifact"]["sha256"]

    rc = cli_main(["--json", "--state-dir", str(state_dir), "evidence", "list"])
    assert rc == 0
    ev_list = json.loads(capsys.readouterr().out)
    assert ev_list["count"] >= 4


def test_mcp_catalog_families_and_live_server_handlers(tmp_path: Path) -> None:
    all_tools = get_tool_catalog()
    assert len(all_tools) == 72
    core_only = get_tool_catalog(families=["core"])
    assert {t["name"] for t in core_only} == {
        "doctor",
        "list_devices",
        "list_recipes",
        "list_presets",
        "list_capabilities",
    }
    jb_only = get_tool_catalog(families=["ios_jb"])
    assert len(jb_only) == 15
    assert "ios_jb_crash_triage" in {t["name"] for t in jb_only}
    tools_only = get_tool_catalog(families=["tools"])
    assert {t["name"] for t in tools_only} == {
        "tools_status",
        "tools_install_host",
        "tools_bootstrap_android_kit",
        "tools_export_obtainium",
        "tools_run_mvt",
        "tools_run_rea",
    }

    ledger = EvidenceLedger(tmp_path / "mcp_state")
    res = handle_tool_call("generate_ios_dns_profile", {"preset": "adguard"}, ledger=ledger)
    assert res["ok"] is True
    assert "dns.adguard-dns.com" in res["xml"]

    # Unknown UI tweak kwarg via MCP must return structured INVALID_REQUEST, never crash with TypeError.
    bad_ui = handle_tool_call(
        "android_apply_ui_tweaks",
        {"serial": "FAKE1234", "bogus_key": 123},
        ledger=ledger,
    )
    assert bad_ui["ok"] is False
    assert bad_ui["error"]["category"] == "invalid_request"

    # Exercise actual MCP SDK 2.x Server object handlers directly.
    server = build_mcp_server(state_dir=tmp_path / "mcp_state")
    from mcp import types

    async def _exercise() -> None:
        list_entry = server._request_handlers["tools/list"]
        tools_res = await list_entry.handler(None, types.PaginatedRequestParams())
        assert len(tools_res.tools) == 72

        call_entry = server._request_handlers["tools/call"]
        call_res = await call_entry.handler(
            None,
            types.CallToolRequestParams(name="plan_remediation", arguments={"preset": "ios-privacy-hardened"}),
        )
        assert getattr(call_res, "is_error", getattr(call_res, "isError", None)) is False
        structured = getattr(call_res, "structured_content", getattr(call_res, "structuredContent", None))
        assert structured["operation"] == "plan_remediation"

        prompt_list_entry = server._request_handlers["prompts/list"]
        prompts_res = await prompt_list_entry.handler(None, types.PaginatedRequestParams())
        assert any(p.name == "audit-ios-trackers" for p in prompts_res.prompts)

        prompt_get_entry = server._request_handlers["prompts/get"]
        prompt_res = await prompt_get_entry.handler(
            None,
            types.GetPromptRequestParams(name="debloat-my-phone", arguments={"os": "ios"}),
        )
        assert "audit_ios_device" in prompt_res.messages[0].content.text

    asyncio.run(_exercise())


def test_mcp_live_stdio_jsonrpc_roundtrip(tmp_path: Path) -> None:
    """Spawn real `python -m superphreak.cli.main mcp` subprocess and speak live JSON-RPC over stdio."""
    env = dict(os.environ)
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
    proc = subprocess.Popen(
        [sys.executable, "-m", "superphreak.cli.main", "--state-dir", str(tmp_path / "stdio_state"), "mcp"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        env=env,
    )
    try:
        assert proc.stdin is not None and proc.stdout is not None
        def _send_and_recv(msg: dict) -> dict:
            assert proc.stdin is not None and proc.stdout is not None
            proc.stdin.write(json.dumps(msg) + "\n")
            proc.stdin.flush()
            while True:
                line = proc.stdout.readline()
                assert line, f"MCP stdio server exited before replying to {msg}"
                obj = json.loads(line)
                if obj.get("id") == msg.get("id"):
                    return obj

        r1 = _send_and_recv(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "superphreak-test", "version": "0.1.0"},
                },
            }
        )
        assert r1["result"]["serverInfo"]["name"] == "superphreak"

        proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}) + "\n")
        proc.stdin.flush()

        r2 = _send_and_recv({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        assert len(r2["result"]["tools"]) == 72

        r3 = _send_and_recv(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "plan_remediation",
                    "arguments": {
                        "preset": "android-everyday-clean",
                        "extra_disable_packages": ["com.miui.securitycenter"],
                    },
                },
            }
        )
        tool_out = r3["result"]["structuredContent"]
        assert tool_out["normalized_result"]["brick_guard"]["passed"] is False
        assert tool_out["normalized_result"]["brick_guard"]["blocked_count"] == 1

        proc.stdin.close()
        proc.wait(timeout=10)
    finally:
        if proc.poll() is None:
            proc.kill()


def test_deck_loopback_guard_and_live_http_api(tmp_path: Path) -> None:
    ledger = EvidenceLedger(tmp_path / "deck_state")

    # Refuse non-loopback bind host!
    with pytest.raises(SuperPhreakError) as excinfo:
        create_deck_server(host="0.0.0.0", port=0, ledger=ledger)
    assert excinfo.value.category == ErrorCategory.INVALID_REQUEST

    server = create_deck_server(host="127.0.0.1", port=0, ledger=ledger)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as r:
            html = r.read().decode("utf-8")
            assert "SuperPhreak Control Deck" in html

        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/overview", timeout=5) as r:
            ov = json.loads(r.read().decode("utf-8"))
            assert ov["ok"] is True
            assert len(ov["presets"]) >= 5

        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/plan",
            data=json.dumps({"preset": "android-everyday-clean", "extra_disable_packages": ["com.miui.securitycenter"]}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as r:
            plan = json.loads(r.read().decode("utf-8"))
            assert plan["ok"] is True
            assert plan["evidence"]["normalized_result"]["brick_guard"]["passed"] is False

        req_dns = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/dns-profile",
            data=json.dumps({"preset": "mullvad-adblock"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req_dns, timeout=5) as r:
            dns = json.loads(r.read().decode("utf-8"))
            assert dns["ok"] is True
            assert "adblock.dns.mullvad.net" in dns["xml"]

        # New v0.2.0 action route: Obtainium FOSS kit export
        req_obt = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/action/obtainium",
            data=json.dumps({"apps": ["shizuku", "canta", "sdmaid-se"]}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req_obt, timeout=5) as r:
            obt = json.loads(r.read().decode("utf-8"))
            assert obt["ok"] is True
            assert obt["evidence"]["normalized_result"]["app_count"] == 3

        # Adversarial Deck checks: JSON array body, empty audit path, bad field types, unknown UI kwarg -> clean HTTP 400 (never 200 CWD or 500)
        for route, payload in [
            ("/api/plan", b"[]"),
            ("/api/plan", json.dumps({"preset": "android-everyday-clean", "extra_disable_packages": 123}).encode("utf-8")),
            ("/api/audit-artifact", json.dumps({"kind": "ios_backup", "path": ""}).encode("utf-8")),
            ("/api/action/android-ui", json.dumps({"serial": "SER1234", "evil_kwarg": 1}).encode("utf-8")),
            ("/api/action/android-ui", json.dumps({"serial": "SER1234", "dark_mode": ["yes"]}).encode("utf-8")),
            ("/api/action/android-ui", json.dumps({"serial": "SER1234", "nav_mode": ["gestural"]}).encode("utf-8")),
            ("/api/action/ios-profile", json.dumps({"nextdns_id": 123456}).encode("utf-8")),
            ("/api/action/audit-device", json.dumps({"os": "windowsphone", "device_id": "1234"}).encode("utf-8")),
            ("/api/action/obtainium", json.dumps({"apps": "shizuku"}).encode("utf-8")),
            ("/api/action/ios-jb-audit", json.dumps({"target": ""}).encode("utf-8")),
            ("/api/action/ios-jb-audit", json.dumps({"target": "-oProxyCommand=evil@host"}).encode("utf-8")),
            ("/api/action/ios-jb-tweak-toggle", json.dumps({"target": "root@127.0.0.1", "dylib_name": ""}).encode("utf-8")),
            ("/api/action/ios-jb-tweak-toggle", json.dumps({"target": "root@127.0.0.1", "dylib_name": "Foo", "enabled": "false"}).encode("utf-8")),
            ("/api/action/ios-jb-audit", json.dumps({"target": "root@127.0.0.1", "port": True}).encode("utf-8")),
        ]:
            bad_req = urllib.request.Request(
                f"http://127.0.0.1:{port}{route}",
                data=payload,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with pytest.raises(urllib.error.HTTPError) as http_err:
                urllib.request.urlopen(bad_req, timeout=5)
            assert http_err.value.code == 400, f"Expected 400 on {route} with {payload!r}, got {http_err.value.code}"
            err_body = json.loads(http_err.value.read().decode("utf-8"))
            assert err_body["ok"] is False
            assert err_body["error"]["category"] == "invalid_request"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
