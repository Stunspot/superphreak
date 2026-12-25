"""Tests for SuperPhreak v0.4.0: Real-iron Android 15 fixes, everyday glitch fixers, SignalGraph, SSE, and Deck upload."""

from __future__ import annotations

import base64
import io
import json
import os
import plistlib
import sqlite3
import struct
import subprocess
import sys
import threading
import urllib.error
import urllib.request
import zipfile
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from superphreak.cli.main import _collect_value_taking_flags, _normalize_global_flags, build_parser
from superphreak.deck.server import create_deck_server
from superphreak.deck.signal_graph import (
    SignalEventBroker,
    build_android_signal_graph,
    build_sample_signal_graph,
    humanize_package,
)
from superphreak.engines.android_muscle import COMMON_ANDROID_GLITCHES, AndroidMuscle
from superphreak.ledger.store import EvidenceLedger
from superphreak.mcp_server.catalog import handle_tool_call
from superphreak.providers.adb_provider import AdbProvider
from superphreak.providers.process import CommandResult


def _res(argv: list[str], stdout: str = "", stderr: str = "", rc: int = 0) -> CommandResult:
    ob = stdout.encode("utf-8")
    eb = stderr.encode("utf-8")
    return CommandResult(
        argv=argv, returncode=rc, stdout=stdout, stderr=stderr, duration_ms=4, stdout_bytes=len(ob), stderr_bytes=len(eb)
    )


def test_real_iron_android15_dormant_wireless_tls_fast_supply_chain_and_glitches(tmp_path: Path) -> None:
    """Verify all 5 real Galaxy S21 Android 15 bench fixes + everyday glitch recovery end-to-end."""
    now = datetime.now()
    recent_ts = (now - timedelta(hours=1)).strftime("%Y-%m-%d %H:%M:%S")
    old_ts = (now - timedelta(days=125)).strftime("%Y-%m-%d %H:%M:%S")
    cmds_seen: list[list[str]] = []
    settings_state: dict[tuple[str, str], str] = {
        ("global", "private_dns_mode"): "hostname",
        ("global", "private_dns_specifier"): "broken.dns.example",
    }
    fail_dns_verify = {"active": False}

    def runner(argv: list[str], **_: Any) -> CommandResult:
        cmds_seen.append(argv)
        if argv[1:3] == ["devices", "-l"]:
            return _res(
                argv,
                "List of devices attached\n"
                "192.0.2.42:41497       device product:o1quew model:Pixel_9 device:o1q transport_id:1\n"
                "adb-TESTSERIAL01-abc123._adb-tls-connect._tcp device product:o1quew model:Pixel_9 device:o1q transport_id:2\n"
                "R5CT1234567            device usb:1-2 model:Pixel_9\n",
            )
        if len(argv) >= 4 and argv[1] == "-s" and argv[3] == "shell":
            sh = argv[4:]
            if sh[:4] == ["pm", "list", "packages", "-3"] and "-i" in sh:
                return _res(
                    argv,
                    "package:com.teslacoilsw.launcher  installer=com.android.vending\n"
                    "package:com.old.unused  installer=org.fdroid.fdroid\n"
                    "package:com.sideload.mystery  installer=null\n",
                )
            if sh[:4] == ["pm", "list", "packages", "-f", "-3"] or sh[:4] == ["pm", "list", "packages", "-f"]:
                return _res(
                    argv,
                    "package:/data/app/a/base.apk=com.teslacoilsw.launcher\n"
                    "package:/data/app/b/base.apk=com.old.unused\n"
                    "package:/data/app/c/base.apk=com.sideload.mystery\n",
                )
            if sh[:2] == ["dumpsys", "usagestats"]:
                return _res(
                    argv,
                    f'      package=com.teslacoilsw.launcher totalTimeUsed="01:39" lastTimeUsed="{recent_ts}" lastTimeVisible="{recent_ts}" appLaunchCount=42\n'
                    f'      package=com.old.unused totalTimeUsed="00:02" lastTimeUsed="{old_ts}" lastTimeVisible="{old_ts}" appLaunchCount=1\n'
                    '      package=com.sideload.mystery totalTimeUsed="00:00" lastTimeUsed="1969-12-31 18:00:00" lastTimeVisible="1969-12-31 18:00:00" appLaunchCount=0\n',
                )
            if sh[:3] == ["dumpsys", "package", "com.sideload.mystery"]:
                return _res(
                    argv,
                    "versionName=1.2.3\ninstallerPackageName=null\nruntime permissions:\n"
                    "  android.permission.SYSTEM_ALERT_WINDOW: granted=true\n",
                )
            if sh[:3] == ["dumpsys", "package", "com.teslacoilsw.launcher"]:
                return _res(
                    argv,
                    "versionName=8.0\ninstallerPackageName=com.android.vending\nruntime permissions:\n"
                    "  android.permission.READ_SMS: granted=true\n",
                )
            if sh[:3] == ["dumpsys", "package", "com.old.unused"]:
                return _res(argv, "versionName=1.0\ninstallerPackageName=org.fdroid.fdroid\n")
            if sh[:2] == ["du", "-ks"]:
                return _res(argv, f"2048\t{sh[2]}\n")
            if sh[:2] == ["find", "/sdcard/Movies"]:
                return _res(argv, "", stderr="find: /sdcard/Movies: No such file or directory\n", rc=1)
            if sh[:2] == ["find", "/sdcard/DCIM"]:
                return _res(argv, "/sdcard/DCIM/Camera/huge_video.mp4\n")
            if sh[:2] == ["find", "/sdcard/Download"]:
                return _res(argv, "")
            if sh[:2] == ["dumpsys", "notification"]:
                return _res(
                    argv,
                    "NotificationRecord(0x1 pkg=com.sideload.mystery id=1)\n"
                    "NotificationRecord(0x2 pkg=com.sideload.mystery id=2)\n"
                    "NotificationRecord(0x3 pkg=com.sideload.mystery id=3)\n",
                )
            if sh[:2] == ["settings", "get"]:
                val = settings_state.get((sh[2], sh[3]), "null")
                return _res(argv, f"{val}\n")
            if sh[:2] == ["settings", "put"]:
                if not fail_dns_verify["active"]:
                    settings_state[(sh[2], sh[3])] = sh[4].strip("'")
                return _res(argv, "")
            if sh[:2] == ["am", "force-stop"] or sh[:2] == ["am", "broadcast"] or sh[:2] == ["pm", "trim-caches"]:
                return _res(argv, "Success\n")
        return _res(argv, "")

    adb = AdbProvider(adb_path="adb", runner=runner)
    ledger = EvidenceLedger(tmp_path / "v040_real_iron")
    am = AndroidMuscle(adb=adb, ledger=ledger)

    # 1. Wireless TLS transport classification
    devs = adb.list_devices()
    transports = {d.device_id: d.transport for d in devs}
    assert transports["192.0.2.42:41497"] == "tcp"
    assert transports["adb-TESTSERIAL01-abc123._adb-tls-connect._tcp"] == "wireless_tls"
    assert transports["R5CT1234567"] == "usb"

    # 2. Android 15 quoted timestamp parsing in find_dormant_apps
    dm = am.find_dormant_apps("192.0.2.42:41497", inactive_days=90).normalized_result
    assert dm["observed_active_count"] == 1
    assert dm["recently_active_sample"][0]["package_id"] == "com.teslacoilsw.launcher"
    assert dm["recently_active_sample"][0]["launch_count"] == 42
    by_pkg = {x["package_id"]: x for x in dm["dormant_apps"]}
    assert by_pkg["com.old.unused"]["status"] == "dormant"
    assert by_pkg["com.old.unused"]["last_used_days_ago"] >= 120
    assert by_pkg["com.sideload.mystery"]["status"] == "never_observed_in_usagestats"

    # 3. Fast single-shot `pm list packages -3 -i` supply-chain audit (honest PARTIAL when trusted apps skipped, COMPLETE with inspect_trusted_permissions=True)
    sc_rec = am.audit_app_supply_chain("192.0.2.42:41497", limit=60)
    sc = sc_rec.normalized_result
    assert sc["inspected_count"] == 3
    assert sc["deep_inspected_count"] == 1
    assert sc["skipped_permission_check_count"] == 2
    assert sc_rec.coverage.value == "partial" and len(sc_rec.limitations) == 1
    assert sc["installer_summary"] == {"google_play": 1, "fdroid_foss": 1, "sideloaded_unknown": 1}
    assert sc["flagged_count"] == 1
    assert sc["flagged_apps"][0]["package_id"] == "com.sideload.mystery"

    sc_full_rec = am.audit_app_supply_chain("192.0.2.42:41497", limit=60, inspect_trusted_permissions=True)
    assert sc_full_rec.coverage.value == "complete" and sc_full_rec.limitations == []
    assert sc_full_rec.normalized_result["deep_inspected_count"] == 3
    flagged_ids = {f["package_id"] for f in sc_full_rec.normalized_result["flagged_apps"]}
    assert flagged_ids == {"com.sideload.mystery", "com.teslacoilsw.launcher"}

    # 3b. deep_clean_scan huge_files probes folders individually so missing /sdcard/Movies never discards /sdcard/DCIM
    cln_rec = am.deep_clean_scan("192.0.2.42:41497")
    assert any(h["path"] == "/sdcard/DCIM/Camera/huge_video.mp4" for h in cln_rec.normalized_result["huge_files"])
    assert any("/sdcard/Movies" in lim for lim in cln_rec.limitations)

    # 4. Everyday glitch fixers (dry-run + execute + truthful PARTIAL coverage on readback mismatch + MCP dispatch)
    for gid in COMMON_ANDROID_GLITCHES:
        dry = am.fix_common_glitch("192.0.2.42:41497", gid, dry_run=True).normalized_result
        assert dry["dry_run"] is True and len(dry["planned_steps"]) >= 1
    live_dl = am.fix_common_glitch("192.0.2.42:41497", "stuck_downloads", dry_run=False).normalized_result
    assert live_dl["status"] == "completed" and live_dl["executed_count"] == 4
    live_ns = am.fix_common_glitch("192.0.2.42:41497", "notification_storm", dry_run=False).normalized_result
    assert live_ns["executed_count"] == 1 and live_ns["steps_executed"][0]["target"] == "com.sideload.mystery"
    live_md = am.fix_common_glitch("192.0.2.42:41497", "media_rescan", dry_run=False).normalized_result
    assert live_md["executed_count"] == 2
    live_dns_rec = am.fix_common_glitch("192.0.2.42:41497", "private_dns_rescue", dry_run=False)
    assert live_dns_rec.coverage.value == "complete" and live_dns_rec.mutates_target is True
    assert live_dns_rec.normalized_result["status"] == "completed"
    assert live_dns_rec.normalized_result["tx_id"] and Path(live_dns_rec.normalized_result["undo_artifacts"]["undo_sh"]).exists()

    # Negative check: unverified DNS write propagates PARTIAL coverage (never falsely claims COMPLETE)
    settings_state[("global", "private_dns_mode")] = "hostname"
    fail_dns_verify["active"] = True
    unverified_dns = am.fix_common_glitch("192.0.2.42:41497", "private_dns_rescue", dry_run=False)
    assert unverified_dns.normalized_result["status"] == "partial_failure"
    assert unverified_dns.coverage.value == "partial"
    fail_dns_verify["active"] = False

    mcp_bad = handle_tool_call(
        "android_fix_glitch", {"serial": "192.0.2.42:41497", "glitch_id": "stuck_downloads", "dry_run": "false"}, ledger=ledger, adb=adb
    )
    assert mcp_bad["ok"] is False and mcp_bad["error"]["category"] == "invalid_request"
    mcp_ok = handle_tool_call(
        "android_fix_glitch", {"serial": "192.0.2.42:41497", "glitch_id": "stuck_downloads", "dry_run": True}, ledger=ledger, adb=adb
    )
    assert mcp_ok["operation"] == "android_fix_glitch"


def test_cli_dunder_main_and_trailing_json_flag(tmp_path: Path) -> None:
    """Verify `python -m superphreak ... --json` works cleanly with zero runpy warning and flexible flag placement."""
    assert _normalize_global_flags(["devices", "--json"]) == ["--json", "devices"]
    assert _normalize_global_flags(["tools", "status", "--state-dir", "C:\\work\\tmp_state", "--json"]) == [
        "--state-dir",
        "C:\\work\\tmp_state",
        "--json",
        "tools",
        "status",
    ]
    assert _normalize_global_flags(["evidence-view", "ev-1", "--query", "--json"]) == [
        "evidence-view",
        "ev-1",
        "--query",
        "--json",
    ]
    assert _normalize_global_flags(["evidence", "--operation", "--json"]) == ["evidence", "--operation", "--json"]
    assert _normalize_global_flags(["feeds", "import", "--name", "--json", "--file", "a.json"]) == [
        "feeds",
        "import",
        "--name",
        "--json",
        "--file",
        "a.json",
    ]
    assert _normalize_global_flags(["devices", "--state-dir"]) == ["devices", "--state-dir"]
    # C12-1 regression: trailing valueless --state-dir must NEVER hijack rest[0] as a directory path or execute rest[1]
    parser = build_parser()
    for bad_argv in (["--state-dir"], ["devices", "--state-dir"], ["undo", "devices", "--state-dir"]):
        with pytest.raises(SystemExit) as exc_info:
            parser.parse_args(_normalize_global_flags(bad_argv, parser=parser))
        assert exc_info.value.code == 2
    # C11-3 parity check: dynamically introspected flags cover live parser options (e.g. --operation, --name, --density)
    live_flags = _collect_value_taking_flags(build_parser())
    assert {"--operation", "--name", "--density", "--query", "--serial", "--domain"}.issubset(live_flags)
    assert "--json" not in live_flags and "--state-dir" not in live_flags
    env = {
        **os.environ,
        "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src"),
        "SUPERPHREAK_HOME": str(tmp_path / "cli_home"),
    }
    proc = subprocess.run(
        [sys.executable, "-B", "-m", "superphreak", "presets", "--json"],
        capture_output=True,
        text=True,
        env=env,
        check=True,
    )
    assert "RuntimeWarning" not in proc.stderr
    parsed = json.loads(proc.stdout)
    assert parsed["ok"] is True and parsed["count"] >= 3


def test_signal_desk_graph_builder_sse_dropzone_and_deck_strict_routes(tmp_path: Path) -> None:
    """Verify SignalGraph builder, Deck /api/signal-graph, /api/audit-artifact-upload, /api/action/android-fix-glitch, and strict serial checks."""
    assert humanize_package("com.bittorrent.client") == "BitTorrent"
    assert humanize_package("com.example.my_cool_app") == "My Cool App"

    sample = build_sample_signal_graph()
    assert sample["is_sample"] is True
    assert sample["mode"] == "sample"
    assert len(sample["missions"]) == 4
    assert len(sample["stages"]) == 6
    assert sample["stats"]["active_wires"] >= 10
    # Every edge ID in sample graph must be globally unique (B2 regression)
    sample_edge_ids = [e["id"] for e in sample["edges"]]
    assert len(sample_edge_ids) == len(set(sample_edge_ids))

    # Verify build_android_signal_graph singular/plural badges + shared-SDK mixed caged/active edge resolution (B2)
    live_g = build_android_signal_graph(
        serial="SER123",
        audit={"identity": {"manufacturer": "samsung", "model": "Pixel 9", "android_version": "15"}, "package_count": 200, "settings": {"global": {}}, "battery": {"level_percent": 80}},
        debloat_dry={"brick_guard": {"safe_actions": [{"target": "com.facebook.appmanager"}], "declared_capabilities": []}},
        clean_scan={"corpses": [], "huge_files": [], "folder_sizes": [{"path": "/sdcard/DCIM", "size_mb": 1024}]},
        battery_audit={"user_doze_whitelist_count": 1},
        dormant={"dormant_count": 5},
        supply_chain={"flagged_count": 0},
        trackers={
            "scanned_count": 2,
            "leaderboard": [
                {"package_id": "com.one.tracker", "tracker_count": 1, "trackers": ["AppLovin"]},
                {"package_id": "com.caged.app", "tracker_count": 2, "trackers": ["AppLovin", "Mixpanel"]},
            ],
        },
        caged_targets={"com.caged.app"},
        severed_targets={"com.facebook.appmanager"},
    )
    badges = {n["id"]: n["badge"] for n in live_g["nodes"]["left"]}
    assert badges["app-com.one.tracker"] == "1 TRACKER"
    assert badges["app-com.caged.app"] == "CAGED"
    assert badges["cluster-meta-stubs"] == "REMOVED"
    live_edge_ids = [e["id"] for e in live_g["edges"]]
    assert len(live_edge_ids) == len(set(live_edge_ids))
    edge_states = {e["id"]: e["state"] for e in live_g["edges"]}
    # Shared SDK AppLovin stays active because com.one.tracker is still active; Mixpanel severs because only com.caged.app had it!
    assert edge_states["e-bus-sdk-applovin-dest-adtech"] == "active"
    assert edge_states["e-bus-sdk-mixpanel-dest-attribution"] == "severed"

    # B6 regression: SignalEventBroker.publish & close tolerate concurrent queue.Full races without raising
    import queue as _q

    class _AlwaysFullQueue(_q.Queue):  # type: ignore[type-arg]
        def put_nowait(self, item: Any) -> None:
            raise _q.Full

        def get_nowait(self) -> Any:
            return {"type": "old"}

    broker = SignalEventBroker()
    broker._subscribers.add(_AlwaysFullQueue(maxsize=1))
    broker.publish("trace", {"msg": "concurrent-race"})
    broker.close()

    # Build a valid minimal Dalvik DEX binary with real tracker SDK descriptors for local dropzone upload test
    def _uleb(n: int) -> bytes:
        out = bytearray()
        while True:
            b = n & 0x7F
            n >>= 7
            if n:
                out.append(b | 0x80)
            else:
                out.append(b)
                return bytes(out)

    descs = ["Lcom/appsflyer/AppsFlyerLib;", "Lcom/google/firebase/analytics/FirebaseAnalytics;"]
    hdr = 112
    str_off = hdr
    type_off = str_off + len(descs) * 4
    cls_off = type_off + len(descs) * 4
    data_off = cls_off + len(descs) * 32
    sdata = bytearray()
    soffs: list[int] = []
    for d in descs:
        soffs.append(data_off + len(sdata))
        sdata.extend(_uleb(len(d)))
        sdata.extend(d.encode("utf-8"))
        sdata.append(0)
    dex_buf = bytearray(data_off + len(sdata))
    dex_buf[0:8] = b"dex\n035\x00"
    struct.pack_into("<I", dex_buf, 32, len(dex_buf))
    struct.pack_into("<I", dex_buf, 36, hdr)
    struct.pack_into("<II", dex_buf, 56, len(descs), str_off)
    struct.pack_into("<II", dex_buf, 64, len(descs), type_off)
    struct.pack_into("<II", dex_buf, 96, len(descs), cls_off)
    for i, off in enumerate(soffs):
        struct.pack_into("<I", dex_buf, str_off + i * 4, off)
        struct.pack_into("<I", dex_buf, type_off + i * 4, i)
        struct.pack_into("<I", dex_buf, cls_off + i * 32, i)
    dex_buf[data_off:] = sdata

    apk_buf = io.BytesIO()
    with zipfile.ZipFile(apk_buf, "w") as zf:
        zf.writestr("AndroidManifest.xml", b'<manifest package="com.demo.tracky"></manifest>')
        zf.writestr("classes.dex", bytes(dex_buf))
    apk_bytes = apk_buf.getvalue()

    # Artifact SignalGraph from real iOS App Privacy Report NDJSON drop
    ndjson = (
        json.dumps({"type": "networkActivity", "bundleID": "com.noisy.app", "domain": "graph.facebook.com", "hits": 14})
        + "\n"
        + json.dumps({"type": "networkActivity", "bundleID": "com.noisy.app", "domain": "app-measurement.com", "hits": 9})
        + "\n"
    ).encode("utf-8")

    ledger = EvidenceLedger(tmp_path / "signal_desk_deck")
    server = create_deck_server(host="127.0.0.1", port=0, ledger=ledger)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        base = f"http://127.0.0.1:{port}"

        def _post(route: str, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
            req = urllib.request.Request(
                f"{base}{route}",
                data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=5) as r:
                    return r.status, json.loads(r.read().decode("utf-8"))
            except urllib.error.HTTPError as err:
                return err.code, json.loads(err.read().decode("utf-8"))

        # 1. GET /api/signal-graph returns transparently badged sample graph with zero passive ledger writes
        with urllib.request.urlopen(f"{base}/api/signal-graph", timeout=5) as r:
            sg = json.loads(r.read().decode("utf-8"))
            assert sg["ok"] is True and sg["graph"]["is_sample"] is True
            assert ledger.count_evidence() == 0

        # 2. POST /api/audit-artifact-upload parses dropped NDJSON locally and updates SignalGraph
        st_up, body_up = _post(
            "/api/audit-artifact-upload",
            {
                "kind": "ios_privacy_report",
                "filename": "App_Privacy_Report_2026.ndjson",
                "content_b64": base64.b64encode(ndjson).decode("ascii"),
            },
        )
        assert st_up == 200 and body_up["ok"] is True
        assert body_up["graph"]["mode"] == "artifact"
        assert body_up["graph"]["is_sample"] is False
        assert body_up["graph"]["stats"]["active_wires"] >= 2

        # 2b. POST /api/audit-artifact-upload parses dropped APK locally and maps DEX SDKs onto patchbay
        st_apk, body_apk = _post(
            "/api/audit-artifact-upload",
            {
                "kind": "apk",
                "filename": "sample_app.apk",
                "content_b64": base64.b64encode(apk_bytes).decode("ascii"),
            },
        )
        assert st_apk == 200 and body_apk["ok"] is True
        assert body_apk["graph"]["mode"] == "artifact"
        assert body_apk["graph"]["nodes"]["left"][0]["badge"] == "2 TRACKERS"
        assert body_apk["graph"]["nodes"]["left"][0]["title"] == "Tracky"
        assert body_apk["graph"]["stats"]["active_wires"] == 4

        # 3. Bad upload payloads + path-traversal / Windows device-name regression tests (B1: 0 HTTP 500s!)
        for bad_up in (
            {"kind": "evil", "filename": "a.txt", "content_b64": "QQ=="},
            {"kind": "apk", "filename": "a.apk", "content_b64": "!!!not-base64!!!"},
            {"kind": "apk", "filename": "a\x00.apk", "content_b64": "QQ=="},
            {"kind": "apk", "filename": "a.apk", "content_b64": ""},
        ):
            st_b, b_b = _post("/api/audit-artifact-upload", bad_up)
            assert st_b == 400 and b_b["error"]["category"] == "invalid_request"

        for hostile_name in ("..", "foo/..", "PRN.ips", "CON.apk", "..\\..\\NUL.ndjson"):
            st_h, b_h = _post(
                "/api/audit-artifact-upload",
                {
                    "kind": "ios_privacy_report",
                    "filename": hostile_name,
                    "content_b64": base64.b64encode(ndjson).decode("ascii"),
                },
            )
            assert st_h == 200 and b_h["ok"] is True
            assert b_h["graph"]["device"]["label"] == "dropped.ndjson"

        # 4. Strict serial / type validation across Android routes (Cutoff #9 Polish #1)
        for route, payload in (
            ("/api/action/android-ui", {"serial": None, "grayscale": True}),
            ("/api/action/android-ui", {"serial": True, "grayscale": True}),
            ("/api/action/android-debloat", {"serial": 12345, "dry_run": True}),
            ("/api/action/android-cage", {"serial": True, "package_id": "com.a.b"}),
            ("/api/action/android-clean", {"serial": False, "dry_run": True}),
            ("/api/action/android-fix-glitch", {"serial": "SER1", "glitch_id": "stuck_downloads", "dry_run": "false"}),
            ("/api/action/live-xray", {"serial": "SER1", "tracker_limit": True}),
            ("/api/action/live-xray", {"serial": None, "tracker_limit": 5}),
        ):
            st_s, b_s = _post(route, payload)
            assert st_s == 400 and b_s["error"]["category"] == "invalid_request", f"{route} {payload} -> {st_s} {b_s}"

        # 5. SSE /api/events responds with text/event-stream and initial connected packet
        with urllib.request.urlopen(f"{base}/api/events", timeout=5) as r:
            assert "text/event-stream" in (r.headers.get("Content-Type") or "")
            first_line = r.readline().decode("utf-8")
            assert first_line.startswith("data: ")
            ev = json.loads(first_line[6:])
            assert ev["type"] == "connected"

        # 6. C11-2 real-producer tests: iOS backup Manifest.db + TCC.db (denied-only AND mixed granted+denied) via /api/audit-artifact
        def _make_ios_backup(bdir: Path, tcc_rows: list[tuple[str, str, int]]) -> None:
            bdir.mkdir(parents=True, exist_ok=True)
            (bdir / "Info.plist").write_bytes(plistlib.dumps({"Device Name": "Bench iPhone", "Product Version": "18.2"}))
            (bdir / "Manifest.plist").write_bytes(plistlib.dumps({"IsEncrypted": False, "Applications": {"com.example.cam": {}}}))
            tcc_id = "ab" + "0" * 38
            (bdir / "ab").mkdir(exist_ok=True)
            tconn = sqlite3.connect(bdir / "ab" / tcc_id)
            try:
                tconn.execute("CREATE TABLE access (service TEXT, client TEXT, auth_value INTEGER)")
                tconn.executemany("INSERT INTO access VALUES (?, ?, ?)", tcc_rows)
                tconn.commit()
            finally:
                tconn.close()
            mconn = sqlite3.connect(bdir / "Manifest.db")
            try:
                mconn.execute("CREATE TABLE Files (fileID TEXT, domain TEXT, relativePath TEXT, flags INTEGER, file BLOB)")
                mconn.execute("INSERT INTO Files VALUES (?, 'HomeDomain', 'Library/TCC/TCC.db', 1, X'')", (tcc_id,))
                mconn.execute("INSERT INTO Files VALUES ('cd0000', 'AppDomain-com.example.cam', 'Library/Preferences/a.plist', 1, X'')")
                mconn.commit()
            finally:
                mconn.close()

        bkp_denied = tmp_path / "ios_bkp_denied"
        _make_ios_backup(bkp_denied, [("kTCCServiceCamera", "com.example.cam", 0)])
        st_bkp, body_bkp = _post("/api/audit-artifact", {"kind": "ios_backup", "path": str(bkp_denied)})
        assert st_bkp == 200 and body_bkp["ok"] is True
        assert body_bkp["graph"]["nodes"]["left"][0]["subtitle"] == "2 domains · 2 files"

        st_tcc0, body_tcc0 = _post("/api/audit-artifact", {"kind": "ios_backup_tcc", "path": str(bkp_denied)})
        assert st_tcc0 == 200 and body_tcc0["ok"] is True
        assert body_tcc0["graph"]["nodes"]["left"][0]["badge"] == "0 GRANTS"
        assert body_tcc0["graph"]["nodes"]["left"][0]["tone"] == "emerald"

        bkp_mixed = tmp_path / "ios_bkp_mixed"
        _make_ios_backup(bkp_mixed, [("kTCCServiceCamera", "com.example.cam", 2), ("kTCCServiceMicrophone", "com.example.cam", 0)])
        st_tcc1, body_tcc1 = _post("/api/audit-artifact", {"kind": "ios_backup_tcc", "path": str(bkp_mixed)})
        assert st_tcc1 == 200 and body_tcc1["ok"] is True
        assert body_tcc1["graph"]["nodes"]["left"][0]["badge"] == "1 GRANT"
        assert body_tcc1["graph"]["nodes"]["left"][0]["tone"] == "amber"

        # 7. Dynamic SVG wireLayer viewBox sync so arcs never detach across board switches, drags, or tall canvases
        ui_html = (Path(__file__).resolve().parents[1] / "src/superphreak/deck/ui.html").read_text(encoding="utf-8")
        assert 'wireLayer.setAttribute("viewBox", `0 0 ${state.worldW} ${state.worldH}`)' in ui_html
    finally:
        server.shutdown()
        server.server_close()


def test_signal_desk_live_xray_cage_and_undo_lifecycle(tmp_path: Path) -> None:
    """B5 end-to-end Deck route test: live-xray -> android-cage -> live-xray (CAGED!) -> undo -> live-xray (restored with trackers intact!)."""
    # Build minimal APK with 1 tracker SDK to serve when `adb pull` runs during live-xray
    def _uleb(n: int) -> bytes:
        out = bytearray()
        while True:
            b = n & 0x7F
            n >>= 7
            if n:
                out.append(b | 0x80)
            else:
                out.append(b)
                return bytes(out)

    descs = ["Lcom/appsflyer/AppsFlyerLib;"]
    hdr = 112
    str_off, type_off, cls_off = hdr, hdr + 4, hdr + 8
    data_off = cls_off + 32
    sdata = _uleb(len(descs[0])) + descs[0].encode("utf-8") + b"\x00"
    dex_buf = bytearray(data_off + len(sdata))
    dex_buf[0:8] = b"dex\n035\x00"
    struct.pack_into("<I", dex_buf, 32, len(dex_buf))
    struct.pack_into("<I", dex_buf, 36, hdr)
    struct.pack_into("<II", dex_buf, 56, 1, str_off)
    struct.pack_into("<II", dex_buf, 64, 1, type_off)
    struct.pack_into("<II", dex_buf, 96, 1, cls_off)
    struct.pack_into("<I", dex_buf, str_off, data_off)
    struct.pack_into("<I", dex_buf, type_off, 0)
    struct.pack_into("<I", dex_buf, cls_off, 0)
    dex_buf[data_off:] = sdata

    apk_buf = io.BytesIO()
    with zipfile.ZipFile(apk_buf, "w") as zf:
        zf.writestr("AndroidManifest.xml", b'<manifest package="com.noisy.trackerapp"></manifest>')
        zf.writestr("classes.dex", bytes(dex_buf))
    apk_bytes = apk_buf.getvalue()

    def runner(argv: list[str], **_: Any) -> CommandResult:
        if len(argv) >= 4 and argv[1] == "-s" and argv[3] == "pull":
            Path(argv[5]).write_bytes(apk_bytes)
            return _res(argv, "1 file pulled\n")
        if len(argv) >= 4 and argv[1] == "-s" and argv[3] == "shell":
            sh = argv[4:]
            if sh[:2] == ["getprop", "ro.product.manufacturer"]:
                return _res(argv, "samsung\n")
            if sh[:2] == ["getprop", "ro.product.model"]:
                return _res(argv, "Pixel 9\n")
            if sh[:2] == ["getprop", "ro.build.version.release"]:
                return _res(argv, "15\n")
            if sh[:2] == ["getprop", "ro.build.version.sdk"]:
                return _res(argv, "35\n")
            if sh[:2] == ["getprop", "ro.build.version.security_patch"]:
                return _res(argv, "2026-01-01\n")
            if sh[:4] == ["pm", "list", "packages", "-3"] and "-i" in sh:
                return _res(argv, "package:com.noisy.trackerapp  installer=com.android.vending\n")
            if sh[:4] == ["pm", "list", "packages", "-f", "-3"] or sh[:4] == ["pm", "list", "packages", "-f"]:
                return _res(argv, "package:/data/app/noisy/base.apk=com.noisy.trackerapp\n")
            if sh[:3] == ["pm", "path", "com.noisy.trackerapp"]:
                return _res(argv, "package:/data/app/noisy/base.apk\n")
            if sh[:2] == ["dumpsys", "battery"]:
                return _res(argv, "  level: 75\n  temperature: 270\n")
            if sh[:3] == ["dumpsys", "package", "com.noisy.trackerapp"]:
                return _res(argv, "  userId=10299\n  versionName=2.0\n")
            if sh[:2] == ["dumpsys", "deviceidle"]:
                return _res(argv, "  user,com.noisy.trackerapp,10299\n")
            if sh[:2] == ["cmd", "appops"] and "get" in sh:
                return _res(argv, "RUN_ANY_IN_BACKGROUND: allow\n")
            if sh[:2] == ["am", "get-standby-bucket"]:
                return _res(argv, "10\n")
        return _res(argv, "")

    adb = AdbProvider(adb_path="adb", runner=runner)
    ledger = EvidenceLedger(tmp_path / "b5_live_cage_undo")
    server = create_deck_server(host="127.0.0.1", port=0, ledger=ledger, adb=adb)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        base = f"http://127.0.0.1:{port}"

        def _post(route: str, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
            req = urllib.request.Request(
                f"{base}{route}",
                data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, json.loads(r.read().decode("utf-8"))

        # 1. Initial live X-Ray detects com.noisy.trackerapp as active with 1 TRACKER
        st1, r1 = _post("/api/action/live-xray", {"serial": "SER1", "tracker_limit": 5})
        assert st1 == 200 and r1["ok"] is True
        nodes1 = {n["id"]: n for n in r1["graph"]["nodes"]["left"]}
        assert nodes1["app-com.noisy.trackerapp"]["badge"] == "1 TRACKER"
        assert nodes1["app-com.noisy.trackerapp"]["state"] == "active"

        # 2. Cage com.noisy.trackerapp via Deck route
        st2, r2 = _post("/api/action/android-cage", {"serial": "SER1", "package_id": "com.noisy.trackerapp", "level": "balanced"})
        assert st2 == 200 and r2["ok"] is True
        tx_id = r2["evidence"]["normalized_result"]["tx_id"]
        assert isinstance(tx_id, str) and tx_id.startswith("tx-")

        # 3. Follow-up live X-Ray reflects CAGED state + severed wires immediately!
        st3, r3 = _post("/api/action/live-xray", {"serial": "SER1", "tracker_limit": 5, "reuse_cached_trackers": True})
        assert st3 == 200 and r3["ok"] is True
        nodes3 = {n["id"]: n for n in r3["graph"]["nodes"]["left"]}
        assert nodes3["app-com.noisy.trackerapp"]["badge"] == "CAGED"
        assert nodes3["app-com.noisy.trackerapp"]["state"] == "caged"
        assert r3["graph"]["stats"]["severed_wires"] >= 2
        assert r3["graph"]["stats"]["latest_tx_id"] == tx_id

        # 4. Undo rolls back the cage AND follow-up X-Ray restores active tracker node without erasing trackers!
        st4, r4 = _post("/api/action/undo", {"tx_id": tx_id})
        assert st4 == 200 and r4["ok"] is True
        assert r4["evidence"]["normalized_result"]["status"] == "rolled_back"

        st5, r5 = _post("/api/action/live-xray", {"serial": "SER1", "tracker_limit": 5, "reuse_cached_trackers": True})
        assert st5 == 200 and r5["ok"] is True
        nodes5 = {n["id"]: n for n in r5["graph"]["nodes"]["left"]}
        assert nodes5["app-com.noisy.trackerapp"]["badge"] == "1 TRACKER"
        assert nodes5["app-com.noisy.trackerapp"]["state"] == "active"
        assert r5["graph"]["stats"]["latest_tx_id"] is None
    finally:
        server.shutdown()
        server.server_close()

    # C12-2 regression: Layer-4-only partial_failure cage (`add_netpolicy_bg_blacklist`) survives cold restart AND clears on Undo
    def runner_l4_only(argv: list[str], **kw: Any) -> CommandResult:
        if len(argv) >= 4 and argv[1] == "-s" and argv[3] == "shell":
            sh = argv[4:]
            if sh[:3] == ["cmd", "appops", "set"]:
                return _res(argv, "", stderr="appops denied", rc=1)
            if sh[:2] == ["am", "set-standby-bucket"]:
                return _res(argv, "", stderr="standby denied", rc=1)
            if sh[:3] == ["dumpsys", "deviceidle", "whitelist"] and len(sh) >= 4:
                return _res(argv, "", stderr="doze denied", rc=1)
        return runner(argv, **kw)

    adb_l4 = AdbProvider(adb_path="adb", runner=runner_l4_only)
    ledger_l4 = EvidenceLedger(tmp_path / "c12_2_l4_only")
    srv_a = create_deck_server(host="127.0.0.1", port=0, ledger=ledger_l4, adb=adb_l4)
    port_a = srv_a.server_address[1]
    ta = threading.Thread(target=srv_a.serve_forever, daemon=True)
    ta.start()
    try:
        base_a = f"http://127.0.0.1:{port_a}"

        def _post_a(route: str, payload: dict[str, Any]) -> dict[str, Any]:
            req = urllib.request.Request(
                f"{base_a}{route}",
                data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5) as r:
                return json.loads(r.read().decode("utf-8"))

        _post_a("/api/action/live-xray", {"serial": "SER1", "tracker_limit": 5})
        cage_l4 = _post_a("/api/action/android-cage", {"serial": "SER1", "package_id": "com.noisy.trackerapp", "level": "balanced"})
        assert cage_l4["evidence"]["normalized_result"]["status"] == "partial_failure"
        tx_l4 = cage_l4["evidence"]["normalized_result"]["tx_id"]
        assert isinstance(tx_l4, str) and tx_l4.startswith("tx-")

        # Cold-restart check: a fresh Deck server reading ONLY SQLite ledger recognizes add_netpolicy_bg_blacklist as CAGED
        srv_cold = create_deck_server(host="127.0.0.1", port=0, ledger=ledger_l4, adb=adb_l4)
        port_c = srv_cold.server_address[1]
        tc = threading.Thread(target=srv_cold.serve_forever, daemon=True)
        tc.start()
        try:
            req_c = urllib.request.Request(
                f"http://127.0.0.1:{port_c}/api/action/live-xray",
                data=json.dumps({"serial": "SER1", "tracker_limit": 5}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req_c, timeout=5) as rc:
                cold_res = json.loads(rc.read().decode("utf-8"))
            cold_nodes = {n["id"]: n for n in cold_res["graph"]["nodes"]["left"]}
            assert cold_nodes["app-com.noisy.trackerapp"]["badge"] == "CAGED"
            assert cold_nodes["app-com.noisy.trackerapp"]["state"] == "caged"
        finally:
            srv_cold.shutdown()
            srv_cold.server_close()

        # Warm session Undo check: rolling back tx_l4 restores com.noisy.trackerapp back to active 1 TRACKER
        undo_l4 = _post_a("/api/action/undo", {"tx_id": tx_l4})
        assert undo_l4["evidence"]["normalized_result"]["status"] == "rolled_back"
        warm_after = _post_a("/api/action/live-xray", {"serial": "SER1", "tracker_limit": 5, "reuse_cached_trackers": True})
        warm_nodes = {n["id"]: n for n in warm_after["graph"]["nodes"]["left"]}
        assert warm_nodes["app-com.noisy.trackerapp"]["badge"] == "1 TRACKER"
        assert warm_nodes["app-com.noisy.trackerapp"]["state"] == "active"
    finally:
        srv_a.shutdown()
        srv_a.server_close()
