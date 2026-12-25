"""Adversarial regression suite covering every C1-C2, H1-H5, and M1-M4 security & fidelity invariant."""

from __future__ import annotations

import json
import shutil
import struct
import threading
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest

from superphreak.application.doctor import run_doctor
from superphreak.application.drift import check_ota_drift
from superphreak.application.remediate import apply_remediation, plan_remediation, undo_transaction
from superphreak.application.setup import run_setup
from superphreak.deck.server import create_deck_server
from superphreak.domain.brick_guard import evaluate_actions
from superphreak.domain.errors import ErrorCategory, SuperPhreakError
from superphreak.domain.models import DeviceOS, PlannedAction
from superphreak.domain.profiles import DeviceManifest, get_preset_manifest
from superphreak.ledger.store import EvidenceLedger
from superphreak.ledger.transactions import prepare_transaction_artifacts
from superphreak.parsers.feeds import FeedRegistry
from superphreak.parsers.ios_privacy_report import audit_ios_privacy_report
from superphreak.parsers.pcap_dns import inspect_pcap_trackers
from superphreak.providers.adb_provider import AdbProvider, android_shell_quote
from superphreak.providers.ios_provider import IosProvider
from superphreak.providers.process import CommandResult


# ---------- C1: Remote shell injection & Undo script injection ----------


def test_c1_brick_guard_blocks_setting_shell_injection_and_quotes_values() -> None:
    inj_action = PlannedAction(
        action_id="inj#1",
        os=DeviceOS.ANDROID,
        kind="set_setting",
        target="custom_key",
        parameters={"namespace": "global", "key": "custom_key", "value": "1; id > /sdcard/pwned"},
        revert_kind="set_setting",
        revert_parameters={"namespace": "global", "key": "custom_key", "value": "0"},
        mutates_target=True,
    )
    verdict = evaluate_actions([inj_action])
    assert not verdict.passed
    assert verdict.findings[0].reason_code == "UNSAFE_SETTING_VALUE"

    # Benign value with space & apostrophe is safely POSIX-quoted for Android /system/bin/sh.
    quoted = android_shell_quote("Sam's Pixel")
    assert quoted == "'Sam'\\''s Pixel'"
    with pytest.raises(SuperPhreakError):
        android_shell_quote("bad\nline")


def test_c1_undo_script_rejects_newline_and_flag_device_ids(tmp_path: Path) -> None:
    with pytest.raises(SuperPhreakError) as exc:
        prepare_transaction_artifacts(
            tx_id="tx-123456",
            device_id="SER123\nrm -rf / #",
            os_kind=DeviceOS.ANDROID,
            actions=[],
            transactions_root=tmp_path,
        )
    assert exc.value.category == ErrorCategory.INVALID_REQUEST

    with pytest.raises(SuperPhreakError):
        prepare_transaction_artifacts(
            tx_id="tx-123456",
            device_id="--flag-injection",
            os_kind=DeviceOS.ANDROID,
            actions=[],
            transactions_root=tmp_path,
        )


# ---------- H1: Multi-launcher trap, set_appop guard, hyphenated iOS IDs, profile path traversal ----------


def test_h1_brick_guard_multi_launcher_appops_dns_mode_and_ios_ids() -> None:
    # Simultaneous removal of OEM launcher AND Niagara must be blocked!
    both_launchers = [
        PlannedAction("a1", DeviceOS.ANDROID, "disable_package", "com.sec.android.app.launcher", revert_kind="enable_package"),
        PlannedAction("a2", DeviceOS.ANDROID, "disable_package", "bitpit.launcher", revert_kind="enable_package"),
    ]
    v = evaluate_actions(
        both_launchers,
        installed_packages={"com.sec.android.app.launcher", "bitpit.launcher"},
    )
    assert not v.passed
    assert all(f.reason_code == "LAST_LAUNCHER_TRAP" for f in v.findings)

    # set_appop on boot-critical package & declared capability must be blocked!
    appop_actions = [
        PlannedAction("op1", DeviceOS.ANDROID, "set_appop", "com.android.systemui", parameters={"op": "RUN_ANY_IN_BACKGROUND", "mode": "ignore"}, revert_kind="set_appop"),
        PlannedAction("op2", DeviceOS.ANDROID, "set_appop", "com.google.android.projection.gearhead", parameters={"op": "RUN_ANY_IN_BACKGROUND", "mode": "ignore"}, revert_kind="set_appop"),
        PlannedAction("op3", DeviceOS.ANDROID, "set_appop", "com.example.shop", parameters={"op": "bad op!", "mode": "bogus"}, revert_kind="set_appop"),
    ]
    v_op = evaluate_actions(appop_actions, declared_capabilities=["android_auto"])
    assert not v_op.passed
    assert len(v_op.blocked_actions) == 3

    # private_dns_mode=hostname without valid specifier blocked
    dns_only = [
        PlannedAction("d1", DeviceOS.ANDROID, "set_setting", "private_dns_mode", parameters={"namespace": "global", "key": "private_dns_mode", "value": "hostname"}, revert_kind="set_setting"),
    ]
    v_dns = evaluate_actions(dns_only)
    assert not v_dns.passed
    assert v_dns.findings[0].reason_code == "MISSING_DNS_HOSTNAME"

    # Hyphenated iOS bundle ID accepted; path-traversal profile ID rejected!
    ios_ok = [
        PlannedAction("i1", DeviceOS.IOS, "uninstall_ios_app", "com.my-company.my-app", revert_kind="manual"),
    ]
    assert evaluate_actions(ios_ok).passed is True

    ios_traversal = [
        PlannedAction("i2", DeviceOS.IOS, "install_ios_profile", "../../evil", parameters={"preset": "quad9"}, revert_kind="remove_ios_profile"),
    ]
    v_trav = evaluate_actions(ios_traversal)
    assert not v_trav.passed
    assert v_trav.findings[0].reason_code == "INVALID_PROFILE_IDENTIFIER"


# ---------- H2 + M2: Deck XSS elimination, Host/Origin/CT checks, zero doctor ledger pollution ----------


def test_h2_m2_deck_security_headers_no_innerhtml_and_no_ledger_pollution(tmp_path: Path) -> None:
    ui_html = (Path(__file__).resolve().parents[1] / "src" / "superphreak" / "deck" / "ui.html").read_text(encoding="utf-8")
    assert ".innerHTML" not in ui_html
    assert "onclick=" not in ui_html

    ledger = EvidenceLedger(tmp_path / "deck_sec")
    server = create_deck_server(host="127.0.0.1", port=0, ledger=ledger)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        # Passive /api/overview refreshes must NOT create duplicate doctor/list_devices rows.
        for _ in range(3):
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/overview", timeout=5) as r:
                ov = json.loads(r.read().decode("utf-8"))
                assert ov["ok"] is True
                assert ov["evidence_total"] == 0

        # DNS rebinding Host header rejected with 403
        req_host = urllib.request.Request(f"http://127.0.0.1:{port}/api/overview", headers={"Host": "evil.attacker.example"})
        with pytest.raises(urllib.error.HTTPError) as e1:
            urllib.request.urlopen(req_host, timeout=5)
        assert e1.value.code == 403

        # Cross-origin POST rejected with 403
        req_orig = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/plan",
            data=b'{"preset":"android-everyday-clean"}',
            headers={"Content-Type": "application/json", "Origin": "https://evil.example"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as e2:
            urllib.request.urlopen(req_orig, timeout=5)
        assert e2.value.code == 403

        # Non-JSON POST rejected with 415
        req_ct = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/plan",
            data=b"preset=android-everyday-clean",
            headers={"Content-Type": "text/plain"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as e3:
            urllib.request.urlopen(req_ct, timeout=5)
        assert e3.value.code == 415
    finally:
        server.shutdown()
        server.server_close()
        t.join(timeout=3)


# ---------- H3: SQLite connections properly closed on Windows ----------


def test_h3_sqlite_connections_closed_cleanly_allowing_immediate_rmtree(tmp_path: Path) -> None:
    state_dir = tmp_path / "ephemeral_state"
    ledger = EvidenceLedger(state_dir)
    run_doctor(ledger=ledger)
    assert ledger.count_evidence() == 1
    # On Windows this raises PermissionError [WinError 32] if any SQLite handle leaked!
    shutil.rmtree(state_dir)
    assert not state_dir.exists()


# ---------- H4: Drift checks custom & grayscale settings + cross-namespace dedup ----------


def test_h4_drift_detects_calm_grayscale_custom_settings_and_cross_namespace_dedup(tmp_path: Path) -> None:
    # Cross-namespace dedup must keep BOTH global/foo and secure/foo.
    manifest = DeviceManifest(
        name="dual-ns",
        os=DeviceOS.ANDROID,
        settings={"global": {"shared_key": "1"}, "secure": {"shared_key": "0"}},
    )
    expanded = manifest.expand_actions()
    assert len(expanded) == 2
    assert {(a.parameters["namespace"], a.parameters["key"]) for a in expanded} == {
        ("global", "shared_key"),
        ("secure", "shared_key"),
    }

    # Calm-phone preset grayscale setting drift must be caught via live read!
    calm = get_preset_manifest("android-calm-phone")
    assert calm is not None

    def _runner(argv: list[str], *, operation: str, **_: Any) -> CommandResult:
        cmd = argv[1:]
        if cmd[:3] == ["-s", "DEV1", "shell"]:
            sh = cmd[3:]
            if sh[:1] == ["getprop"]:
                return CommandResult(argv, 0, "Pixel\n", "", 1, 6, 0)
            if sh[:3] == ["pm", "list", "packages"]:
                return CommandResult(argv, 0, "", "", 1, 0, 0)
            if sh[:2] == ["settings", "get"]:
                # Grayscale is OFF (drifted from calm preset's expected "1")!
                if sh[2] == "secure" and sh[3] == "accessibility_display_daltonizer_enabled":
                    return CommandResult(argv, 0, "0\n", "", 1, 2, 0)
                return CommandResult(argv, 0, "0.0\n", "", 1, 4, 0)
            if sh[:2] == ["dumpsys", "battery"]:
                return CommandResult(argv, 0, "level: 90\n", "", 1, 10, 0)
            if sh[:1] == ["wm"]:
                return CommandResult(argv, 0, "420\n", "", 1, 4, 0)
            if sh[:2] == ["pm", "path"]:
                return CommandResult(argv, 1, "", "", 1, 0, 0)
        return CommandResult(argv, 0, "", "", 1, 0, 0)

    adb = AdbProvider(adb_path="/fake/adb", runner=_runner)
    ledger = EvidenceLedger(tmp_path / "drift_state")
    drift = check_ota_drift(calm, device_id="DEV1", adb=adb, ledger=ledger)
    assert drift.normalized_result["in_sync"] is False
    targets = {d["target"] for d in drift.normalized_result["deltas"]}
    assert "secure/accessibility_display_daltonizer_enabled" in targets


# ---------- H5 + M3: ADB stdout 'unauthorized', check_shizuku rc=1, pull path safety, setup home_override, iOS pcap/NO_COLOR ----------


def test_h5_m3_adb_edge_cases_setup_isolation_and_ios_capture(tmp_path: Path) -> None:
    def _adb_runner(argv: list[str], *, operation: str, **_: Any) -> CommandResult:
        sh = argv[3:] if len(argv) > 3 else []
        if sh[:3] == ["shell", "dumpsys", "package"]:
            # rc=0 stdout legitimately mentioning the word "unauthorized" must NOT raise DEVICE_UNAUTHORIZED!
            return CommandResult(argv, 0, "versionName=1.0\n# comment: unauthorized access denied\n", "", 1, 50, 0)
        if sh[:3] == ["shell", "pm", "path"] and sh[3] == "moe.shizuku.privileged.api":
            # Real Android returns exit code 1 when package is absent.
            return CommandResult(argv, 1, "", "", 1, 0, 0)
        if sh[:3] == ["shell", "pm", "path"] and sh[3] == "com.evil.drive":
            return CommandResult(argv, 0, "package:/data/app/C:escape.apk\n", "", 1, 30, 0)
        return CommandResult(argv, 0, "", "", 1, 0, 0)

    adb = AdbProvider(adb_path="/fake/adb", runner=_adb_runner)
    pkg_info = adb.inspect_package("SER1", "com.example.ok")
    assert pkg_info["version_name"] == "1.0"
    assert adb.check_shizuku("SER1")["shizuku_installed"] is False
    with pytest.raises(SuperPhreakError) as p_exc:
        adb.pull_package_apks("SER1", "com.evil.drive", tmp_path / "out")
    assert p_exc.value.category == ErrorCategory.PATH_SAFETY_VIOLATION

    # Windows home_override must NOT leak to real APPDATA for claude_desktop.
    fake_home = tmp_path / "isolated_home"
    dry = run_setup(client="claude_desktop", dry_run=True, home_override=fake_home, ledger=EvidenceLedger(tmp_path / "s"))
    assert Path(dry.normalized_result["config_path"]).resolve().is_relative_to(fake_home.resolve())

    # iOS provider passes NO_COLOR=1, rejects leading '-', and runs bounded capture_pcap.
    captured_env: dict[str, str] = {}

    def _ios_runner(argv: list[str], *, operation: str, env: dict[str, str] | None = None, **_: Any) -> CommandResult:
        if env:
            captured_env.update(env)
        if "pcap" in argv:
            Path(argv[-1]).write_bytes(b"FAKE-PCAP-DATA")
            return CommandResult(argv, 0, "", "", 5, 0, 0)
        return CommandResult(argv, 0, "4.19.0\n", "", 1, 7, 0)

    ios = IosProvider(cli_argv=["/fake/pymobiledevice3"], runner=_ios_runner)
    ios.inspect_client()
    assert captured_env.get("NO_COLOR") == "1"
    with pytest.raises(SuperPhreakError):
        ios.remove_profile("--bad-udid", "com.example.p")
    cap = ios.capture_pcap("IOS-UDID-001", tmp_path / "cap.pcap", duration_s=5)
    assert cap["size_bytes"] == len(b"FAKE-PCAP-DATA")


# ---------- M1: Real Apple v4 interval deduplication, PCAPNG + Darwin DLT_RAW=12, malformed feed resilience ----------


def test_m1_real_ios_report_intervals_pcapng_darwin_raw_and_resilient_feeds(tmp_path: Path) -> None:
    # Paired intervalBegin + intervalEnd with lowercase category="contacts" -> counted ONCE!
    rep = tmp_path / "real_v4.ndjson"
    rep.write_text(
        "\n".join(
            [
                json.dumps({
                    "type": "access",
                    "category": "contacts",
                    "kind": "intervalBegin",
                    "identifier": "UUID-1",
                    "accessor": {"identifier": "com.example.chat"},
                    "timeStamp": "2026-12-24T10:00:00Z",
                }),
                json.dumps({
                    "type": "access",
                    "category": "contacts",
                    "kind": "intervalEnd",
                    "identifier": "UUID-1",
                    "accessor": {"identifier": "com.example.chat"},
                    "timeStamp": "2026-12-24T10:02:00Z",
                }),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    rec = audit_ios_privacy_report(rep)
    sa = rec.normalized_result["sensor_accesses"]
    assert len(sa) == 1
    assert sa[0]["sensor"] == "Contacts"
    assert sa[0]["event_count"] == 1
    assert sa[0]["first_seen"] == "2026-12-24T10:00:00Z"
    assert sa[0]["last_seen"] == "2026-12-24T10:02:00Z"

    # Build a real PCAPNG containing an Apple PKTAP frame whose inner DLT is Darwin DLT_RAW (12)!
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in "app.adjust.com".split(".")) + b"\x00"
    dns = struct.pack("!HHHHHH", 0x5678, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", 1, 1)
    udp = struct.pack("!HHHH", 55000, 53, 8 + len(dns), 0) + dns
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 3, 0, 64, 17, 0, b"\x0a\x00\x00\x02", b"\x01\x01\x01\x01")
    pktap_hdr = bytearray(108)
    struct.pack_into("<III", pktap_hdr, 0, 108, 0, 12)  # inner_dlt = Darwin DLT_RAW (12)
    struct.pack_into("<i", pktap_hdr, 52, 777)
    pktap_hdr[56 : 56 + 7] = b"CellApp"
    frame = bytes(pktap_hdr) + ip + udp

    def _pad4(b: bytes) -> bytes:
        rem = len(b) % 4
        return b if rem == 0 else b + b"\x00" * (4 - rem)

    # SHB (0x0A0D0D0A), IDB (0x00000001, linktype=149), EPB (0x00000006)
    shb_body = struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)
    shb_len = 12 + len(shb_body)
    shb = struct.pack("<II", 0x0A0D0D0A, shb_len) + shb_body + struct.pack("<I", shb_len)

    idb_body = struct.pack("<HHI", 149, 0, 65535)
    idb_len = 12 + len(idb_body)
    idb = struct.pack("<II", 0x00000001, idb_len) + idb_body + struct.pack("<I", idb_len)

    padded_frame = _pad4(frame)
    epb_body = struct.pack("<IIIII", 0, 0, 0, len(frame), len(frame)) + padded_frame
    epb_len = 12 + len(epb_body)
    epb = struct.pack("<II", 0x00000006, epb_len) + epb_body + struct.pack("<I", epb_len)

    pcapng_path = tmp_path / "cellular.pcapng"
    pcapng_path.write_bytes(shb + idb + epb)
    pcap_rec = inspect_pcap_trackers(pcapng_path)
    res = pcap_rec.normalized_result
    assert res["capture_format"] == "pcapng"
    assert res["tracker_host_count"] == 1
    assert res["tracker_hosts"][0]["hostname"] == "app.adjust.com"
    assert res["tracker_hosts"][0]["processes"] == ["CellApp (pid=777)"]

    # Resilient external feeds: list-root UAD, regex-escaped Exodus, malformed file isolated, empty name rejected.
    fdir = tmp_path / "feeds"
    reg = FeedRegistry(feeds_dir=fdir)
    with pytest.raises(SuperPhreakError):
        reg.import_local_feed(name="!!!", kind="domain_list", source_path=pcapng_path)

    uad_list = tmp_path / "uad_list.json"
    uad_list.write_text(json.dumps([{"id": "com.list.bloat", "removal": "Recommended", "description": "List format"}]), encoding="utf-8")
    exodus = tmp_path / "exodus.json"
    exodus.write_text(json.dumps({"trackers": {"1": {"name": "EscapedSDK", "categories": ["Analytics"], "code_signature": r"com\.escaped\.sdk\/"}}}), encoding="utf-8")
    corrupt = tmp_path / "corrupt.json"
    corrupt.write_text("{broken json", encoding="utf-8")

    reg.import_local_feed(name="uad-list", kind="uad_json", source_path=uad_list)
    reg.import_local_feed(name="exodus-re", kind="exodus_json", source_path=exodus)
    reg.import_local_feed(name="corrupt-one", kind="uad_json", source_path=corrupt)

    reloaded = FeedRegistry(feeds_dir=fdir)
    reloaded.load_external_feeds()
    assert reloaded.classify_bloat("com.list.bloat")["tier"] == "recommended"
    assert reloaded.match_dex_class("com.escaped.sdk.Tracker")["name"] == "EscapedSDK"
    assert any(e["feed"] == "corrupt-one" for e in reloaded.feed_errors)


# ---------- C2 + M3: Partial failure undo scoping & unverified mutation status ----------


def test_c2_m3_partial_failure_reverts_only_executed_and_flags_unverified(tmp_path: Path) -> None:
    calls: list[list[str]] = []

    def _runner(argv: list[str], *, operation: str, **_: Any) -> CommandResult:
        calls.append(list(argv))
        sh = argv[3:] if len(argv) > 3 else []
        if sh[:4] == ["shell", "pm", "list", "packages"]:
            out = (
                "package:/app/a.apk=com.example.okpkg\n"
                "package:/app/b.apk=com.example.failpkg\n"
                "package:/app/c.apk=com.example.unverifiedpkg\n"
            )
            if "-e" in sh:
                out = "package:com.example.okpkg\npackage:com.example.failpkg\npackage:com.example.unverifiedpkg\n"
            return CommandResult(argv, 0, out, "", 1, len(out), 0)
        if sh[:3] == ["shell", "pm", "disable-user"]:
            pkg = sh[-1]
            if pkg == "com.example.okpkg":
                return CommandResult(argv, 0, f"Package {pkg} new state: disabled-user\n", "", 1, 40, 0)
            if pkg == "com.example.failpkg":
                return CommandResult(argv, 1, "", "SecurityException: cannot disable\n", 1, 0, 34)
            if pkg == "com.example.unverifiedpkg":
                # Exits 0 without confirming disabled state!
                return CommandResult(argv, 0, "unexpected output\n", "", 1, 17, 0)
        if sh[:3] == ["shell", "pm", "enable"]:
            pkg = sh[-1]
            return CommandResult(argv, 0, f"Package {pkg} new state: enabled\n", "", 1, 35, 0)
        return CommandResult(argv, 0, "", "", 1, 0, 0)

    adb = AdbProvider(adb_path="/fake/adb", runner=_runner)
    ledger = EvidenceLedger(tmp_path / "pf_state")
    manifest = DeviceManifest(
        name="partial-test",
        os=DeviceOS.ANDROID,
        disable_packages=["com.example.okpkg", "com.example.failpkg", "com.example.unverifiedpkg"],
    )
    applied = apply_remediation(manifest, device_id="DEVPF1", adb=adb, ledger=ledger)
    res = applied.normalized_result
    assert res["status"] == "partial_failure"
    assert res["applied_count"] == 1
    assert res["failed_count"] == 1
    assert res["unverified_count"] == 1
    statuses = {r["target"]: r["status"] for r in res["results"]}
    assert statuses["com.example.unverifiedpkg"] == "unverified"

    # Standalone undo.sh must NOT contain failed com.example.failpkg!
    undo_sh = Path(res["undo_artifacts"]["undo_sh"]).read_text(encoding="utf-8")
    assert "com.example.okpkg" in undo_sh
    assert "com.example.failpkg" not in undo_sh

    # undo_transaction must NOT attempt to revert com.example.failpkg!
    calls.clear()
    rolled = undo_transaction(res["tx_id"], adb=adb, ledger=ledger)
    assert rolled.normalized_result["status"] == "rolled_back"
    reverted_targets = [r["target"] for r in rolled.normalized_result["results"]]
    assert "com.example.okpkg" in reverted_targets
    assert "com.example.failpkg" not in reverted_targets


# ---------- Cutoff #2 F1-F6 Adversarial Regression Tests ----------


def test_f1_trailing_newline_regex_bypass_and_revert_param_validation(tmp_path: Path) -> None:
    # Trailing \n in setting key, appop, trim_caches, profile target, and revert_parameters must ALL be blocked!
    m = DeviceManifest(name="nl-inj", os=DeviceOS.ANDROID, settings={"global": {"foo\n": "reboot"}})
    v = evaluate_actions(m.expand_actions())
    assert not v.passed
    assert v.findings[0].reason_code == "INVALID_SETTING_KEY"

    adb = AdbProvider(adb_path="/fake/adb")
    with pytest.raises(SuperPhreakError):
        adb.write_setting("DEV1", "global", "foo\n", "reboot")
    with pytest.raises(SuperPhreakError):
        adb.set_appop("DEV1", "com.example.app", "RUN_ANY_IN_BACKGROUND\n", "ignore")
    with pytest.raises(SuperPhreakError):
        adb.trim_caches("DEV1", "10G\n")

    ios_nl = [
        PlannedAction(
            "p1",
            DeviceOS.IOS,
            "install_ios_profile",
            "com.superphreak.dns.quad9\n",
            parameters={"preset": "quad9"},
            revert_kind="remove_ios_profile",
        )
    ]
    assert evaluate_actions(ios_nl).passed is False

    # transactions.py must reject malicious revert_parameters even if called directly!
    bad_revert = [
        PlannedAction(
            "r1",
            DeviceOS.ANDROID,
            "set_setting",
            "window_animation_scale",
            parameters={"namespace": "global", "key": "window_animation_scale", "value": "0.5"},
            revert_kind="set_setting",
            revert_parameters={"namespace": "global", "key": "k; id", "value": "0"},
        )
    ]
    with pytest.raises(SuperPhreakError):
        prepare_transaction_artifacts(
            tx_id="tx-f1test",
            device_id="DEV1",
            os_kind=DeviceOS.ANDROID,
            actions=bad_revert,
            transactions_root=tmp_path,
        )


def test_f2_powershell_unicode_smart_quote_escaping_and_utf8_bom(tmp_path: Path) -> None:
    # Phone-read prior setting containing all 4 Unicode smart single quotes + command separator!
    tricky = "Sam\u2019s \u2018Pixel\u201a \u201b; Write-Output PWN; #"
    actions = [
        PlannedAction(
            "s1",
            DeviceOS.ANDROID,
            "set_setting",
            "device_name",
            parameters={"namespace": "global", "key": "device_name", "value": "CleanPhone"},
            revert_kind="set_setting",
            revert_parameters={"namespace": "global", "key": "device_name"},
        )
    ]
    art = prepare_transaction_artifacts(
        tx_id="tx-f2ps",
        device_id="DEV1",
        os_kind=DeviceOS.ANDROID,
        actions=actions,
        transactions_root=tmp_path,
        prior_settings={"global/device_name": tricky},
    )
    ps_raw = Path(art["undo_ps1"]).read_bytes()
    # Must begin with UTF-8 BOM so Windows PowerShell 5.1 decodes non-ASCII properly.
    assert ps_raw.startswith(b"\xef\xbb\xbf")
    ps_text = ps_raw.decode("utf-8-sig")
    for q in ("\u2018", "\u2019", "\u201a", "\u201b"):
        assert (q + q) in ps_text


def test_f3_codex_toml_preserves_array_of_tables_and_header_comments(tmp_path: Path) -> None:
    import tomllib

    fake_home = tmp_path / "codex_home"
    cfg = fake_home / ".codex" / "config.toml"
    cfg.parent.mkdir(parents=True)
    cfg.write_text(
        'model = "gpt-5"\n\n'
        "[mcp_servers.superphreak] # user comment\n"
        'command = "old"\n'
        'args = ["mcp"]\n\n'
        "[[projects]]\n"
        'path = "/important/repo"\n',
        encoding="utf-8",
    )
    ledger = EvidenceLedger(tmp_path / "f3_state")
    res = run_setup(client="codex", dry_run=False, home_override=fake_home, ledger=ledger)
    assert res.normalized_result["applied"] is True
    parsed = tomllib.loads(cfg.read_text(encoding="utf-8"))
    assert parsed["projects"] == [{"path": "/important/repo"}]
    assert parsed["mcp_servers"]["superphreak"]["command"] == "superphreak"


def test_f4_disabled_alternative_launcher_does_not_bypass_last_launcher_trap(tmp_path: Path) -> None:
    def _runner(argv: list[str], *, operation: str, **_: Any) -> CommandResult:
        sh = argv[3:] if len(argv) > 3 else []
        if sh[:4] == ["shell", "pm", "list", "packages"]:
            if "-e" in sh:
                # ONLY the OEM launcher is enabled; Niagara is installed but DISABLED!
                return CommandResult(argv, 0, "package:com.sec.android.app.launcher\n", "", 1, 36, 0)
            out = (
                "package:/system/priv-app/SecLauncher/base.apk=com.sec.android.app.launcher\n"
                "package:/data/app/Niagara/base.apk=bitpit.launcher\n"
            )
            return CommandResult(argv, 0, out, "", 1, len(out), 0)
        return CommandResult(argv, 0, "", "", 1, 0, 0)

    adb = AdbProvider(adb_path="/fake/adb", runner=_runner)
    ledger = EvidenceLedger(tmp_path / "f4_state")
    manifest = DeviceManifest(
        name="remove-oem-launcher",
        os=DeviceOS.ANDROID,
        disable_packages=["com.sec.android.app.launcher"],
    )
    plan = plan_remediation(manifest, device_id="DEV3", adb=adb, ledger=ledger)
    bg = plan.normalized_result["brick_guard"]
    assert bg["passed"] is False
    assert bg["findings"][0]["reason_code"] == "LAST_LAUNCHER_TRAP"


def test_f5_undo_reports_unverified_and_skips_zero_executed_results(tmp_path: Path) -> None:
    def _runner(argv: list[str], *, operation: str, **_: Any) -> CommandResult:
        sh = argv[3:] if len(argv) > 3 else []
        if sh[:4] == ["shell", "pm", "list", "packages"]:
            out = "package:/app/a.apk=com.example.okpkg\n"
            if "-e" in sh:
                out = "package:com.example.okpkg\n"
            return CommandResult(argv, 0, out, "", 1, len(out), 0)
        if sh[:3] == ["shell", "pm", "disable-user"]:
            return CommandResult(argv, 0, "Package com.example.okpkg new state: disabled-user\n", "", 1, 50, 0)
        if sh[:3] == ["shell", "pm", "enable"]:
            # Silent noop: rc=0, but output does NOT confirm enabled!
            return CommandResult(argv, 0, "Permission denied or silent noop\n", "", 1, 33, 0)
        return CommandResult(argv, 0, "", "", 1, 0, 0)

    adb = AdbProvider(adb_path="/fake/adb", runner=_runner)
    ledger = EvidenceLedger(tmp_path / "f5_state")
    manifest = DeviceManifest(name="f5", os=DeviceOS.ANDROID, disable_packages=["com.example.okpkg"])
    applied = apply_remediation(manifest, device_id="DEV5", adb=adb, ledger=ledger)
    undone = undo_transaction(applied.normalized_result["tx_id"], adb=adb, ledger=ledger)
    assert undone.normalized_result["status"] == "rollback_partial"
    assert undone.normalized_result["unverified_count"] == 1
    assert undone.normalized_result["results"][0]["status"] == "unverified"
    assert undone.coverage.value == "partial"


def test_f6_pktap_recursion_deck_ipv6_host_ios_malformed_types_and_setting_override(tmp_path: Path) -> None:
    # 1. Nested PKTAP-in-PKTAP must NOT raise RecursionError.
    nested = bytearray()
    for _ in range(1200):
        hdr = bytearray(76)
        struct.pack_into("<III", hdr, 0, 76, 0, 149)  # inner_dlt = 149 (PKTAP)
        nested.extend(hdr)
    pcap_path = tmp_path / "nested.pcap"
    buf = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 149))
    buf.extend(struct.pack("<IIII", 1700000000, 0, len(nested), len(nested)))
    buf.extend(nested)
    pcap_path.write_bytes(bytes(buf))
    rec = inspect_pcap_trackers(pcap_path)
    assert rec.normalized_result["packet_count"] == 1
    assert rec.normalized_result["unique_host_count"] == 0

    # 2. Deck rejects Host: [::1].evil.com with 403.
    ledger = EvidenceLedger(tmp_path / "f6_deck")
    server = create_deck_server(host="127.0.0.1", port=0, ledger=ledger)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        req = urllib.request.Request(f"http://127.0.0.1:{port}/api/overview", headers={"Host": "[::1].evil.com"})
        with pytest.raises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(req, timeout=5)
        assert e.value.code == 403
    finally:
        server.shutdown()
        server.server_close()
        t.join(timeout=3)

    # 3. Malformed field types in iOS privacy report land in unparsed_lines instead of crashing.
    bad_rep = tmp_path / "bad_types.ndjson"
    bad_rep.write_text(
        json.dumps({"type": "networkActivity", "bundleID": "a", "domain": "x.com", "hits": "bad"})
        + "\n"
        + json.dumps({"type": "access", "accessor": "not-a-dict", "category": "contacts"})
        + "\n",
        encoding="utf-8",
    )
    irec = audit_ios_privacy_report(bad_rep)
    assert irec.coverage.value == "partial"
    assert len(irec.normalized_result["unparsed_lines"]) == 2

    # 4. Explicit manifest [settings] override recipe default values!
    override_m = DeviceManifest(
        name="custom-anim",
        os=DeviceOS.ANDROID,
        recipes=["android.ui.snappy_animations"],
        settings={"global": {"window_animation_scale": "0.25"}},
    )
    expanded = override_m.expand_actions()
    vals = {
        a.parameters["key"]: a.parameters["value"]
        for a in expanded
        if a.kind == "set_setting" and a.parameters["namespace"] == "global"
    }
    assert vals["window_animation_scale"] == "0.25"
    assert vals["transition_animation_scale"] == "0.5"


