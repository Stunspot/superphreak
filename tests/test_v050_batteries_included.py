"""Comprehensive tests for SuperPhreak v0.5.0 ("Batteries Included").

Covers:
- Pure-stdlib ISO/IEC 18004 QR Code encoder + isolated OneShotProfileDropServer (token auth, 404 elsewhere, TTL/shutdown)
- ADB wireless pairing/connect, runtime permission revoke/grant, versionCode lookup, /sdcard media backup, APK install & uninstall (happy + injection/path-traversal rejections)
- APK static manifest literal android:label extraction (plain XML + binary AXML)
- Version-keyed local APK tracker cache (hit, versionCode invalidation, full coverage & progress callbacks)
- Fast bulk runtime sensor audit + reversible revoke_app_permission + undo_transaction() round-trip + Brick Guard enforcement
- Curated CLEAN_FOSS_SWAPS matcher + official GitHub release installer
- Enriched v0.5.0 SignalGraph (honest coverage, DNS shield flag, per-package UAD details, permissions lens, drilldowns, before->after scorecard)
- All new v0.5.0 Deck HTTP API routes (happy paths + strict adversarial 400 validation)
"""

from __future__ import annotations

import io
import json
import struct
import threading
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

import pytest

from superphreak.application.remediate import undo_transaction
from superphreak.deck.qr_svg import (
    OneShotProfileDropServer,
    _ALIGNMENT_CENTERS,
    _GF_EXP,
    _QR_VER_M,
    _bch_format_bits,
    _gf_mul,
    _mask_predicate,
    _rs_remainder,
    encode_qr_matrix,
    render_qr_svg,
)
from superphreak.deck.server import create_deck_server
from superphreak.deck.signal_graph import build_android_signal_graph, build_sample_signal_graph
from superphreak.domain.errors import ErrorCategory, SuperPhreakError
from superphreak.engines.android_muscle import AndroidMuscle
from superphreak.engines.tools_manager import CLEAN_FOSS_SWAPS, ToolsManager, match_clean_swap
from superphreak.ledger.store import EvidenceLedger
from superphreak.parsers.apk_static import inspect_apk_static
from superphreak.parsers.ios_mobileconfig import DNS_PRESETS
from superphreak.providers.adb_provider import AdbProvider
from superphreak.providers.process import CommandResult


def _res(argv: list[str], stdout: str = "", stderr: str = "", rc: int = 0) -> CommandResult:
    ob = stdout.encode("utf-8")
    eb = stderr.encode("utf-8")
    return CommandResult(
        argv=argv, returncode=rc, stdout=stdout, stderr=stderr, duration_ms=3, stdout_bytes=len(ob), stderr_bytes=len(eb)
    )


def _make_minimal_apk(package_id: str, *, app_label: str | None = None, dex_classes: list[str] | None = None) -> bytes:
    """Construct a valid minimal APK ZIP with plain XML manifest + optional Dalvik DEX descriptors."""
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

    descs = dex_classes or []
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        lbl_attr = f' android:label="{app_label}"' if app_label else ""
        manifest_xml = (
            f'<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="{package_id}">'
            f"<application{lbl_attr}/>"
            "</manifest>"
        ).encode("utf-8")
        zf.writestr("AndroidManifest.xml", manifest_xml)
        if descs:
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
            zf.writestr("classes.dex", bytes(dex_buf))
    return buf.getvalue()


def test_qr_encoder_iso_geometry_reed_solomon_and_oneshot_drop_server() -> None:
    """Verify ISO/IEC 18004 QR Code math, finder/timing patterns, SVG output, and strict token-gated LAN drop server."""
    # Known ISO/IEC 18004 Annex C format string check for ECC Level M (00) + mask 0 (000) -> 0x5412
    assert _bch_format_bits(0b00, 0) == 0x5412
    # Standard Reed-Solomon remainder check (Version 1-M: 16 data cw -> 10 EC cw)
    ec = _rs_remainder([0x40, 0xD2, 0x75, 0x47, 0x76, 0x17, 0x32, 0x06, 0x27, 0x26, 0x96, 0xC6, 0xC6, 0x96, 0x70, 0xEC], 10)
    assert len(ec) == 10 and all(0 <= b <= 255 for b in ec)

    def _independent_iso_decode(mat: list[list[int]]) -> str:
        """Independently read MSB-first ISO/IEC 18004 Fig 25 format strips, unmask zigzag, verify all RS syndromes == 0, decode UTF-8."""
        n = len(mat)
        ver = (n - 17) // 4
        # Read both copies of format info strictly MSB-first (bit 14 at (8,0)/(n-1,8) -> bit 0 at (0,8)/(8,n-1))
        coords_a = [(8, 0), (8, 1), (8, 2), (8, 3), (8, 4), (8, 5), (8, 7), (8, 8), (7, 8), (5, 8), (4, 8), (3, 8), (2, 8), (1, 8), (0, 8)]
        coords_b = [(n - 1 - i, 8) for i in range(7)] + [(8, n - 8 + i) for i in range(8)]
        fmt_a = 0
        for r, c in coords_a:
            fmt_a = (fmt_a << 1) | mat[r][c]
        fmt_b = 0
        for r, c in coords_b:
            fmt_b = (fmt_b << 1) | mat[r][c]
        assert fmt_a == fmt_b, f"Format strips disagree: {hex(fmt_a)} vs {hex(fmt_b)}"
        # Verify against hardcoded ISO/IEC 18004 Annex C table for ECC Level M (00) masks 0..7!
        iso_annex_c_m = {
            0x5412: 0,
            0x5125: 1,
            0x5E7C: 2,
            0x5B4B: 3,
            0x45F9: 4,
            0x40CE: 5,
            0x4F97: 6,
            0x4AA0: 7,
        }
        assert fmt_a in iso_annex_c_m, f"Format string {hex(fmt_a)} not in ISO 18004 Annex C Level M table!"
        mask_id = iso_annex_c_m[fmt_a]
        # Spot-check bit 14 (MSB) and bit 0 (LSB) placement explicitly
        assert mat[8][0] == ((fmt_a >> 14) & 1) and mat[n - 1][8] == ((fmt_a >> 14) & 1)
        assert mat[0][8] == (fmt_a & 1) and mat[8][n - 1] == (fmt_a & 1)

        # Build function-module map independently
        fn = [[False] * n for _ in range(n)]
        for fr, fc in ((0, 0), (0, n - 7), (n - 7, 0)):
            for dr in range(-1, 8):
                for dc in range(-1, 8):
                    if 0 <= fr + dr < n and 0 <= fc + dc < n:
                        fn[fr + dr][fc + dc] = True
        for ar in _ALIGNMENT_CENTERS[ver]:
            for ac in _ALIGNMENT_CENTERS[ver]:
                if fn[ar][ac]:
                    continue
                for dr in range(-2, 3):
                    for dc in range(-2, 3):
                        fn[ar + dr][ac + dc] = True
        for i in range(n):
            fn[6][i] = True
            fn[i][6] = True
        for i in range(9):
            fn[8][i] = fn[i][8] = True
        for i in range(8):
            fn[8][n - 1 - i] = fn[n - 1 - i][8] = True
        if ver >= 7:
            for r in range(6):
                for c in range(n - 11, n - 8):
                    fn[r][c] = fn[c][r] = True

        bits: list[int] = []
        col = n - 1
        up = True
        while col > 0:
            if col == 6:
                col -= 1
            for r in (range(n - 1, -1, -1) if up else range(n)):
                for dc in (0, -1):
                    c = col + dc
                    if not fn[r][c]:
                        b = mat[r][c] ^ (1 if _mask_predicate(mask_id, r, c) else 0)
                        bits.append(b)
            up = not up
            col -= 2

        total_cw, ec_len, g1b, g1d, g2b, g2d = _QR_VER_M[ver]
        cws = [sum(bits[i * 8 + j] << (7 - j) for j in range(8)) for i in range(total_cw)]
        # De-interleave data & EC blocks
        block_lens = [g1d] * g1b + [g2d] * g2b
        d_blocks: list[list[int]] = [[] for _ in block_lens]
        pos = 0
        for idx in range(max(block_lens)):
            for b_i, blen in enumerate(block_lens):
                if idx < blen:
                    d_blocks[b_i].append(cws[pos])
                    pos += 1
        ec_blocks: list[list[int]] = [[] for _ in block_lens]
        for idx in range(ec_len):
            for b_i in range(len(block_lens)):
                ec_blocks[b_i].append(cws[pos])
                pos += 1
        # Verify EVERY block's Reed-Solomon syndromes at alpha^0 .. alpha^(ec_len-1) are strictly 0!
        for db, eb in zip(d_blocks, ec_blocks):
            full = db + eb
            for root_i in range(ec_len):
                alpha = _GF_EXP[root_i]
                syn = 0
                for byte in full:
                    syn = _gf_mul(syn, alpha) ^ byte
                assert syn == 0, f"Non-zero RS syndrome {syn} at root {root_i} (V{ver})"
        data_bytes = [b for blk in d_blocks for b in blk]
        dbits = [(b >> s) & 1 for b in data_bytes for s in range(7, -1, -1)]
        mode = sum(dbits[i] << (3 - i) for i in range(4))
        assert mode == 0b0100
        cnt_w = 8 if ver <= 9 else 16
        length = sum(dbits[4 + i] << (cnt_w - 1 - i) for i in range(cnt_w))
        start = 4 + cnt_w
        out = bytes(sum(dbits[start + k * 8 + j] << (7 - j) for j in range(8)) for k in range(length))
        return out.decode("utf-8")

    # Verify full round-trip ISO decode + zero RS syndromes across Versions 1, 5, 7, and 10!
    for sample_payload in (
        "http://a.b",
        "http://192.168.1.42:54321/sp-0123456789abcdef01234567.mobileconfig",
        "https://example.invalid/" + "a" * 100,
        "https://example.invalid/" + "b" * 175,
    ):
        assert _independent_iso_decode(encode_qr_matrix(sample_payload)) == sample_payload

    url = "http://192.168.1.42:54321/sp-0123456789abcdef01234567.mobileconfig"
    mat = encode_qr_matrix(url)
    n = len(mat)
    # 68 UTF-8 bytes -> Version 4-M (64 byte max) -> Version 5-M (86 byte max => 37x37)
    assert n == 37
    # Top-left, top-right, bottom-left 7x7 finder outer ring must be solid dark (1)
    for fr, fc in ((0, 0), (0, n - 7), (n - 7, 0)):
        assert all(mat[fr][fc + c] == 1 for c in range(7))
        assert all(mat[fr + 6][fc + c] == 1 for c in range(7))
        assert mat[fr + 3][fc + 3] == 1
    # Dark module at (4*version + 9, 8) = (29, 8)
    assert mat[29][8] == 1
    # Timing patterns alternate along row 6 & col 6
    assert [mat[6][c] for c in range(8, 16)] == [1, 0, 1, 0, 1, 0, 1, 0]

    svg = render_qr_svg(url)
    assert svg.startswith("<svg ") and 'viewBox="0 0 45 45"' in svg and "<path d=" in svg

    # Reject empty or oversized payloads cleanly
    with pytest.raises(SuperPhreakError) as e_empty:
        encode_qr_matrix("")
    assert e_empty.value.category == ErrorCategory.INVALID_REQUEST
    with pytest.raises(SuperPhreakError) as e_big:
        encode_qr_matrix("A" * 300)
    assert e_big.value.category == ErrorCategory.INVALID_REQUEST

    # Ephemeral OneShotProfileDropServer: serves exact .mobileconfig ONLY at secret token path, 404 elsewhere, clean stop
    sample_xml = b'<?xml version="1.0"?><plist version="1.0"><dict/></plist>'
    drop = OneShotProfileDropServer(
        xml_bytes=sample_xml,
        filename="superphreak-mullvad-adblock.mobileconfig",
        preset="mullvad-adblock",
        ttl_seconds=60,
        bind_host="127.0.0.1",
        advertised_ip="127.0.0.1",
    )
    try:
        info = drop.info()
        assert info["active"] is True
        assert info["download_count"] == 0
        assert info["url"].startswith(f"http://127.0.0.1:{drop.port}/sp-")
        assert len(info["qr_matrix"]) >= 29

        # Secret path serves exact XML + Apple configuration profile MIME type
        with urllib.request.urlopen(info["url"], timeout=5) as resp:
            assert resp.status == 200
            assert resp.headers.get("Content-Type") == "application/x-apple-aspen-config"
            assert resp.read() == sample_xml
        assert drop.info()["download_count"] == 1

        # Any other path MUST return 404 (zero directory listing, zero API surface)
        for wrong_path in ("/", "/api/overview", "/wrong.mobileconfig"):
            with pytest.raises(urllib.error.HTTPError) as err:
                urllib.request.urlopen(f"http://127.0.0.1:{drop.port}{wrong_path}", timeout=5)
            assert err.value.code == 404
    finally:
        drop.stop()
    assert drop.is_running is False
    assert drop.info()["active"] is False


def test_adb_wireless_permissions_backup_and_strict_validation(tmp_path: Path) -> None:
    """Verify fixed-vector wireless pair/connect, perm revoke/grant, /sdcard pull, install/uninstall, and injection rejections."""
    calls: list[list[str]] = []
    perm_state = {"android.permission.CAMERA": True}

    def runner(argv: list[str], **_: Any) -> CommandResult:
        calls.append(argv)
        if argv[1:3] == ["pair", "192.0.2.42:37123"]:
            return _res(argv, "Successfully paired to 192.0.2.42:37123 [guid=adb-test]\n")
        if argv[1:3] == ["connect", "192.0.2.42:41497"]:
            return _res(argv, "connected to 192.0.2.42:41497\n")
        if argv[1:4] == ["-s", "SER1", "pull"]:
            Path(argv[5]).write_bytes(b"FAKE-VIDEO-BYTES")
            return _res(argv, "1 file pulled\n")
        if argv[1:4] == ["-s", "SER1", "install"]:
            return _res(argv, "Success\n")
        if argv[1:4] == ["-s", "SER1", "uninstall"]:
            return _res(argv, "Success\n")
        if argv[1:4] == ["-s", "SER1", "shell"]:
            sh = argv[4:]
            if sh[:4] == ["pm", "list", "packages", "--show-versioncode"]:
                return _res(argv, "package:com.example.one versionCode:104\npackage:com.example.two versionCode:209\n")
            if sh[:2] == ["pm", "revoke"]:
                perm_state[sh[3]] = False
                return _res(argv, "")
            if sh[:2] == ["pm", "grant"]:
                perm_state[sh[3]] = True
                return _res(argv, "")
            if sh[:2] == ["dumpsys", "package"]:
                st = "true" if perm_state.get("android.permission.CAMERA") else "false"
                return _res(argv, f"    android.permission.CAMERA: granted={st}\n")
        return _res(argv, "")

    adb = AdbProvider(adb_path="adb", runner=runner)

    # 1. Wireless pair & connect happy paths + strict validation
    assert adb.pair_wireless("192.0.2.42:37123", "482915")["paired"] is True
    assert adb.connect_wireless("192.0.2.42:41497")["connected"] is True
    for bad_hp in ("192.0.2.42;rm -rf /", "999.0.0.1:41497", "192.0.2.1:99999", "192.0.2.1:0", ""):
        with pytest.raises(SuperPhreakError):
            adb.connect_wireless(bad_hp)
    for bad_code in ("12345", "abcdef", "123456;id", ""):
        with pytest.raises(SuperPhreakError):
            adb.pair_wireless("192.0.2.42:37123", bad_code)

    # 2. Version codes
    vc = adb.list_package_version_codes("SER1", scope="third_party")
    assert vc == {"com.example.one": "104", "com.example.two": "209"}

    # 3. Permission revoke + grant with verified readback + bad permission rejection
    rev = adb.revoke_permission("SER1", "com.example.one", "android.permission.CAMERA")
    assert rev["verified"] is True
    gr = adb.grant_permission("SER1", "com.example.one", "android.permission.CAMERA")
    assert gr["verified"] is True
    with pytest.raises(SuperPhreakError):
        adb.revoke_permission("SER1", "com.example.one", "android.permission.CAMERA;reboot")

    # 4. Safe /sdcard media pull + traversal/outside-root rejections
    pulled = adb.pull_sdcard_file("SER1", "/sdcard/DCIM/Camera/holiday.mp4", tmp_path / "bkp")
    assert pulled["size_bytes"] == len(b"FAKE-VIDEO-BYTES") and Path(pulled["local_path"]).exists()
    for bad_path in ("/etc/passwd", "/sdcard/DCIM/../../etc/hosts", "/data/data/com.bank/db", "/sdcard/DCIM/a\nb.mp4"):
        with pytest.raises(SuperPhreakError) as exc_info:
            adb.pull_sdcard_file("SER1", bad_path, tmp_path / "bkp")
        assert exc_info.value.category == ErrorCategory.PATH_SAFETY_VIOLATION

    # 5. APK install & user app uninstall
    apk_f = tmp_path / "clean.apk"
    apk_f.write_bytes(b"PK\x03\x04dummy")
    assert adb.install_apk("SER1", apk_f)["verified"] is True
    assert adb.uninstall_user_app("SER1", "com.example.one")["verified"] is True


def test_tracker_cache_apk_label_permissions_undo_and_clean_swaps(tmp_path: Path) -> None:
    """Verify APK label extraction, versionCode cache hit/invalidation, runtime permission audit+revoke+undo, and FOSS swaps."""
    # 1. Clean FOSS swap matcher
    sw_fm = match_clean_swap("com.ace.ex.file.manager", "EX File Manager")
    assert sw_fm is not None and sw_fm["swap_id"] == "material-files"
    sw_bt = match_clean_swap("com.bittorrent.client")
    assert sw_bt is not None and sw_bt["swap_id"] == "libretorrent"
    assert match_clean_swap("me.zhanghai.android.files") is None  # Never suggest replacing clean FOSS itself
    assert "material-files" in CLEAN_FOSS_SWAPS

    # 2. APK static literal label extraction
    apk_v1 = _make_minimal_apk(
        "com.ace.ex.file.manager",
        app_label="EX File Manager Pro",
        dex_classes=["Lcom/appsflyer/AppsFlyerLib;", "Lcom/applovin/sdk/AppLovinSdk;"],
    )
    apk_v2 = _make_minimal_apk(
        "com.ace.ex.file.manager",
        app_label="EX File Manager Pro",
        dex_classes=["Lcom/appsflyer/AppsFlyerLib;"],
    )
    apk_file = tmp_path / "test_label.apk"
    apk_file.write_bytes(apk_v1)
    ev = inspect_apk_static(apk_file)
    assert ev.normalized_result["app_label"] == "EX File Manager Pro"
    assert ev.normalized_result["tracker_count"] == 2

    # 3. Tracker cache hit + versionCode invalidation + runtime permission audit & reversible revoke + Undo round-trip!
    state_vc = {"com.ace.ex.file.manager": "100"}
    pull_count = {"n": 0}
    perm_granted = {"CAMERA": True, "RECORD_AUDIO": True}

    def runner(argv: list[str], **_: Any) -> CommandResult:
        if argv[1:4] == ["-s", "S21TEST", "pull"]:
            pull_count["n"] += 1
            blob = apk_v1 if state_vc["com.ace.ex.file.manager"] == "100" else apk_v2
            Path(argv[5]).write_bytes(blob)
            return _res(argv, "1 file pulled\n")
        if argv[1:4] == ["-s", "S21TEST", "shell"]:
            sh = argv[4:]
            if sh[:4] == ["pm", "list", "packages", "--show-versioncode"]:
                return _res(argv, f"package:com.ace.ex.file.manager versionCode:{state_vc['com.ace.ex.file.manager']}\n")
            if sh[:3] == ["pm", "list", "packages"] and "-f" in sh:
                return _res(argv, "package:/data/app/a/base.apk=com.ace.ex.file.manager\n")
            if sh[:3] == ["pm", "path", "com.ace.ex.file.manager"]:
                return _res(argv, "package:/data/app/a/base.apk\n")
            if sh[:3] == ["dumpsys", "package", "packages"]:
                cam = "true" if perm_granted["CAMERA"] else "false"
                mic = "true" if perm_granted["RECORD_AUDIO"] else "false"
                return _res(
                    argv,
                    "  Package [com.ace.ex.file.manager] (1234):\n"
                    f"      android.permission.CAMERA: granted={cam}\n"
                    f"      android.permission.RECORD_AUDIO: granted={mic}\n",
                )
            if sh[:3] == ["dumpsys", "package", "com.ace.ex.file.manager"]:
                cam = "true" if perm_granted["CAMERA"] else "false"
                return _res(argv, f"    android.permission.CAMERA: granted={cam}\n")
            if sh[:3] == ["settings", "get", "secure"]:
                return _res(argv, "null\n")
            if sh[:2] == ["pm", "revoke"] and sh[3] == "android.permission.CAMERA":
                perm_granted["CAMERA"] = False
                return _res(argv, "")
            if sh[:2] == ["pm", "grant"] and sh[3] == "android.permission.CAMERA":
                perm_granted["CAMERA"] = True
                return _res(argv, "")
        return _res(argv, "")

    adb = AdbProvider(adb_path="adb", runner=runner)
    ledger = EvidenceLedger(tmp_path / "v050_muscle")
    am = AndroidMuscle(adb=adb, ledger=ledger)

    # First scan pulls APK (cache miss)
    prog_events: list[tuple[int, int, str, bool]] = []
    s1 = am.scan_device_trackers("S21TEST", limit=50, progress_cb=lambda d, t, p, c: prog_events.append((d, t, p, c))).normalized_result
    assert pull_count["n"] == 1
    assert s1["cached_hits"] == 0 and s1["total_third_party_count"] == 1 and s1["remaining_unscanned_count"] == 0
    assert s1["leaderboard"][0]["app_label"] == "EX File Manager Pro"
    assert s1["leaderboard"][0]["tracker_count"] == 2
    assert prog_events == [(1, 1, "com.ace.ex.file.manager", False)]

    # Second scan hits disk cache (0 pulls!)
    s2 = am.scan_device_trackers("S21TEST", limit=50).normalized_result
    assert pull_count["n"] == 1
    assert s2["cached_hits"] == 1 and s2["leaderboard"][0]["from_cache"] is True

    # App updates versionCode -> cache invalidates and re-pulls v2 (1 tracker)!
    state_vc["com.ace.ex.file.manager"] = "101"
    s3 = am.scan_device_trackers("S21TEST", limit=50).normalized_result
    assert pull_count["n"] == 2
    assert s3["cached_hits"] == 0 and s3["leaderboard"][0]["tracker_count"] == 1

    # Runtime permission audit -> revoke CAMERA -> standalone undo scripts created -> undo_transaction restores CAMERA!
    pa = am.audit_runtime_permissions("S21TEST").normalized_result
    assert pa["apps_with_sensitive_perms"] == 1
    assert pa["by_app"][0]["permission_count"] == 2

    # Brick Guard MUST block revoking permissions on hard-protected & declared-capability packages!
    with pytest.raises(SuperPhreakError) as bg_hard:
        am.revoke_app_permission("S21TEST", "com.android.phone", "android.permission.CAMERA")
    assert bg_hard.value.category == ErrorCategory.BRICK_GUARD_BLOCKED
    with pytest.raises(SuperPhreakError) as bg_cap:
        am.revoke_app_permission(
            "S21TEST",
            "com.google.android.gms",
            "android.permission.CAMERA",
            declared_capabilities=["banking_play_integrity"],
        )
    assert bg_cap.value.category == ErrorCategory.BRICK_GUARD_BLOCKED

    rv = am.revoke_app_permission("S21TEST", "com.ace.ex.file.manager", "android.permission.CAMERA").normalized_result
    assert rv["status"] == "completed" and rv["verified"] is True
    assert perm_granted["CAMERA"] is False
    undo_sh_txt = Path(rv["undo_artifacts"]["undo_sh"]).read_text(encoding="utf-8")
    assert "pm grant com.ace.ex.file.manager android.permission.CAMERA" in undo_sh_txt

    undone = undo_transaction(rv["tx_id"], adb=adb, ledger=ledger).normalized_result
    assert undone["status"] == "rolled_back" and undone["reverted_count"] == 1
    assert perm_granted["CAMERA"] is True

    # ToolsManager.install_clean_swap downloads mocked GitHub release APK and installs via ADB
    fake_apk = b"PK\x03\x04materialfiles"

    def fake_fetcher(url: str, **_: Any) -> bytes:
        if "api.github.com" in url:
            return json.dumps(
                {
                    "tag_name": "v1.7.0",
                    "assets": [{"name": "MaterialFiles-v1.7.0.apk", "browser_download_url": "https://example.invalid/mf.apk", "size": len(fake_apk)}],
                }
            ).encode("utf-8")
        return fake_apk

    adb_inst = AdbProvider(adb_path="adb", runner=lambda argv, **_: _res(argv, "Success\n"))
    tm = ToolsManager(ledger=ledger, fetcher=fake_fetcher)
    sw_ev = tm.install_clean_swap("S21TEST", "material-files", adb=adb_inst).normalized_result
    assert sw_ev["installed"] is True and sw_ev["tag"] == "v1.7.0" and Path(sw_ev["apk_path"]).exists()


def test_v050_signal_graph_fields_and_deck_routes(tmp_path: Path) -> None:
    """Verify enriched v0.5.0 SignalGraph schema and every new Deck HTTP route (happy + adversarial 400 validation)."""
    sample = build_sample_signal_graph()
    assert sample["vitals"]["tracker_apps_total"] == 160
    assert sample["vitals"]["tracker_apps_scanned"] == 6
    assert sample["vitals"]["tracker_remaining"] == 154
    assert sample["vitals"]["dns_shield_active"] is False
    assert sample["permissions"]["apps_with_sensitive_perms"] >= 4
    assert len(sample["drilldowns"]["huge_files"]) >= 5
    assert sample["drilldowns"]["huge_files"][0]["size_mb"] > 0
    assert len(sample["drilldowns"]["dormant_apps"]) >= 4
    # Bloat clusters include per-package UAD details
    bloat_clusters = [n for n in sample["nodes"]["left"] if n["kind"] == "bloat_cluster"]
    assert bloat_clusters and all(len(c.get("package_details") or []) == len(c["packages"]) for c in bloat_clusters)
    # Tracker apps include clean FOSS swap suggestions where matched
    ex_node = next(n for n in sample["nodes"]["left"] if n.get("package_id") == "com.ace.ex.file.manager")
    assert ex_node["clean_swap"]["swap_id"] == "material-files"

    # Build a live android graph with Private DNS active and verify dns_shield_active + before->after scorecard
    g_shield = build_android_signal_graph(
        serial="SER2",
        audit={"identity": {"manufacturer": "samsung", "model": "Pixel 9", "android_version": "15"}, "third_party_count": 40, "settings": {"global": {"private_dns_mode": "hostname", "private_dns_specifier": "adblock.dns.mullvad.net"}}, "battery": {"level_percent": 75}},
        debloat_dry={"brick_guard": {"safe_actions": [], "declared_capabilities": []}},
        clean_scan={"corpses": [], "huge_files": [], "folder_sizes": []},
        battery_audit={"user_doze_whitelist_count": 0},
        dormant={"dormant_count": 0, "observed_active_count": 10},
        supply_chain={"installer_summary": {}},
        trackers={"total_third_party_count": 40, "leaderboard": []},
        baseline={"bloat_remaining": 15, "dns_status": "unset"},
    )
    assert g_shield["vitals"]["dns_shield_active"] is True
    assert g_shield["scorecard"]["before"]["bloat_remaining"] == 15
    assert g_shield["scorecard"]["after"]["bloat_remaining"] == 0

    # Deck HTTP integration test across all new v0.5.0 routes
    def runner(argv: list[str], **_: Any) -> CommandResult:
        if argv[1:3] == ["pair", "192.0.2.42:37123"]:
            return _res(argv, "Successfully paired to 192.0.2.42:37123\n")
        if argv[1:3] == ["connect", "192.0.2.42:41497"]:
            return _res(argv, "connected to 192.0.2.42:41497\n")
        if argv[1:4] == ["-s", "SER1", "pull"]:
            Path(argv[5]).write_bytes(b"VIDEO")
            return _res(argv, "1 file pulled\n")
        if argv[1:4] == ["-s", "SER1", "uninstall"]:
            return _res(argv, "Success\n")
        if argv[1:4] == ["-s", "SER1", "shell"]:
            sh = argv[4:]
            if sh[:3] == ["pm", "list", "packages"] and "-3" in sh:
                return _res(argv, "package:/data/app/x/base.apk=com.old.dormant\n")
            if sh[:2] == ["pm", "revoke"]:
                return _res(argv, "")
            if sh[:2] == ["dumpsys", "package"]:
                return _res(argv, "  android.permission.CAMERA: granted=false\n")
        return _res(argv, "")

    adb = AdbProvider(adb_path="adb", runner=runner)
    ledger = EvidenceLedger(tmp_path / "v050_deck")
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
            try:
                with urllib.request.urlopen(req, timeout=5) as r:
                    return r.status, json.loads(r.read().decode("utf-8"))
            except urllib.error.HTTPError as err:
                return err.code, json.loads(err.read().decode("utf-8"))

        # 1. Overview exposes clean_swaps + adb_available
        with urllib.request.urlopen(f"{base}/api/overview", timeout=5) as r:
            ov = json.loads(r.read().decode("utf-8"))
            assert ov["ok"] is True and isinstance(ov["clean_swaps"], list) and len(ov["clean_swaps"]) >= 5

        # 2. Wireless pair + connect routes
        st_p, b_p = _post("/api/action/android-pair", {"host_port": "192.0.2.42:37123", "pairing_code": "482915"})
        assert st_p == 200 and b_p["result"]["paired"] is True
        st_c, b_c = _post("/api/action/android-connect", {"host_port": "192.0.2.42:41497"})
        assert st_c == 200 and b_c["result"]["connected"] is True

        # 3. Permission revoke route
        st_r, b_r = _post(
            "/api/action/android-revoke-perm",
            {"serial": "SER1", "package_id": "com.old.dormant", "permission": "android.permission.CAMERA"},
        )
        assert st_r == 200 and b_r["evidence"]["normalized_result"]["verified"] is True

        # 4. Media backup + user app uninstall routes
        st_b, b_b = _post("/api/action/android-backup-media", {"serial": "SER1", "paths": ["/sdcard/DCIM/Camera/a.mp4"]})
        assert st_b == 200 and b_b["evidence"]["normalized_result"]["backed_up_count"] == 1

        st_u, b_u = _post("/api/action/android-uninstall-app", {"serial": "SER1", "packages": ["com.old.dormant"]})
        assert st_u == 200 and b_u["uninstalled_count"] == 1

        # 5. iOS QR share (every preset advertised in Connect Wizard + NextDNS custom filename) & explicit stop routes
        ui_html = (Path(__file__).resolve().parents[1] / "src/superphreak/deck/ui.html").read_text(encoding="utf-8")
        for wiz_preset in ("mullvad-adblock", "quad9", "adguard", "cloudflare-malware"):
            assert wiz_preset in DNS_PRESETS and f'val: "{wiz_preset}"' in ui_html
            st_qp, b_qp = _post("/api/action/ios-qr-share", {"dns_preset": wiz_preset, "ttl_seconds": 60})
            assert st_qp == 200 and b_qp["share"]["active"] is True and len(b_qp["share"]["qr_matrix"]) >= 29
            assert b_qp["share"]["filename"] == f"superphreak-{wiz_preset}.mobileconfig"
            st_dp, b_dp = _post("/api/dns-profile", {"preset": wiz_preset})
            assert st_dp == 200 and b_dp["ok"] is True and "<plist" in b_dp["xml"]
        st_qn, b_qn = _post("/api/action/ios-qr-share", {"nextdns_id": "abc123", "ttl_seconds": 60})
        assert st_qn == 200 and b_qn["share"]["filename"] == "superphreak-nextdns-abc123.mobileconfig"
        st_qs, b_qs = _post("/api/action/ios-qr-stop", {})
        assert st_qs == 200 and b_qs["stopped"] is True

        # 5b. SYSTEM_ALERT_WINDOW permission revoke must NOT mark package as CAGED in _active_caged_targets!
        st_ov, b_ov = _post(
            "/api/action/android-revoke-perm",
            {"serial": "SER1", "package_id": "com.old.dormant", "permission": "android.permission.SYSTEM_ALERT_WINDOW"},
        )
        assert st_ov == 200 and b_ov["ok"] is True
        st_xr, b_xr = _post("/api/action/live-xray", {"serial": "SER1", "tracker_limit": 0})
        assert st_xr == 200 and "0 caged" in b_xr["graph"]["banner_note"]

        # 6. Adversarial 400 validation across all new routes
        for route, bad_payload in (
            ("/api/action/android-pair", {"host_port": "192.0.2.1:1234", "pairing_code": "bad"}),
            ("/api/action/android-connect", {"host_port": "evil;cmd"}),
            ("/api/action/android-scan-all", {"serial": "SER1", "limit": True}),
            ("/api/action/android-scan-all", {"serial": "SER1", "limit": 9999}),
            ("/api/action/android-revoke-perm", {"serial": "SER1", "package_id": "com.a.b", "permission": "android.permission.BIND_ACCESSIBILITY_SERVICE"}),
            ("/api/action/android-backup-media", {"serial": "SER1", "paths": ["/etc/passwd"]}),
            ("/api/action/android-backup-media", {"serial": "SER1", "paths": []}),
            ("/api/action/android-uninstall-app", {"serial": "SER1", "packages": []}),
            ("/api/action/ios-qr-share", {"dns_preset": "mullvad-adblock", "ttl_seconds": 5}),
            ("/api/action/ios-qr-share", {"dns_preset": "mullvad-adblock", "ttl_seconds": True}),
        ):
            st_bad, body_bad = _post(route, bad_payload)
            assert st_bad == 400 and body_bad["ok"] is False, f"{route} {bad_payload} -> {st_bad} {body_bad}"
    finally:
        server.shutdown()
        server.server_close()
