"""Comprehensive v0.6.0 tests: Inspectable Core Vault, Photo EXIF/Media/Duplicates/Verified-Delete, and Local SMS/iOS sms.db."""

from __future__ import annotations

import base64
import json
import sqlite3
import struct
import threading
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest

from superphreak.deck.server import create_deck_server
from superphreak.deck.signal_graph import build_artifact_signal_graph, build_sample_signal_graph
from superphreak.domain.errors import ErrorCategory, SuperPhreakError
from superphreak.domain.evidence import compute_sha256_bytes
from superphreak.engines.android_muscle import AndroidMuscle
from superphreak.ledger.store import EvidenceLedger
from superphreak.parsers.ios_sms import (
    inspect_ios_backup_sms,
    is_otp_message,
    mask_address,
    render_sms_export,
)
from superphreak.parsers.photo_exif import inspect_jpeg_exif, inspect_photo_file, strip_jpeg_metadata
from superphreak.providers.adb_provider import AdbProvider
from superphreak.providers.process import CommandResult


def _build_synthetic_exif_jpeg(
    *,
    make: str = "Samsung",
    model: str = "Pixel 9",
    lat_dms: tuple[int, int, int] = (40, 6, 38),
    lat_ref: str = "N",
    lon_dms: tuple[int, int, int] = (88, 12, 26),
    lon_ref: str = "W",
    include_icc: bool = True,
    include_comment: bool = True,
) -> bytes:
    """Construct a valid minimal JPEG containing APP0, APP1(EXIF+GPS), APP2(ICC), COM, and SOS scan payload."""
    # Little-endian TIFF header + IFD0 (Make, Model, ExifIFD ptr, GPSIFD ptr) + ExifIFD + GPSIFD
    buf = bytearray()
    buf.extend(b"II")
    buf.extend(struct.pack("<HI", 42, 8))  # magic=42, IFD0 offset=8

    # Lay out IFD0 with 4 entries: 8 + 2 + 4*12 + 4 = 62 bytes
    ifd0_start = 8
    exif_ifd_off = 64
    # ExifIFD has 1 entry (DateTimeOriginal): 2 + 12 + 4 = 18 -> ends at 82
    gps_ifd_off = 88
    # GPSIFD has 4 entries (LatRef, Lat, LonRef, Lon): 2 + 4*12 + 4 = 54 -> ends at 142
    data_off = 148

    make_b = make.encode("ascii") + b"\x00"
    model_b = model.encode("ascii") + b"\x00"
    dt_b = b"2026:12:25 14:30:00\x00"
    lat_b = b"".join(struct.pack("<II", v, 1) for v in lat_dms)
    lon_b = b"".join(struct.pack("<II", v, 1) for v in lon_dms)

    off_make = data_off
    off_model = off_make + len(make_b)
    off_dt = off_model + len(model_b)
    off_lat = off_dt + len(dt_b)
    off_lon = off_lat + len(lat_b)

    tiff = bytearray(off_lon + len(lon_b))
    tiff[0:8] = b"II" + struct.pack("<HI", 42, ifd0_start)

    # IFD0
    p = ifd0_start
    struct.pack_into("<H", tiff, p, 4)
    p += 2
    struct.pack_into("<HHII", tiff, p, 0x010F, 2, len(make_b), off_make)
    p += 12
    struct.pack_into("<HHII", tiff, p, 0x0110, 2, len(model_b), off_model)
    p += 12
    struct.pack_into("<HHII", tiff, p, 0x8769, 4, 1, exif_ifd_off)
    p += 12
    struct.pack_into("<HHII", tiff, p, 0x8825, 4, 1, gps_ifd_off)

    # ExifIFD
    p = exif_ifd_off
    struct.pack_into("<H", tiff, p, 1)
    p += 2
    struct.pack_into("<HHII", tiff, p, 0x9003, 2, len(dt_b), off_dt)

    # GPSIFD
    p = gps_ifd_off
    struct.pack_into("<H", tiff, p, 4)
    p += 2
    lat_ref_val = struct.unpack("<I", (lat_ref.encode("ascii") + b"\x00\x00\x00")[:4])[0]
    lon_ref_val = struct.unpack("<I", (lon_ref.encode("ascii") + b"\x00\x00\x00")[:4])[0]
    struct.pack_into("<HHII", tiff, p, 0x0001, 2, 2, lat_ref_val)
    p += 12
    struct.pack_into("<HHII", tiff, p, 0x0002, 5, 3, off_lat)
    p += 12
    struct.pack_into("<HHII", tiff, p, 0x0003, 2, 2, lon_ref_val)
    p += 12
    struct.pack_into("<HHII", tiff, p, 0x0004, 5, 3, off_lon)

    tiff[off_make : off_make + len(make_b)] = make_b
    tiff[off_model : off_model + len(model_b)] = model_b
    tiff[off_dt : off_dt + len(dt_b)] = dt_b
    tiff[off_lat : off_lat + len(lat_b)] = lat_b
    tiff[off_lon : off_lon + len(lon_b)] = lon_b

    def _seg(marker: int, payload: bytes) -> bytes:
        return bytes([0xFF, marker]) + struct.pack(">H", len(payload) + 2) + payload

    out = bytearray(b"\xFF\xD8")
    out.extend(_seg(0xE0, b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"))  # APP0 JFIF (preserved)
    out.extend(_seg(0xE1, b"Exif\x00\x00" + bytes(tiff)))  # APP1 EXIF+GPS (stripped)
    if include_icc:
        out.extend(_seg(0xE2, b"ICC_PROFILE\x00\x01\x01FAKEICC"))  # APP2 ICC (preserved!)
    if include_comment:
        out.extend(_seg(0xFE, b"Secret Photographer Note"))  # COM (stripped)
    # SOS + minimal dummy entropy scan bytes + EOI (preserved byte-for-byte!)
    scan_payload = b"\x00\x0C\x03\x01\x00\x02\x11\x03\x11\x00\x3F\x00\xAA\xBB\xCC\xDD\xFF\xD9"
    out.extend(b"\xFF\xDA" + scan_payload)
    return bytes(out)


def _create_fake_ios_backup_with_sms(backup_dir: Path) -> Path:
    """Create a minimal unencrypted Apple MobileSync backup with Manifest.db + Library/SMS/sms.db."""
    backup_dir.mkdir(parents=True, exist_ok=True)
    file_id = "3d0d7e5fb2ce288813306e4d4636395e047a3d28"
    sms_dir = backup_dir / file_id[:2]
    sms_dir.mkdir(parents=True, exist_ok=True)
    sms_db = sms_dir / file_id

    mconn = sqlite3.connect(backup_dir / "Manifest.db")
    mconn.execute("CREATE TABLE Files (fileID TEXT, domain TEXT, relativePath TEXT)")
    mconn.execute(
        "INSERT INTO Files VALUES (?, ?, ?)",
        (file_id, "HomeDomain", "Library/SMS/sms.db"),
    )
    mconn.commit()
    mconn.close()

    sconn = sqlite3.connect(sms_db)
    sconn.execute("CREATE TABLE handle (ROWID INTEGER PRIMARY KEY, id TEXT)")
    sconn.execute("CREATE TABLE chat (ROWID INTEGER PRIMARY KEY, guid TEXT)")
    sconn.execute(
        "CREATE TABLE message (ROWID INTEGER PRIMARY KEY, handle_id INTEGER, date INTEGER, is_from_me INTEGER, is_read INTEGER, text TEXT)"
    )
    sconn.execute("CREATE TABLE chat_message_join (chat_id INTEGER, message_id INTEGER)")
    sconn.execute("INSERT INTO handle VALUES (1, '729725')")
    sconn.execute("INSERT INTO handle VALUES (2, '+15550199911')")
    sconn.execute("INSERT INTO chat VALUES (10, 'SMS;-;729725')")
    sconn.execute("INSERT INTO chat VALUES (20, 'iMessage;-;+15550199911')")
    # Apple epoch nanoseconds for 2026-12-24
    ts_ns = (1798150000 - 978307200) * 1_000_000_000
    sconn.execute(
        "INSERT INTO message VALUES (1, 1, ?, 0, 1, ?)",
        (ts_ns, "Your Bank security verification code is 992104. Do not share."),
    )
    sconn.execute(
        "INSERT INTO message VALUES (2, 1, ?, 0, 1, ?)",
        (ts_ns + 60_000_000_000, "Your one-time login code is 441820."),
    )
    sconn.execute(
        "INSERT INTO message VALUES (3, 2, ?, 1, 1, ?)",
        (ts_ns + 120_000_000_000, "Grabbing coffee on the way over!"),
    )
    sconn.executemany("INSERT INTO chat_message_join VALUES (?, ?)", [(10, 1), (10, 2), (20, 3)])
    sconn.commit()
    sconn.close()
    return backup_dir


def _make_v060_mock_adb(tmp_path: Path) -> tuple[AdbProvider, dict[str, bytes]]:
    """Build a deterministic in-memory Android phone fixture with Core Vault pkgs, photos, exact duplicates & SMS."""
    photo_with_exif = _build_synthetic_exif_jpeg()
    dup_bytes = b"IDENTICAL-VIDEO-BYTES-" * 200  # 4,400 bytes (>= 1024)
    unique_bytes = b"UNIQUE-UNBACKED-PHOTO-" * 200
    phone_fs: dict[str, bytes] = {
        "/sdcard/DCIM/Camera/IMG_20261224_1000.jpg": photo_with_exif,
        "/sdcard/DCIM/Camera/VID_trip.mp4": dup_bytes,
        "/sdcard/Download/VID_trip (1).mp4": dup_bytes,
        "/sdcard/DCIM/Screenshots/Screenshot_unique.png": unique_bytes,
    }
    deleted_paths: set[str] = set()

    def _res(argv: list[str], rc: int, out: str, err: str = "") -> CommandResult:
        return CommandResult(argv, rc, out, err, 5, len(out.encode("utf-8")), len(err.encode("utf-8")))

    def runner(argv: list[str], *, operation: str, timeout_s: float = 30.0) -> CommandResult:
        if len(argv) >= 4 and argv[3] == "pull":
            dpath = argv[4]
            dest = Path(argv[5])
            if dpath in phone_fs and dpath not in deleted_paths:
                dest.write_bytes(phone_fs[dpath])
                return _res(argv, 0, "1 file pulled.")
            return _res(argv, 1, "", "remote object does not exist")

        cmd = " ".join(argv[3:])
        if "pm list packages -f" in cmd:
            return _res(
                argv,
                0,
                "\n".join(
                    [
                        "package:/system/framework/framework-res.apk=android",
                        "package:/system/priv-app/SystemUI/SystemUI.apk=com.android.systemui",
                        "package:/system/priv-app/Settings/Settings.apk=com.android.settings",
                        "package:/system/priv-app/GmsCore/GmsCore.apk=com.google.android.gms",
                        "package:/system/priv-app/Phonesky/Phonesky.apk=com.android.vending",
                        "package:/system/priv-app/SecLauncher/SecLauncher.apk=com.sec.android.app.launcher",
                        "package:/system/priv-app/Facebook/FB.apk=com.facebook.appmanager",
                    ]
                ),
            )
        if "pm list packages -e" in cmd:
            return _res(
                argv,
                0,
                "\n".join(
                    [
                        "package:android",
                        "package:com.android.systemui",
                        "package:com.android.settings",
                        "package:com.google.android.gms",
                        "package:com.android.vending",
                        "package:com.sec.android.app.launcher",
                        "package:com.facebook.appmanager",
                    ]
                ),
            )
        if "dumpsys package " in cmd:
            pkg = argv[-1]
            return _res(
                argv,
                0,
                "\n".join(
                    [
                        f"Package [{pkg}]:",
                        "  versionName=15.0.1",
                        "  versionCode=35001 minSdk=34 targetSdk=35",
                        "  installerPackageName=null",
                        "  requested permissions:",
                        "    android.permission.INTERNET",
                        "    android.permission.READ_SMS",
                        "  runtime permissions:",
                        "    android.permission.READ_SMS: granted=true",
                    ]
                ),
            )
        if "content://media/external/images/media" in cmd:
            rows = []
            idx = 0
            for p, data in phone_fs.items():
                if p in deleted_paths or not p.endswith((".jpg", ".png")):
                    continue
                rel_full = p[len("/sdcard/") :]
                rel_dir, fname = rel_full.rsplit("/", 1)
                bucket = rel_dir.rsplit("/", 1)[-1]
                mime = "image/jpeg" if fname.endswith(".jpg") else "image/png"
                rows.append(
                    f"Row: {idx} _id={100+idx}, _display_name={fname}, _size={len(data)}, "
                    f"bucket_display_name={bucket}, date_modified=1766570400, relative_path={rel_dir}/, mime_type={mime}"
                )
                idx += 1
            return _res(argv, 0, "\n".join(rows))
        if "content://media/external/video/media" in cmd:
            rows = []
            idx = 0
            for p, data in phone_fs.items():
                if p in deleted_paths or not p.endswith(".mp4"):
                    continue
                rel_full = p[len("/sdcard/") :]
                rel_dir, fname = rel_full.rsplit("/", 1)
                bucket = rel_dir.rsplit("/", 1)[-1]
                rows.append(
                    f"Row: {idx} _id={200+idx}, _display_name={fname}, _size={len(data)}, "
                    f"bucket_display_name={bucket}, date_modified=1766570500, relative_path={rel_dir}/, duration=12000, mime_type=video/mp4"
                )
                idx += 1
            return _res(argv, 0, "\n".join(rows))
        if "sha256sum " in cmd:
            lines = []
            for p, data in phone_fs.items():
                if p in deleted_paths:
                    continue
                if p in cmd:
                    lines.append(f"{compute_sha256_bytes(data)}  {p}")
            return _res(argv, 0, "\n".join(lines))
        if "rm -f " in cmd and "DELETED_OK" in cmd:
            for p in list(phone_fs.keys()):
                if f"'{p}'" in cmd:
                    deleted_paths.add(p)
                    return _res(argv, 0, "DELETED_OK\n")
            return _res(argv, 1, "", "not found")
        if "MEDIA_SCANNER_SCAN_FILE" in cmd:
            return _res(argv, 0, "Broadcast completed: result=0")
        if "content://sms" in cmd:
            sms_out = (
                "Row: 0 _id=10, thread_id=5, address=729725, date=1766570400000, type=1, read=1, "
                "body=Your Bank verification code is 773412.\nLine 2: do not share, key=val\n"
                "Row: 1 _id=11, thread_id=9, address=+15551234567, date=1766570500000, type=1, read=0, "
                "body=SUPER_SECRET_BODY_TOKEN_987654 dinner at 7pm?\n"
                "Row: 2 _id=12, thread_id=9, address=+15551234567, date=1766570600000, type=2, read=1, "
                "body=Sounds great, see you there!\n"
            )
            return _res(argv, 0, sms_out)
        if "content://mms" in cmd:
            return _res(
                argv,
                0,
                "Row: 0 _id=1, thread_id=9, date=1766570400, m_size=524288\n"
                "Row: 1 _id=2, thread_id=9, date=1766570500, m_size=524288\n",
            )
        return _res(argv, 0, "")

    adb = AdbProvider(runner=runner, adb_path="adb")
    return adb, phone_fs


# ---------------- 1. PURE-STDLIB JPEG EXIF / GPS INSPECTOR & LOSSLESS SCRUBBER ----------------


def test_jpeg_exif_detects_gps_and_strips_losslessly_preserving_icc_and_scan_bytes(tmp_path: Path) -> None:
    raw = _build_synthetic_exif_jpeg()
    info = inspect_jpeg_exif(raw)
    assert info["is_jpeg"] is True
    assert info["has_exif"] is True
    assert info["has_gps"] is True
    assert info["has_comments"] is True
    assert info["camera_make"] == "Samsung"
    assert info["camera_model"] == "Pixel 9"
    assert info["datetime_original"] == "2026:12:25 14:30:00"
    assert abs(float(info["gps_lat"]) - 40.110556) < 0.001
    assert abs(float(info["gps_lon"]) - (-88.207222)) < 0.001
    assert info["strippable_bytes"] > 100

    cleaned, summary = strip_jpeg_metadata(raw)
    assert summary["gps_removed"] is True
    assert summary["verified_clean"] is True
    assert summary["bytes_removed"] == info["strippable_bytes"]
    assert b"ICC_PROFILE" in cleaned  # APP2 color profile preserved!
    assert b"JFIF" in cleaned  # APP0 preserved!
    assert b"\xAA\xBB\xCC\xDD\xFF\xD9" in cleaned  # Exact SOS entropy scan bytes preserved!
    assert b"Exif\x00\x00" not in cleaned
    assert b"Secret Photographer Note" not in cleaned

    after = inspect_jpeg_exif(cleaned)
    assert after["is_jpeg"] is True
    assert after["has_exif"] is False
    assert after["has_gps"] is False
    assert after["has_comments"] is False

    # Also test file inspection + SignalGraph photo plotting
    photo_file = tmp_path / "holiday.jpg"
    photo_file.write_bytes(raw)
    ev = inspect_photo_file(photo_file)
    assert ev.normalized_result["has_gps"] is True
    graph = build_artifact_signal_graph("photo", "holiday.jpg", ev.to_dict())
    assert graph["nodes"]["left"][0]["badge"] == "GPS LEAK"


def test_jpeg_strip_rejects_non_jpeg() -> None:
    with pytest.raises(SuperPhreakError) as exc:
        strip_jpeg_metadata(b"NOT_A_JPEG_FILE_BYTES")
    assert exc.value.category == ErrorCategory.INVALID_REQUEST


# ---------------- 2. OFFLINE iOS BACKUP sms.db READER & EXPORTERS ----------------


def test_ios_backup_sms_reader_otp_detection_and_all_export_formats(tmp_path: Path) -> None:
    bdir = _create_fake_ios_backup_with_sms(tmp_path / "ios_backup_sample")
    rec, msgs = inspect_ios_backup_sms(bdir)
    nr = rec.normalized_result
    assert nr["total_sms"] == 3
    assert nr["thread_count"] == 2
    assert nr["otp_clutter_count"] == 2
    assert nr["shortcode_message_count"] == 2
    assert nr["automated_thread_count"] == 1
    # Privacy check: summary masks phone numbers and contains zero raw bodies
    serialized_summary = json.dumps(nr)
    assert "+15550199911" not in serialized_summary
    assert "***-***-9911" in serialized_summary
    assert "Grabbing coffee" not in serialized_summary

    assert mask_address("+15551234567") == "***-***-4567"
    assert mask_address("729725") == "Short Code 729725"
    assert is_otp_message("729725", "Your login code is 123456") is True
    assert is_otp_message("+15551234567", "See you at dinner tonight") is False

    for fmt in ("html", "json", "csv", "md"):
        raw_bytes, ext = render_sms_export(msgs, fmt=fmt, title="Test Export")
        assert ext == fmt
        text = raw_bytes.decode("utf-8")
        assert "Grabbing coffee on the way over!" in text
        if fmt == "json":
            parsed = json.loads(text)
            assert parsed["count"] == 3


# ---------------- 3. ANDROID CORE VAULT, MEDIA, VERIFIED DELETE & ZERO-PII SMS ----------------


def test_android_core_vault_and_deep_inspect_including_framework_pkg(tmp_path: Path) -> None:
    adb, _ = _make_v060_mock_adb(tmp_path)
    ledger = EvidenceLedger(tmp_path / "state")
    muscle = AndroidMuscle(adb=adb, ledger=ledger)

    vault_rec = muscle.inspect_core_vault("TESTSER1", declared_capabilities=["banking_play_integrity", "google_play_store"])
    vr = vault_rec.normalized_result
    hard_pkgs = {x["package_id"] for x in vr["hard_locked"]}
    assert {"android", "com.android.systemui", "com.android.settings"} <= hard_pkgs
    assert vr["launcher_installed_count"] == 1
    assert vr["launchers"][0]["is_sole_enabled_launcher"] is True
    assert vr["total_protected_unique_count"] >= 6

    # Deep Inspect MUST work even on the dotless core 'android' framework package!
    deep_rec = muscle.inspect_protected_package("TESTSER1", "android")
    dr = deep_rec.normalized_result
    assert dr["package_id"] == "android"
    assert dr["hard_locked"] is True
    assert "bootloop" in str(dr["hard_lock_reason"]).lower()
    assert dr["version_name"] == "15.0.1"
    assert dr["granted_count"] == 1
    assert dr["risky_count"] == 1


def test_android_media_audit_sync_exif_scrub_and_fail_closed_verified_delete(tmp_path: Path) -> None:
    adb, _ = _make_v060_mock_adb(tmp_path)
    ledger = EvidenceLedger(tmp_path / "state")
    muscle = AndroidMuscle(adb=adb, ledger=ledger)

    # 1. Audit discovers albums + byte-identical SHA-256 duplicate!
    med = muscle.audit_phone_media("TESTSER1", include_duplicates=True).normalized_result
    assert med["total_files"] == 4
    assert med["image_count"] == 2
    assert med["video_count"] == 2
    assert med["duplicate_group_count"] == 1
    assert med["duplicate_extra_files"] == 1
    dup = med["duplicate_groups"][0]
    assert dup["keep_path"] == "/sdcard/DCIM/Camera/VID_trip.mp4"
    assert dup["duplicate_paths"] == ["/sdcard/Download/VID_trip (1).mp4"]

    # 2. Fail-closed safety lock: MUST REFUSE deleting an unbacked unique photo!
    with pytest.raises(SuperPhreakError) as exc_unbacked:
        muscle.delete_verified_phone_media("TESTSER1", ["/sdcard/DCIM/Screenshots/Screenshot_unique.png"])
    assert exc_unbacked.value.category == ErrorCategory.BRICK_GUARD_BLOCKED

    # 3. Fail-closed path traversal rejection!
    with pytest.raises(SuperPhreakError) as exc_trav:
        muscle.delete_verified_phone_media("TESTSER1", ["/sdcard/DCIM/../../etc/hosts"])
    assert exc_trav.value.category == ErrorCategory.PATH_SAFETY_VIOLATION

    # 4. Proof B (surviving byte-identical duplicate) works BEFORE any PC backup exists!
    del_dup = muscle.delete_verified_phone_media(
        "TESTSER1",
        ["/sdcard/Download/VID_trip (1).mp4"],
        verified_keep_map={"/sdcard/Download/VID_trip (1).mp4": "/sdcard/DCIM/Camera/VID_trip.mp4"},
    ).normalized_result
    assert del_dup["deleted_count"] == 1
    assert del_dup["deleted"][0]["proof"] == "surviving_duplicate_sha256"

    # 5. Sync Camera album with EXIF share-safe scrubbing -> incremental skip on 2nd run!
    sync1 = muscle.sync_media_album(
        "TESTSER1", bucket="Camera", organize_by_month=True, strip_exif_copies=True
    ).normalized_result
    assert sync1["pulled_count"] == 2
    assert sync1["skipped_already_backed_up"] == 0
    assert sync1["scrubbed_copy_count"] == 1
    scrubbed_path = Path(sync1["scrubbed_copies"][0]["share_safe_path"])
    assert scrubbed_path.exists()
    assert inspect_jpeg_exif(scrubbed_path.read_bytes())["has_gps"] is False

    sync2 = muscle.sync_media_album("TESTSER1", bucket="Camera", organize_by_month=True).normalized_result
    assert sync2["pulled_count"] == 0
    assert sync2["skipped_already_backed_up"] == 2

    # 6. Proof A (SHA-256-verified local PC backup) now unlocks safe deletion of Camera JPEG!
    del_rec = muscle.delete_verified_phone_media(
        "TESTSER1",
        ["/sdcard/DCIM/Camera/IMG_20261224_1000.jpg"],
    ).normalized_result
    assert del_rec["deleted_count"] == 1
    assert del_rec["deleted"][0]["proof"] == "pc_backup_sha256"


def test_android_sms_audit_multiline_search_export_and_zero_pii_ledger(tmp_path: Path) -> None:
    adb, _ = _make_v060_mock_adb(tmp_path)
    ledger = EvidenceLedger(tmp_path / "state")
    muscle = AndroidMuscle(adb=adb, ledger=ledger)

    aud = muscle.audit_sms_inbox("TESTSER1").normalized_result
    assert aud["total_sms"] == 3
    assert aud["total_mms"] == 2
    assert aud["mms_mb"] == 1.0
    assert aud["otp_clutter_count"] == 1
    assert aud["unread_count"] == 1

    # Local-only ephemeral search handles multi-line bodies, OTP filter, and default masking
    res_masked = muscle.search_sms_messages("TESTSER1", query="SUPER_SECRET_BODY_TOKEN_987654")
    assert res_masked["match_count"] == 1
    assert res_masked["addresses_masked"] is True
    assert res_masked["messages"][0]["address"] == "***-***-4567"

    res_otp = muscle.search_sms_messages("TESTSER1", otp_only=True)
    assert res_otp["match_count"] == 1
    assert "Line 2: do not share, key=val" in res_otp["messages"][0]["body"]

    # Export to portable HTML & verify file contents
    exp = muscle.export_sms_archive("TESTSER1", fmt="html").normalized_result
    exp_file = Path(exp["export_path"])
    assert exp_file.exists()
    assert exp["message_count"] == 3
    assert "SUPER_SECRET_BODY_TOKEN_987654" in exp_file.read_text(encoding="utf-8")

    # CRITICAL PRIVACY REDLINE: Verify ZERO raw SMS bodies and ZERO unmasked phone numbers landed in EvidenceLedger!
    all_ledger_text = "\n".join(
        json.dumps(ledger.get_evidence(ev["evidence_id"]).to_dict())
        for ev in ledger.list_evidence(limit=50)
    )
    assert "SUPER_SECRET_BODY_TOKEN_987654" not in all_ledger_text
    assert "+15551234567" not in all_ledger_text


# ---------------- 4. LOOPBACK DECK HTTP ROUTES + SAMPLE v0.6.0 PARITY ----------------


def _http_post_json(base_url: str, path: str, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        f"{base_url}{path}",
        data=data,
        method="POST",
        headers={"Content-Type": "application/json", "Origin": base_url},
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


def test_deck_v060_http_routes_and_sample_graph(tmp_path: Path) -> None:
    sample = build_sample_signal_graph()
    assert sample["core_vault"]["hard_locked_installed_count"] >= 5
    assert sample["media"]["duplicate_extra_files"] >= 1
    assert sample["texts"]["otp_clutter_count"] >= 1

    adb, _ = _make_v060_mock_adb(tmp_path)
    ledger = EvidenceLedger(tmp_path / "deck_state")
    srv = create_deck_server(host="127.0.0.1", port=0, ledger=ledger, adb=adb)
    port = srv.server_address[1]
    base = f"http://127.0.0.1:{port}"
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        # 1. Core Vault + Package Deep Inspect routes
        st, r_vault = _http_post_json(base, "/api/action/android-core-vault", {"serial": "TESTSER1"})
        assert st == 200 and r_vault["ok"] is True
        assert r_vault["evidence"]["normalized_result"]["hard_locked_installed_count"] >= 3

        st, r_pkg = _http_post_json(
            base, "/api/action/android-inspect-package", {"serial": "TESTSER1", "package_id": "android"}
        )
        assert st == 200 and r_pkg["ok"] is True
        assert r_pkg["evidence"]["normalized_result"]["hard_locked"] is True

        # 2. Pure-Python JPEG EXIF scrub upload route + artifact drop route
        jpg_b64 = base64.b64encode(_build_synthetic_exif_jpeg()).decode("ascii")
        st, r_drop = _http_post_json(
            base, "/api/audit-artifact-upload", {"kind": "photo", "filename": "beach.jpg", "content_b64": jpg_b64}
        )
        assert st == 200 and r_drop["ok"] is True
        assert r_drop["evidence"]["normalized_result"]["has_gps"] is True

        st, r_scrub = _http_post_json(
            base, "/api/action/photo-scrub-upload", {"filename": "beach.jpg", "content_b64": jpg_b64}
        )
        assert st == 200 and r_scrub["ok"] is True
        assert r_scrub["summary"]["gps_removed"] is True
        assert r_scrub["summary"]["verified_clean"] is True
        cleaned_raw = base64.b64decode(r_scrub["cleaned_b64"])
        assert inspect_jpeg_exif(cleaned_raw)["has_gps"] is False

        # 3. Media audit + fail-closed unbacked delete rejection (400!)
        st, r_med = _http_post_json(base, "/api/action/android-media-audit", {"serial": "TESTSER1"})
        assert st == 200 and r_med["evidence"]["normalized_result"]["duplicate_extra_files"] == 1

        st, r_bad_del = _http_post_json(
            base,
            "/api/action/android-media-delete",
            {"serial": "TESTSER1", "paths": ["/sdcard/DCIM/Screenshots/Screenshot_unique.png"]},
        )
        assert st == 400 and r_bad_del["ok"] is False

        # 4. SMS audit + ephemeral search + portable export
        st, r_sms_aud = _http_post_json(base, "/api/action/android-sms-audit", {"serial": "TESTSER1"})
        assert st == 200 and r_sms_aud["evidence"]["normalized_result"]["total_sms"] == 3

        st, r_sms_srch = _http_post_json(
            base, "/api/action/android-sms-search", {"serial": "TESTSER1", "query": "773412", "otp_only": True}
        )
        assert st == 200 and r_sms_srch["result"]["match_count"] == 1

        st, r_sms_exp = _http_post_json(
            base, "/api/action/android-sms-export", {"serial": "TESTSER1", "format": "md"}
        )
        assert st == 200 and Path(r_sms_exp["evidence"]["normalized_result"]["export_path"]).exists()

        # 5. Offline iOS Backup sms.db export route
        bdir = _create_fake_ios_backup_with_sms(tmp_path / "ios_bk_http")
        st, r_ios_exp = _http_post_json(
            base, "/api/action/ios-backup-sms-export", {"backup_path": str(bdir), "format": "csv"}
        )
        assert st == 200 and r_ios_exp["message_count"] == 3
        assert Path(r_ios_exp["export_path"]).exists()

        # 6. Adversarial validation (invalid format -> 400, bad limit type -> 400, corrupt Manifest.db -> 400 not 500!)
        st, _ = _http_post_json(base, "/api/action/android-sms-export", {"serial": "TESTSER1", "format": "exe"})
        assert st == 400
        st, _ = _http_post_json(base, "/api/action/android-media-sync", {"serial": "TESTSER1", "limit": True})
        assert st == 400

        corrupt_dir = tmp_path / "corrupt_ios_bk"
        corrupt_dir.mkdir(parents=True, exist_ok=True)
        (corrupt_dir / "Manifest.db").write_bytes(b"NOT_SQLITE_ENCRYPTED_BYTES" * 64)
        st, r_cor = _http_post_json(
            base, "/api/action/ios-backup-sms-export", {"backup_path": str(corrupt_dir), "format": "html"}
        )
        assert st == 400 and r_cor["ok"] is False
    finally:
        srv.shutdown()
        srv.server_close()


def test_ios_sms_security_hardening_cutoff26_regressions(tmp_path: Path) -> None:
    """Regression suite for Cutoff #26 findings: Manifest.db fileID traversal, corrupt DB, URI `#`, CSV formula neutralization, and empty-thread_id privacy."""
    from superphreak.parsers.ios_sms import summarize_messages

    # 1. Manifest.db fileID traversal MUST raise PATH_SAFETY_VIOLATION
    outside_db = tmp_path / "outside_secret.db"
    sconn = sqlite3.connect(outside_db)
    sconn.execute("CREATE TABLE handle (ROWID INTEGER PRIMARY KEY, id TEXT)")
    sconn.execute("CREATE TABLE chat (ROWID INTEGER PRIMARY KEY, guid TEXT)")
    sconn.execute("CREATE TABLE message (ROWID INTEGER PRIMARY KEY, handle_id INTEGER, date INTEGER, is_from_me INTEGER, is_read INTEGER, text TEXT)")
    sconn.execute("CREATE TABLE chat_message_join (chat_id INTEGER, message_id INTEGER)")
    sconn.close()

    evil_dir = tmp_path / "evil_backup"
    evil_dir.mkdir()
    mconn = sqlite3.connect(evil_dir / "Manifest.db")
    mconn.execute("CREATE TABLE Files (fileID TEXT, domain TEXT, relativePath TEXT)")
    mconn.execute("INSERT INTO Files VALUES (?, ?, ?)", ("../outside_secret.db", "HomeDomain", "Library/SMS/sms.db"))
    mconn.commit()
    mconn.close()
    with pytest.raises(SuperPhreakError) as exc_trav:
        inspect_ios_backup_sms(evil_dir)
    assert exc_trav.value.category == ErrorCategory.PATH_SAFETY_VIOLATION

    # 2. Corrupt & empty Manifest.db MUST raise clean UNREADABLE_OUTPUT (never raw sqlite3.Error)
    bad_dir = tmp_path / "bad_manifest"
    bad_dir.mkdir()
    (bad_dir / "Manifest.db").write_bytes(b"\x00\xff" * 2048)
    with pytest.raises(SuperPhreakError) as exc_bad:
        inspect_ios_backup_sms(bad_dir)
    assert exc_bad.value.category == ErrorCategory.UNREADABLE_OUTPUT

    empty_dir = tmp_path / "empty_manifest"
    empty_dir.mkdir()
    (empty_dir / "Manifest.db").write_bytes(b"")
    with pytest.raises(SuperPhreakError) as exc_emp:
        inspect_ios_backup_sms(empty_dir)
    assert exc_emp.value.category == ErrorCategory.UNREADABLE_OUTPUT

    # 3. Backup directory containing `#` and `?` works via percent-encoded SQLite URI
    hash_dir = _create_fake_ios_backup_with_sms(tmp_path / "iPhone #1 Backup")
    rec_hash, msgs_hash = inspect_ios_backup_sms(hash_dir)
    assert rec_hash.normalized_result["total_sms"] == 3
    assert len(msgs_hash) == 3

    # 4. Empty/falsy thread_id NEVER falls back to raw unmasked phone number in summarize_messages
    summary = summarize_messages(
        [{"id": "1", "thread_id": "", "address": "+15558675309", "date_ms": 1700000000000, "body": "hello"}]
    )
    dumped = json.dumps(summary)
    assert "+15558675309" not in dumped
    assert summary["top_threads"][0]["thread_id"].startswith("anon-")
    assert summary["top_threads"][0]["address_masked"] == "***-***-5309"

    # 5. CSV export neutralizes leading spreadsheet formula characters (=, +, -, @, tab, CR)
    csv_bytes, ext = render_sms_export(
        [
            {
                "id": "1",
                "thread_id": "10",
                "date_iso": "2026-12-25 12:00",
                "direction": "in",
                "address": "+15550009999",
                "read": True,
                "body": "=CMD|' /C calc'!A0",
            },
            {
                "id": "2",
                "thread_id": "10",
                "date_iso": "2026-12-25 12:01",
                "direction": "in",
                "address": "@evil",
                "read": True,
                "body": "@SUM(1+1)",
            },
        ],
        fmt="csv",
    )
    assert ext == "csv"
    csv_text = csv_bytes.decode("utf-8")
    assert "'=CMD|' /C calc'!A0" in csv_text
    assert "'@SUM(1+1)" in csv_text
    assert "'+15550009999" in csv_text
    assert "'@evil" in csv_text


def _http_get_json(base_url: str, path: str) -> tuple[int, dict[str, Any]]:
    req = urllib.request.Request(f"{base_url}{path}", method="GET", headers={"Origin": base_url})
    with urllib.request.urlopen(req, timeout=15) as resp:
        return resp.status, json.loads(resp.read().decode("utf-8"))


def test_restore_vault_granular_single_item_restore_and_409_device_lock(tmp_path: Path) -> None:
    """Verify granular single-item Restore Vault rollback + server-side per-device HTTP 409 lock (zero sleep)."""
    entered_uninstall = threading.Event()
    release_uninstall = threading.Event()
    gate_armed = {"active": False}
    removed_pkgs: set[str] = set()
    install_existing_calls: list[str] = []
    appop_modes: dict[tuple[str, str], str] = {}

    def _res(argv: list[str], rc: int, out: str, err: str = "") -> CommandResult:
        return CommandResult(argv, rc, out, err, 5, len(out.encode("utf-8")), len(err.encode("utf-8")))

    def runner(argv: list[str], *, operation: str, timeout_s: float = 30.0) -> CommandResult:
        cmd = " ".join(argv[3:])
        all_pkgs = [
            "android",
            "com.android.systemui",
            "com.facebook.appmanager",
            "com.facebook.services",
        ]
        if "pm list packages -f" in cmd:
            lines = [f"package:/system/app/{p}.apk={p}" for p in all_pkgs if p not in removed_pkgs]
            return _res(argv, 0, "\n".join(lines))
        if "pm list packages -e" in cmd:
            lines = [f"package:{p}" for p in all_pkgs if p not in removed_pkgs]
            return _res(argv, 0, "\n".join(lines))
        if "pm uninstall" in cmd:
            pkg = argv[-1]
            if gate_armed["active"]:
                entered_uninstall.set()
                release_uninstall.wait(timeout=10.0)
            removed_pkgs.add(pkg)
            return _res(argv, 0, "Success\n")
        if "cmd package install-existing" in cmd:
            pkg = argv[-1]
            removed_pkgs.discard(pkg)
            install_existing_calls.append(pkg)
            return _res(argv, 0, f"Package {pkg} installed for user: 0\n")
        if "cmd appops set " in cmd and len(argv) >= 9:
            appop_modes[(argv[6], argv[7])] = argv[8]
            return _res(argv, 0, "")
        if "cmd appops get " in cmd and len(argv) >= 8:
            mode = appop_modes.get((argv[6], argv[7]), "allow")
            return _res(argv, 0, f"{argv[7]}: {mode}\n")
        return _res(argv, 0, "")

    adb = AdbProvider(runner=runner, adb_path="adb")
    ledger = EvidenceLedger(tmp_path / "vault_lock_state")
    srv = create_deck_server(host="127.0.0.1", port=0, ledger=ledger, adb=adb)
    port = srv.server_address[1]
    base = f"http://127.0.0.1:{port}"
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        # 1. Remove 2 pre-installed stubs -> creates 1 checkpoint with 2 individually restorable items
        st, r_deb = _http_post_json(
            base,
            "/api/action/android-debloat",
            {
                "serial": "SERLOCK1",
                "packages": ["com.facebook.appmanager", "com.facebook.services"],
                "mode": "uninstall_user0",
                "dry_run": False,
            },
        )
        assert st == 200 and r_deb["ok"] is True
        tx_id = r_deb["evidence"]["normalized_result"]["tx_id"]
        assert isinstance(tx_id, str) and tx_id.startswith("tx-")

        st, ov1 = _http_get_json(base, "/api/overview")
        assert st == 200
        rv1 = ov1["restore_vault"]
        assert rv1["active_item_count"] == 2
        assert rv1["active_checkpoint_count"] == 1
        appmgr_item = next(it for it in rv1["restorable_items"] if it["target"] == "com.facebook.appmanager")

        # 2. Unknown action_ids MUST return HTTP 400 and NEVER mutate tx status from completed!
        st_unk, r_unk = _http_post_json(
            base,
            "/api/action/undo",
            {"tx_id": tx_id, "action_ids": ["nonexistent#999"]},
        )
        assert st_unk == 400 and r_unk["ok"] is False
        assert ledger.get_transaction(tx_id)["status"] == "completed"

        # 3. Restore ONLY com.facebook.appmanager without rolling back com.facebook.services!
        st, r_part = _http_post_json(
            base,
            "/api/action/undo",
            {"tx_id": tx_id, "action_ids": appmgr_item["action_ids"]},
        )
        assert st == 200 and r_part["ok"] is True
        nr_part = r_part["evidence"]["normalized_result"]
        assert nr_part["status"] == "partially_restored"
        assert nr_part["reverted_count"] == 1
        assert nr_part["remaining_count"] == 1
        assert install_existing_calls == ["com.facebook.appmanager"]

        st, ov2 = _http_get_json(base, "/api/overview")
        rv2 = ov2["restore_vault"]
        assert rv2["active_item_count"] == 1
        assert rv2["restorable_items"][0]["target"] == "com.facebook.services"

        # 4. Restore remaining checkpoint -> only restores com.facebook.services (never double-restores appmanager!)
        st, r_rest = _http_post_json(base, "/api/action/undo", {"tx_id": tx_id})
        assert st == 200 and r_rest["ok"] is True
        assert r_rest["evidence"]["normalized_result"]["status"] == "rolled_back"
        assert r_rest["evidence"]["normalized_result"]["reverted_count"] == 1
        assert install_existing_calls == ["com.facebook.appmanager", "com.facebook.services"]

        # 4b. Legacy rolled_back checkpoint (without restored_action_ids key) MUST be idempotent (0 duplicate calls!)
        tx_leg = ledger.get_transaction(tx_id)
        plan_leg = dict(tx_leg["plan"])
        plan_leg.pop("restored_action_ids", None)
        ledger.save_transaction(
            tx_id=tx_id,
            device_id=tx_leg["device_id"],
            os_name=tx_leg["os"],
            status="rolled_back",
            undo_dir=Path(tx_leg["undo_dir"]),
            plan=plan_leg,
            results=tx_leg["results"],
        )
        st_leg, r_leg = _http_post_json(base, "/api/action/undo", {"tx_id": tx_id})
        assert st_leg == 200 and r_leg["evidence"]["normalized_result"]["reverted_count"] == 0
        assert install_existing_calls == ["com.facebook.appmanager", "com.facebook.services"]

        st, ov3 = _http_get_json(base, "/api/overview")
        assert ov3["restore_vault"]["active_item_count"] == 0

        # 5. Partial cage rollback MUST keep app marked caged until ALL cage actions are restored!
        st_cg, r_cg = _http_post_json(
            base,
            "/api/action/android-cage",
            {"serial": "SERLOCK1", "package_id": "com.facebook.appmanager", "level": "strict"},
        )
        assert st_cg == 200 and r_cg["ok"] is True
        cage_tx = r_cg["evidence"]["normalized_result"]["tx_id"]
        cage_plan_acts = ledger.get_transaction(cage_tx)["plan"]["actions"]
        first_cage_aid = cage_plan_acts[0]["action_id"]
        assert len(cage_plan_acts) >= 2

        st_pc, r_pc = _http_post_json(
            base,
            "/api/action/undo",
            {"tx_id": cage_tx, "action_ids": [first_cage_aid]},
        )
        assert st_pc == 200 and r_pc["evidence"]["normalized_result"]["status"] == "partially_restored"

        st_xr1, r_xr1 = _http_post_json(
            base,
            "/api/action/live-xray",
            {"serial": "SERLOCK1", "tracker_limit": 0, "reuse_cached_trackers": False},
        )
        assert st_xr1 == 200 and r_xr1["graph"]["scorecard"]["caged_count"] == 1

        st_fc, r_fc = _http_post_json(base, "/api/action/undo", {"tx_id": cage_tx})
        assert st_fc == 200 and r_fc["evidence"]["normalized_result"]["status"] == "rolled_back"

        st_xr2, r_xr2 = _http_post_json(
            base,
            "/api/action/live-xray",
            {"serial": "SERLOCK1", "tracker_limit": 0, "reuse_cached_trackers": True},
        )
        assert st_xr2 == 200 and r_xr2["graph"]["scorecard"]["caged_count"] == 0

        # 4. Per-device concurrency lock: second concurrent debloat on same serial MUST get HTTP 409!
        gate_armed["active"] = True
        first_result: dict[str, Any] = {}

        def _run_first() -> None:
            first_result["status"], first_result["body"] = _http_post_json(
                base,
                "/api/action/android-debloat",
                {"serial": "SERLOCK1", "packages": ["com.facebook.appmanager"], "dry_run": False},
            )

        t1 = threading.Thread(target=_run_first, daemon=True)
        t1.start()
        assert entered_uninstall.wait(timeout=5.0), "First debloat did not reach ADB lock window"

        st_ov, ov_busy = _http_get_json(base, "/api/overview")
        assert st_ov == 200 and len(ov_busy["active_operations"]) == 1

        st_409, r_409 = _http_post_json(
            base,
            "/api/action/android-debloat",
            {"serial": "SERLOCK1", "packages": ["com.facebook.services"], "dry_run": False},
        )
        assert st_409 == 409 and r_409["ok"] is False and r_409["busy"] is True

        release_uninstall.set()
        t1.join(timeout=5.0)
        assert first_result["status"] == 200 and first_result["body"]["ok"] is True

        # Lock is released cleanly after completion
        st_ov2, ov_idle = _http_get_json(base, "/api/overview")
        assert st_ov2 == 200 and len(ov_idle["active_operations"]) == 0
    finally:
        release_uninstall.set()
        srv.shutdown()
        srv.server_close()


def test_v062_android_shell_quoting_cli_errors_and_partial_exit_resilience(tmp_path: Path) -> None:
    """v0.6.2 package-wide regression suite: adb shell token quoting, exit-0 Android CLI errors, and partial-exit resilience."""
    from superphreak.application.remediate import undo_transaction
    from superphreak.domain.models import DeviceOS, PlannedAction
    from superphreak.ledger.transactions import prepare_transaction_artifacts
    from superphreak.providers.adb_provider import android_shell_token, detect_android_cli_error

    # 1. Per-token quoting helper: safe tokens bare, whitespace/metachars/empty POSIX-single-quoted, control bytes rejected
    assert android_shell_token("content://sms") == "content://sms"
    assert android_shell_token("date DESC") == "'date DESC'"
    assert android_shell_token("") == "''"
    assert android_shell_token("/sdcard/DCIM/Old - Copy/a'b $HOME.jpg") == "'/sdcard/DCIM/Old - Copy/a'\\''b $HOME.jpg'"
    with pytest.raises(SuperPhreakError) as exc_ctrl:
        android_shell_token("ok\nrm -rf /")
    assert exc_ctrl.value.category == ErrorCategory.INVALID_REQUEST

    # 2. Exit-0 Android CLI error detector catches usage/SecurityException without false-positiving on Row:/package: data
    assert detect_android_cli_error("usage: adb shell content [subcommand] [options]\n") is not None
    assert detect_android_cli_error("Error while accessing provider:sms\njava.lang.SecurityException: denied\n") is not None
    assert detect_android_cli_error("java.lang.SecurityException: Permission Denial\n") is not None
    assert detect_android_cli_error("Row: 0 _id=1, body=Error: usage: SecurityException: not a CLI error\n") is None
    assert detect_android_cli_error("package:/data/app/a.apk=com.example.error\n") is None

    # 3. SMS --sort MUST be quoted for Android /system/bin/sh; unquoted "date DESC" is caught and exit-0 usage surfaces in limitations!
    seen_sms_argvs: list[list[str]] = []
    mode_flag = {"sms_usage_error": False, "security_exc_trim": False, "security_exc_undo": False}

    def runner(argv: list[str], *, operation: str, timeout_s: float = 30.0) -> CommandResult:
        cmd = " ".join(argv[3:])
        if "content://sms" in cmd:
            seen_sms_argvs.append(list(argv))
            if mode_flag["sms_usage_error"]:
                return CommandResult(argv, 0, "usage: adb shell content [subcommand] [options]\n", "", 2, 48, 0)
            # Simulate real Android /system/bin/sh: reject unquoted --sort date DESC!
            assert "'date DESC'" in cmd, f"Expected quoted --sort 'date DESC', got: {argv}"
            assert argv[-1] != "date DESC", f"Unquoted multi-word token would be split by /system/bin/sh: {argv}"
            return CommandResult(
                argv,
                0,
                "Row: 0 _id=1, thread_id=10, address=+15550199999, date=1766570400000, type=1, read=1, body=Hello!\n",
                "",
                2,
                95,
                0,
            )
        if "content://mms" in cmd:
            if mode_flag["sms_usage_error"]:
                return CommandResult(argv, 0, "Error while accessing provider:mms\n", "", 2, 34, 0)
            return CommandResult(argv, 0, "Row: 0 _id=1, thread_id=10, date=1766570400, m_size=2048\n", "", 2, 56, 0)
        if "sha256sum " in cmd:
            # Simulate 1 missing file + 1 valid file -> Toybox exits 1 while STILL printing the valid hash!
            out = f"{'a' * 64}  /sdcard/DCIM/Camera/real.jpg\n"
            return CommandResult(argv, 1, out, "", 2, len(out), 0)
        if "pm list packages -f" in cmd:
            return CommandResult(argv, 0, "package:/data/app/a.apk=com.keep.installed\n", "", 2, 43, 0)
        if "pm list packages -e" in cmd:
            return CommandResult(argv, 0, "package:com.keep.installed\n", "", 2, 27, 0)
        if argv[3:6] == ["shell", "du", "-ks"] and argv[6] == "/sdcard/Android/data/*":
            # Partial rc=1 (one sibling Permission denied) must STILL preserve readable corpse!
            out = "8192\t/sdcard/Android/data/com.uninstalled.corpse\n"
            return CommandResult(argv, 1, out, "du: Permission denied", 2, len(out), 21)
        if argv[3:6] == ["shell", "du", "-ks"] and argv[6] == "/sdcard/DCIM":
            out = "102400\t/sdcard/DCIM\n"
            return CommandResult(argv, 1, out, "du: /sdcard/DCIM/.restricted: Permission denied", 2, len(out), 47)
        if argv[3:6] == ["shell", "du", "-ks"]:
            return CommandResult(argv, 0, "65536\t" + argv[6].strip("'") + "\n", "", 2, 32, 0)
        if argv[3:5] == ["shell", "ls"] and "/sdcard/Download" in cmd:
            out = (
                "total 200\n"
                "-rw-rw---- 1 u0_a1 media_rw 4096000 2026-12-24 10:00 Two  Spaces.apk\n"
                "drwxrwx--- 2 u0_a1 media_rw    4096 2026-12-24 10:00 NotAFile.apk\n"
                "lrwxrwxrwx 1 u0_a1 media_rw      18 2026-12-24 10:00 link.apk -> /etc/hosts\n"
            )
            return CommandResult(argv, 0, out, "", 2, len(out), 0)
        if argv[3:5] == ["shell", "find"] and "/sdcard/DCIM" in cmd:
            # Partial rc=1 from restricted subfolder must NOT discard found huge file!
            out = "/sdcard/DCIM/Camera/BIG_CLIP.mp4\n"
            return CommandResult(argv, 1, out, "find: Permission denied", 2, len(out), 23)
        if argv[3:6] == ["shell", "pm", "trim-caches"] and mode_flag["security_exc_trim"]:
            return CommandResult(argv, 0, "java.lang.SecurityException: Permission Denial: trimCaches\n", "", 2, 57, 0)
        if argv[3:6] == ["shell", "am", "set-standby-bucket"] and mode_flag["security_exc_undo"]:
            return CommandResult(argv, 0, "Exception occurred while executing 'set-standby-bucket': denied\n", "", 2, 64, 0)
        return CommandResult(argv, 0, "", "", 2, 0, 0)

    adb = AdbProvider(runner=runner, adb_path="adb")
    ledger = EvidenceLedger(tmp_path / "v062_state")
    muscle = AndroidMuscle(adb=adb, ledger=ledger)

    # 3a. Quoted --sort 'date DESC' succeeds cleanly
    sms_ok = muscle.audit_sms_inbox("SER062")
    assert sms_ok.normalized_result["total_sms"] == 1
    assert sms_ok.normalized_result["total_mms"] == 1
    assert sms_ok.coverage.value == "complete"
    assert len(seen_sms_argvs) == 1

    # 3b. Exit-0 `usage:` / `Error while accessing provider:` MUST surface as PARTIAL with clear limitations
    mode_flag["sms_usage_error"] = True
    sms_err = muscle.audit_sms_inbox("SER062")
    assert sms_err.normalized_result["total_sms"] == 0
    assert sms_err.coverage.value == "partial"
    assert any("SMS query unavailable" in lim for lim in sms_err.limitations)
    assert any("MMS query unavailable" in lim for lim in sms_err.limitations)
    mode_flag["sms_usage_error"] = False

    # 4. Partial-exit sha256sum (rc=1 with 1 missing + 1 valid) MUST keep valid hash
    hashes = muscle._hash_phone_files(
        "SER062",
        ["/sdcard/DCIM/Camera/missing.jpg", "/sdcard/DCIM/Camera/real.jpg"],
        "test.partial_hash",
    )
    assert hashes == {"/sdcard/DCIM/Camera/real.jpg": "a" * 64}

    # 5. Partial-exit deep_clean_scan preserves DCIM size, corpse, huge file, AND exact consecutive-space APK filename (skipping dir/symlink)
    scan = muscle.deep_clean_scan("SER062")
    nr = scan.normalized_result
    assert any(f["path"] == "/sdcard/DCIM" and f["size_kb"] == 102400 for f in nr["folder_sizes"])
    assert [c["package_id"] for c in nr["corpses"]] == ["com.uninstalled.corpse"]
    assert [a["path"] for a in nr["orphan_apks"]] == ["/sdcard/Download/Two  Spaces.apk"]
    assert [h["path"] for h in nr["huge_files"]] == ["/sdcard/DCIM/Camera/BIG_CLIP.mp4"]
    assert scan.coverage.value == "partial"

    # 6. Exit-0 SecurityException in trim_caches raises instead of claiming verified=True
    mode_flag["security_exc_trim"] = True
    with pytest.raises(SuperPhreakError) as exc_trim:
        adb.trim_caches("SER062", "10G")
    assert exc_trim.value.category == ErrorCategory.UNREADABLE_OUTPUT
    mode_flag["security_exc_trim"] = False

    # 7. Exit-0 Exception in undo_transaction (am set-standby-bucket) marks rollback failed instead of verified=True
    act = PlannedAction(
        action_id="act-sb-1",
        os=DeviceOS.ANDROID,
        kind="set_standby_bucket",
        target="com.example.chatty",
        parameters={"bucket": "restricted"},
        revert_kind="set_standby_bucket",
        revert_parameters={"bucket": "active"},
    )
    tx_art = prepare_transaction_artifacts(
        tx_id="tx-sb-err",
        device_id="SER062",
        os_kind=DeviceOS.ANDROID,
        actions=[act],
        transactions_root=ledger.transactions_dir,
    )
    ledger.save_transaction(
        tx_id="tx-sb-err",
        device_id="SER062",
        os_name="android",
        status="completed",
        undo_dir=Path(tx_art["tx_dir"]),
        plan=tx_art["manifest"],
        results=[{"action_id": "act-sb-1", "status": "applied", "target": "com.example.chatty"}],
    )
    mode_flag["security_exc_undo"] = True
    undo_ev = undo_transaction("tx-sb-err", adb=adb, ledger=ledger)
    assert undo_ev.normalized_result["failed_count"] == 1
    assert undo_ev.normalized_result["reverted_count"] == 0
    assert undo_ev.normalized_result["status"] == "rollback_partial"

    # 8. Cutoff #30 regressions: stderr error when stdout non-empty, AOSP Security exception / NameNotFound / Unknown package,
    #    false verified=True on "not installed"/"cannot be disabled", unfreeze error, export_sms_archive fail-closed, Download rc=1 limitation.
    assert detect_android_cli_error("Security exception: Permission denial: WRITE_SECURE_SETTINGS\n") is not None
    assert detect_android_cli_error("android.content.pm.PackageManager$NameNotFoundException: missing\n") is not None
    assert detect_android_cli_error("Unknown package: com.fake.missing\n") is not None

    def err_runner(argv: list[str], *, operation: str, timeout_s: float = 30.0) -> CommandResult:
        cmd = " ".join(argv[3:])
        if "am broadcast" in cmd:
            return CommandResult(
                argv, 0, "Broadcasting: Intent { act=MEDIA_SCANNER_SCAN_FILE }\n", "java.lang.SecurityException: Permission Denial\n", 2, 50, 46
            )
        if "install-existing" in cmd:
            return CommandResult(argv, 0, "Package com.example.gone is not installed for user 0\n", "", 2, 53, 0)
        if "pm disable-user" in cmd:
            return CommandResult(argv, 0, "Error: Package com.example.sys cannot be disabled\n", "", 2, 50, 0)
        if "pm enable" in cmd:
            return CommandResult(argv, 0, "Error: Package com.example.sys cannot be enabled\n", "", 2, 49, 0)
        if "pm suspend" in cmd:
            return CommandResult(argv, 0, "Error: package com.example.chatty cannot be suspended\n", "", 2, 54, 0)
        if "pm unsuspend" in cmd:
            return CommandResult(argv, 0, "java.lang.SecurityException: denied unsuspend\n", "", 2, 46, 0)
        if "content://sms" in cmd:
            return CommandResult(argv, 0, "java.lang.SecurityException: denied sms\n", "", 2, 40, 0)
        if "ls -la /sdcard/Download" in cmd:
            return CommandResult(argv, 1, "", "ls: /sdcard/Download: Permission denied\n", 2, 0, 40)
        if "pm list packages -f" in cmd:
            return CommandResult(argv, 0, "package:/data/app/c.apk=com.example.chatty\n", "", 2, 43, 0)
        if "pm list packages -e" in cmd:
            return CommandResult(argv, 0, "package:com.example.chatty\n", "", 2, 27, 0)
        return CommandResult(argv, 0, "", "", 2, 0, 0)

    adb_err = AdbProvider(runner=err_runner, adb_path="adb")
    muscle_err = AndroidMuscle(adb=adb_err, ledger=EvidenceLedger(tmp_path / "v062_err_state"))

    # 8a. Non-empty stdout + stderr SecurityException (rc=0) MUST raise!
    with pytest.raises(SuperPhreakError) as exc_bcast:
        adb_err.run_shell_argv("SER062", ["am", "broadcast", "-a", "TEST"], operation="test.bcast", check_cli_error=True)
    assert exc_bcast.value.category == ErrorCategory.UNREADABLE_OUTPUT

    # 8b. install_existing "is not installed" MUST NOT return verified=True!
    inst_res = adb_err.install_existing("SER062", "com.example.gone")
    assert inst_res["verified"] is False

    # 8c. disable/enable/suspend/unsuspend exit-0 errors MUST raise (not return verified=True!)
    with pytest.raises(SuperPhreakError):
        adb_err.disable_package("SER062", "com.example.sys")
    with pytest.raises(SuperPhreakError):
        adb_err.enable_package("SER062", "com.example.sys")
    with pytest.raises(SuperPhreakError):
        muscle_err.freeze_app("SER062", "com.example.chatty", mode="suspend")
    with pytest.raises(SuperPhreakError):
        muscle_err.unfreeze_app("SER062", "com.example.chatty")

    # 8d. export_sms_archive MUST raise instead of silently writing a 0-message archive when SMS query fails!
    with pytest.raises(SuperPhreakError) as exc_exp:
        muscle_err.export_sms_archive("SER062", fmt="html")
    assert exc_exp.value.category == ErrorCategory.UNREADABLE_OUTPUT

    # 8e. deep_clean_scan MUST record limitation when ls -la /sdcard/Download returns rc=1!
    scan_dl = muscle_err.deep_clean_scan("SER062")
    assert any("/sdcard/Download" in lim for lim in scan_dl.limitations)




