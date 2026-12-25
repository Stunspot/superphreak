"""Comprehensive end-to-end & adversarial tests for SuperPhreak v0.2.0 engines (ToolsManager, AndroidMuscle, IosMuscle) and R1-R3 regressions."""

from __future__ import annotations

import io
import json
import platform
import plistlib
import sqlite3
import struct
import tarfile
import zipfile
from pathlib import Path
from typing import Any

import pytest

from superphreak.application.remediate import undo_transaction
from superphreak.application.setup import run_setup
from superphreak.domain.errors import ErrorCategory, SuperPhreakError
from superphreak.domain.models import DeviceOS, PlannedAction
from superphreak.engines.android_muscle import AndroidMuscle
from superphreak.engines.ios_muscle import IosMuscle
from superphreak.engines.tools_manager import ToolsManager, _safe_extract_targz, _safe_extract_zip
from superphreak.ledger.store import EvidenceLedger
from superphreak.ledger.transactions import prepare_transaction_artifacts
from superphreak.mcp_server.catalog import get_tool_catalog, handle_tool_call
from superphreak.parsers.ios_backup import inspect_ios_backup
from superphreak.parsers.ios_ips import inspect_ios_ips
from superphreak.parsers.ios_mobileconfig import build_dns_mobileconfig
from superphreak.parsers.ios_privacy_report import audit_ios_privacy_report
from superphreak.providers.adb_provider import AdbProvider
from superphreak.providers.ios_provider import IosProvider
from superphreak.providers.process import CommandResult
from test_parsers_tier0 import (
    _build_eth_ipv4_udp_dns,
    _build_synthetic_axml,
    _build_synthetic_dex,
    _wrap_apple_pktap,
)


def _build_synthetic_pktap_pcap(comm: str, pid: int, domain: str) -> bytes:
    frame = _wrap_apple_pktap(_build_eth_ipv4_udp_dns(domain), pid=pid, comm=comm)
    buf = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 149))
    buf.extend(struct.pack("<IIII", 1700000000, 0, len(frame), len(frame)))
    buf.extend(frame)
    return bytes(buf)


def _cmd_res(argv: list[str], stdout: str = "", stderr: str = "", rc: int = 0) -> CommandResult:
    out_b = stdout.encode("utf-8")
    err_b = stderr.encode("utf-8")
    return CommandResult(
        argv=argv,
        returncode=rc,
        stdout=stdout,
        stderr=stderr,
        duration_ms=5,
        stdout_bytes=len(out_b),
        stderr_bytes=len(err_b),
    )


def _make_real_apk(dest: Path) -> Path:
    dex = _build_synthetic_dex(["Lcom/appsflyer/AppsFlyerLib;", "Lcom/example/chattyspy/Main;"])
    axml = _build_synthetic_axml()
    dest.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(dest, "w") as zf:
        zf.writestr("AndroidManifest.xml", axml)
        zf.writestr("classes.dex", dex)
    return dest


# =============================================================================
# 1. TOOLS MANAGER (HOST INSTALLERS, ZIP-SLIP, OBTAINIUM, FOSS KIT, MVT, REA)
# =============================================================================


def test_tools_manager_install_zip_slip_obtainium_and_foss_kit(tmp_path: Path) -> None:
    ledger = EvidenceLedger(tmp_path / "tools_state")

    # Build a synthetic official platform-tools zip
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w") as zf:
        zf.writestr("platform-tools/adb.exe", b"MZ-FAKE-ADB")
        zf.writestr("platform-tools/adb", b"ELF-FAKE-ADB")
    adb_zip_bytes = zbuf.getvalue()

    # Build a zip-slip trap archive and prove _safe_extract_zip refuses it
    slip_path = tmp_path / "slip.zip"
    with zipfile.ZipFile(slip_path, "w") as zf:
        zf.writestr("../../escaped.txt", b"pwned")
    with pytest.raises(SuperPhreakError) as slip_err:
        _safe_extract_zip(slip_path, tmp_path / "extract_target")
    assert slip_err.value.category == ErrorCategory.PATH_SAFETY_VIOLATION
    assert not (tmp_path / "escaped.txt").exists()

    # Mock HTTPS fetcher serving platform-tools zip + GitHub release JSON & APKs
    def fake_fetcher(url: str, **_: Any) -> bytes:
        if "platform-tools-latest" in url:
            return adb_zip_bytes
        if "RikkaApps/Shizuku" in url:
            return json.dumps(
                {
                    "tag_name": "v13.5.4",
                    "assets": [
                        {
                            "name": "shizuku-v13.5.4-release.apk",
                            "browser_download_url": "https://github.com/RikkaApps/Shizuku/releases/download/v13.5.4/shizuku.apk",
                            "size": 1234,
                        }
                    ],
                }
            ).encode("utf-8")
        if "samolego/Canta" in url:
            return json.dumps(
                {
                    "tag_name": "v2.3.0",
                    "assets": [
                        {
                            "name": "canta-v2.3.0.apk",
                            "browser_download_url": "https://github.com/samolego/Canta/releases/download/v2.3.0/canta.apk",
                            "size": 5678,
                        }
                    ],
                }
            ).encode("utf-8")
        if url.endswith(".apk"):
            return b"PK\x03\x04FAKE-APK-BYTES"
        raise AssertionError(f"Unexpected URL fetched: {url}")

    executed_cmds: list[list[str]] = []

    def fake_runner(argv: list[str], **_: Any) -> CommandResult:
        executed_cmds.append(list(argv))
        if "install" in argv:
            return _cmd_res(argv, "Performing Streamed Install\nSuccess\n")
        if "start.sh" in argv[-1]:
            return _cmd_res(argv, "info: shizuku_starter started\n")
        return _cmd_res(argv, "ok")

    tm = ToolsManager(ledger=ledger, runner=fake_runner, fetcher=fake_fetcher)
    ins = tm.install_host_tool("adb")
    assert ins.normalized_result["installed"] is True
    assert tm.resolve_managed_binary("adb") is not None

    status = tm.tools_status()
    assert status.normalized_result["host_tools"]["adb"]["available"] is True
    assert "shizuku" in status.normalized_result["foss_kit_catalog"]

    obt_path = tmp_path / "obtainium.json"
    obt = tm.build_obtainium_import(apps=["shizuku", "canta", "sdmaid-se"], output_path=obt_path)
    assert obt.normalized_result["app_count"] == 3
    parsed_obt = json.loads(obt_path.read_text(encoding="utf-8"))
    assert parsed_obt["apps"][0]["id"] == "moe.shizuku.privileged.api"

    adb_prov = AdbProvider(adb_path=tm.resolve_managed_binary("adb"), runner=fake_runner)
    boot = tm.bootstrap_android_foss_kit("PIXEL9PRO", apps=["shizuku", "canta"], start_shizuku=True, adb=adb_prov)
    assert boot.normalized_result["installed_count"] == 2
    assert boot.normalized_result["failed_count"] == 0
    assert boot.normalized_result["shizuku_bootstrap"]["started"] is True
    assert any("start.sh" in " ".join(c) for c in executed_cmds)

    # Adversarial GitHub release tag traversal must be rejected cleanly
    def evil_tag_fetcher(url: str, **_: Any) -> bytes:
        return json.dumps(
            {
                "tag_name": "../../evil",
                "assets": [{"name": "ok.apk", "browser_download_url": "https://github.com/x/y/ok.apk"}],
            }
        ).encode("utf-8")

    tm_evil = ToolsManager(ledger=ledger, runner=fake_runner, fetcher=evil_tag_fetcher)
    boot_evil = tm_evil.bootstrap_android_foss_kit("PIXEL9PRO", apps=["shizuku"], start_shizuku=False, adb=adb_prov)
    assert boot_evil.normalized_result["installed_count"] == 0
    assert boot_evil.normalized_result["failed_count"] == 1
    assert "Unsafe remote artifact" in boot_evil.normalized_result["results"][0]["error"]


def test_tools_manager_direct_mvt_and_rea_execution(tmp_path: Path) -> None:
    ledger = EvidenceLedger(tmp_path / "mvt_rea_state")
    bin_dir = ledger.state_dir / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    # Seed managed stub binaries so resolve_managed_binary locates them deterministically
    for bname in ("mvt-android.exe", "mvt-android", "mvt-ios.exe", "mvt-ios", "rea.exe", "rea"):
        (bin_dir / bname).write_bytes(b"stub")

    apk_path = _make_real_apk(tmp_path / "target.apk")
    bkp_dir = tmp_path / "ios_bkp"
    bkp_dir.mkdir()

    def fake_runner(argv: list[str], **_: Any) -> CommandResult:
        cmd0 = Path(argv[0]).name.lower()
        if "mvt-android" in cmd0 or "mvt-ios" in cmd0:
            out_idx = argv.index("--output") + 1
            out_dir = Path(argv[out_idx])
            (out_dir / "packages.json").write_text(json.dumps([{"pkg": "com.example.ok"}]), encoding="utf-8")
            (out_dir / "packages_detected.json").write_text(
                json.dumps([{"pkg": "com.stalker.bad", "ioc": "stalker-domain.example"}]), encoding="utf-8"
            )
            return _cmd_res(argv, "MVT completed")
        if "rea" in cmd0:
            if "inspect-apk-signature" in argv:
                return _cmd_res(argv, json.dumps({"schemes": ["v2", "v3"], "valid": True}))
            if "inspect-android-package" in argv:
                return _cmd_res(argv, json.dumps({"package": "com.example.chattyspy", "activities": 2}))
        raise AssertionError(f"Unexpected command: {argv}")

    tm = ToolsManager(ledger=ledger, runner=fake_runner)

    mvt_a = tm.run_mvt_scan(os_kind="android", serial="SER12345")
    assert mvt_a.normalized_result["ioc_alert_modules"] == 1
    assert mvt_a.normalized_result["ioc_hits"][0]["module"] == "packages_detected"

    mvt_i = tm.run_mvt_scan(os_kind="ios", target_path=bkp_dir)
    assert mvt_i.normalized_result["os"] == "ios"
    assert mvt_i.normalized_result["ioc_alert_modules"] == 1

    rea_ev = tm.run_rea_apk_analysis(apk_path)
    assert rea_ev.normalized_result["signature_evidence"]["valid"] is True
    assert rea_ev.normalized_result["android_package_evidence"]["package"] == "com.example.chattyspy"


# =============================================================================
# 2. ANDROID MUSCLE (DEBLOAT, FREEZE, TRACKERS, 5-LAYER CAGE, CLEAN, UI, UNDO)
# =============================================================================


class _StatefulFakeAdb:
    """Stateful fake Android handset over fixed-vector ADB for end-to-end mutation & undo proofs."""

    def __init__(self, apk_fixture: Path) -> None:
        self.apk_fixture = apk_fixture
        self.packages: dict[str, dict[str, Any]] = {
            "com.aura.oobe.samsung": {"path": "/system/app/AppCloud/base.apk", "enabled": True, "system": True},
            "com.facebook.system": {"path": "/system/app/FBInstaller/base.apk", "enabled": True, "system": True},
            "com.miui.securitycenter": {"path": "/system/priv-app/Sec/base.apk", "enabled": True, "system": True},
            "com.android.systemui": {"path": "/system/priv-app/SystemUI/base.apk", "enabled": True, "system": True},
            "com.google.android.apps.nexuslauncher": {"path": "/system/priv-app/Launcher/base.apk", "enabled": True, "system": True},
            "com.google.android.projection.gearhead": {"path": "/data/app/AA/base.apk", "enabled": True, "system": False},
            "com.example.chattyspy": {"path": "/data/app/Chatty/base.apk", "enabled": True, "system": False},
            "com.example.ancientapp": {"path": "/data/app/Ancient/base.apk", "enabled": True, "system": False},
        }
        self.suspended: set[str] = set()
        self.settings: dict[tuple[str, str], str] = {
            ("global", "window_animation_scale"): "1.0",
            ("global", "transition_animation_scale"): "1.0",
            ("global", "animator_duration_scale"): "1.0",
            ("secure", "icon_blacklist"): "bluetooth",
        }
        self.appops: dict[tuple[str, str], str] = {}
        self.standby_buckets: dict[str, str] = {"com.example.chattyspy": "active"}
        self.netpolicy_blacklist: set[int] = set()
        self.doze_whitelist: set[str] = {"com.example.chattyspy"}
        self.dark_mode: str = "no"
        self.nav_overlay: str = "com.android.internal.systemui.navbar.gestural"
        self.density_override: str | None = None
        self.rm_calls: list[str] = []
        self.roles: dict[str, str] = {}
        self.fail_netpolicy_add: bool = False
        self.fail_overlay_enable: bool = False
        self.missing_obb_dir: bool = False

    def runner(self, argv: list[str], **_: Any) -> CommandResult:
        # Format: [adb, -s, serial, ...]
        if argv[1] == "version":
            return _cmd_res(argv, "Android Debug Bridge version 1.0.41\n")
        if argv[1:3] == ["devices", "-l"]:
            return _cmd_res(argv, "List of devices attached\nPIXEL9 device model:Pixel_9\n")
        cmd = argv[3:]
        if cmd[0] == "pull":
            dest = Path(cmd[2])
            dest.write_bytes(self.apk_fixture.read_bytes())
            return _cmd_res(argv, "1 file pulled\n")
        assert cmd[0] == "shell", f"Unexpected non-shell ADB cmd: {argv}"
        sh = cmd[1:]

        if sh[:3] == ["pm", "list", "packages"]:
            flag = sh[3] if len(sh) > 3 else ""
            flag2 = sh[4] if len(sh) > 4 else ""
            lines = []
            for pkg, meta in sorted(self.packages.items()):
                if flag == "-e":
                    if meta["enabled"]:
                        lines.append(f"package:{pkg}")
                elif flag == "-f":
                    if flag2 == "-3" and meta["system"]:
                        continue
                    lines.append(f"package:{meta['path']}={pkg}")
            return _cmd_res(argv, "\n".join(lines) + "\n")

        if sh[:2] == ["pm", "path"]:
            pkg = sh[2]
            if pkg in self.packages:
                return _cmd_res(argv, f"package:{self.packages[pkg]['path']}\n")
            return _cmd_res(argv, "", "", rc=1)

        if sh[:2] == ["pm", "uninstall"]:
            pkg = sh[-1]
            self.packages[pkg]["enabled"] = False
            return _cmd_res(argv, "Success\n")

        if sh[:3] == ["cmd", "package", "install-existing"]:
            pkg = sh[-1]
            self.packages[pkg]["enabled"] = True
            return _cmd_res(argv, f"Package {pkg} installed for user: 0\n")

        if sh[:2] == ["pm", "disable-user"]:
            pkg = sh[-1]
            self.packages[pkg]["enabled"] = False
            return _cmd_res(argv, f"Package {pkg} new state: disabled-user\n")

        if sh[:2] == ["pm", "enable"]:
            pkg = sh[-1]
            self.packages[pkg]["enabled"] = True
            return _cmd_res(argv, f"Package {pkg} new state: enabled\n")

        if sh[:2] == ["pm", "suspend"]:
            pkg = sh[-1]
            self.suspended.add(pkg)
            return _cmd_res(argv, f"Package {pkg} new suspended state: true\n")

        if sh[:2] == ["pm", "unsuspend"]:
            pkg = sh[-1]
            self.suspended.discard(pkg)
            return _cmd_res(argv, f"Package {pkg} new suspended state: false\n")

        if sh[:2] == ["pm", "trim-caches"]:
            return _cmd_res(argv, "trimmed\n")

        if sh[:2] == ["dumpsys", "package"]:
            pkg = sh[2]
            if pkg == "com.example.chattyspy":
                out = (
                    "versionName=2.4.1\nversionCode=241\nuserId=10242\n"
                    "installerPackageName=com.unknown.sideload\n"
                    "com.example.chattyspy/com.appsflyer.MultipleInstallBroadcastReceiver\n"
                    "install permissions:\n"
                    "  android.permission.BIND_ACCESSIBILITY_SERVICE: granted=true\n"
                )
            else:
                out = "versionName=1.0\nversionCode=1\nuserId=10100\ninstallerPackageName=com.android.vending\n"
            return _cmd_res(argv, out)

        if sh[:2] == ["settings", "get"]:
            ns, key = sh[2], sh[3]
            return _cmd_res(argv, self.settings.get((ns, key), "null") + "\n")

        if sh[:2] == ["settings", "put"]:
            ns, key, qval = sh[2], sh[3], sh[4]
            # Unwrap single-quoted android_shell_quote token
            val = qval[1:-1].replace("'\\''", "'") if (len(qval) >= 2 and qval[0] == "'" and qval[-1] == "'") else qval
            self.settings[(ns, key)] = val
            return _cmd_res(argv, "")

        if sh[:2] == ["settings", "delete"]:
            ns, key = sh[2], sh[3]
            self.settings.pop((ns, key), None)
            return _cmd_res(argv, "Deleted 1 rows\n")

        if sh[:3] == ["cmd", "appops", "get"]:
            pkg, op = sh[3], sh[4]
            mode = self.appops.get((pkg, op), "allow")
            return _cmd_res(argv, f"{op}: {mode}\n")

        if sh[:3] == ["cmd", "appops", "set"]:
            pkg, op, mode = sh[3], sh[4], sh[5]
            self.appops[(pkg, op)] = mode
            return _cmd_res(argv, "")

        if sh[:2] == ["am", "set-standby-bucket"]:
            self.standby_buckets[sh[2]] = sh[3]
            return _cmd_res(argv, "")

        if sh[:2] == ["am", "force-stop"]:
            return _cmd_res(argv, "")

        if sh[:3] == ["dumpsys", "deviceidle", "whitelist"]:
            if len(sh) == 4 and sh[3].startswith("-"):
                self.doze_whitelist.discard(sh[3][1:])
                return _cmd_res(argv, "Removed\n")
            if len(sh) == 4 and sh[3].startswith("+"):
                self.doze_whitelist.add(sh[3][1:])
                return _cmd_res(argv, "Added\n")
            lines = [f"user,{p},10242" for p in sorted(self.doze_whitelist)] + ["system,com.android.phone,1001"]
            return _cmd_res(argv, "\n".join(lines) + "\n")

        if sh[:3] == ["cmd", "netpolicy", "add"]:
            if self.fail_netpolicy_add:
                return _cmd_res(argv, "", "SecurityException: MANAGE_NETWORK_POLICY required", rc=1)
            self.netpolicy_blacklist.add(int(sh[4]))
            return _cmd_res(argv, "")

        if sh[:3] == ["cmd", "netpolicy", "remove"]:
            self.netpolicy_blacklist.discard(int(sh[4]))
            return _cmd_res(argv, "")

        if sh[:3] == ["cmd", "uimode", "night"]:
            if len(sh) == 3:
                return _cmd_res(argv, f"Night mode: {self.dark_mode}\n")
            self.dark_mode = sh[3]
            return _cmd_res(argv, f"Night mode: {self.dark_mode}\n")

        if sh[:3] == ["cmd", "overlay", "list"]:
            return _cmd_res(argv, f"[x] {self.nav_overlay}\n")

        if sh[:3] == ["cmd", "overlay", "enable"]:
            if self.fail_overlay_enable:
                return _cmd_res(argv, "", "Error: overlay not found on OEM ROM", rc=1)
            self.nav_overlay = sh[3]
            return _cmd_res(argv, "")

        if sh[:2] == ["wm", "size"]:
            return _cmd_res(argv, "Physical size: 1080x2400\n")

        if sh[:2] == ["wm", "density"]:
            if len(sh) == 3:
                self.density_override = None if sh[2] == "reset" else sh[2]
                return _cmd_res(argv, "")
            out = "Physical density: 440\n" + (f"Override density: {self.density_override}\n" if self.density_override else "")
            return _cmd_res(argv, out)

        if sh[:2] == ["du", "-ks"]:
            target = sh[2]
            if self.missing_obb_dir and target.startswith("/sdcard/Android/obb"):
                return _cmd_res(argv, "", "du: /sdcard/Android/obb: No such file or directory", rc=1)
            if target == "/sdcard/Android/data/*":
                return _cmd_res(
                    argv,
                    "40960\t/sdcard/Android/data/com.gone.bloat\n2048\t/sdcard/Android/data/com.example.chattyspy\n",
                )
            if target.startswith("/sdcard/Android/") and target.endswith("/*"):
                return _cmd_res(argv, "")
            if target == "/sdcard/Download":
                return _cmd_res(argv, "102400\t/sdcard/Download\n")
            if target == "/sdcard/DCIM":
                return _cmd_res(argv, "51200\t/sdcard/DCIM\n")
            return _cmd_res(argv, f"1024\t{target}\n")

        if sh[:3] == ["ls", "-la", "/sdcard/Download"]:
            out = (
                "total 200\n"
                "-rw-rw---- 1 u0_a1 media_rw 5242880 2026-01-02 10:00 My App (1).apk\n"
                "-rw-rw---- 1 u0_a1 media_rw 1024 2026-01-02 10:00 notes.txt\n"
            )
            return _cmd_res(argv, out)

        if sh[0] == "find":
            return _cmd_res(argv, "/sdcard/Movies/huge-clip.mp4\n")

        if sh[:2] == ["rm", "-rf"]:
            self.rm_calls.append(sh[2])
            return _cmd_res(argv, "")

        if sh[:2] == ["dumpsys", "usagestats"]:
            import time

            now_ms = int(time.time() * 1000)
            old_ms = now_ms - (140 * 86_400 * 1000)
            out = (
                f"package=com.example.chattyspy lastTimeUsed={now_ms}\n"
                f"package=com.example.ancientapp lastTimeUsed={old_ms}\n"
            )
            return _cmd_res(argv, out)

        if sh[:3] == ["dumpsys", "batterystats", "--charged"]:
            return _cmd_res(argv, "  Wake lock *alarm*: 1h 12m 5s realtime\n")

        if sh[:2] == ["dumpsys", "battery"]:
            return _cmd_res(argv, "  level: 84\n  temperature: 310\n  voltage: 4120\n  status: 3\n")

        if sh[:2] == ["dumpsys", "notification"]:
            out = (
                "NotificationRecord(0x1 pkg=com.example.chattyspy id=1)\n"
                "NotificationRecord(0x2 pkg=com.example.chattyspy id=2)\n"
                "NotificationRecord(0x3 pkg=com.facebook.system id=9)\n"
            )
            return _cmd_res(argv, out)

        if sh[:3] == ["cmd", "role", "add-role-holder"]:
            self.roles[sh[5]] = sh[6]
            return _cmd_res(argv, "Role holder added\n")

        if sh[:2] == ["uiautomator", "dump"]:
            xml = '<?xml version="1.0"?><hierarchy><node text="Ad Privacy" resource-id="id/ad" clickable="true" checked="true" bounds="[0,0][100,50]" /></hierarchy>'
            return _cmd_res(argv, xml)

        raise AssertionError(f"Unhandled ADB command: {argv}")


def test_android_muscle_debloat_freeze_and_undo(tmp_path: Path) -> None:
    apk = _make_real_apk(tmp_path / "app.apk")
    fake = _StatefulFakeAdb(apk)
    ledger = EvidenceLedger(tmp_path / "and_state")
    adb = AdbProvider(adb_path="adb", runner=fake.runner)
    am = AndroidMuscle(adb=adb, ledger=ledger)

    # Dry-run carrier OEM debloat catches AppCloud
    dry = am.debloat_batch("PIXEL9", oem="carrier", dry_run=True)
    assert dry.normalized_result["candidate_count"] == 1
    assert fake.packages["com.aura.oobe.samsung"]["enabled"] is True

    # Live execute rips AppCloud, writes Undo, then undo_transaction restores it!
    exe = am.debloat_batch("PIXEL9", oem="carrier", dry_run=False)
    assert exe.normalized_result["applied_count"] == 1
    assert fake.packages["com.aura.oobe.samsung"]["enabled"] is False
    tx_id = exe.normalized_result["tx_id"]
    assert Path(exe.normalized_result["undo_artifacts"]["undo_sh"]).exists()

    rb = undo_transaction(tx_id, adb=adb, ledger=ledger)
    assert rb.normalized_result["status"] == "rolled_back"
    assert fake.packages["com.aura.oobe.samsung"]["enabled"] is True

    # Explicit bootloop trap package is hard-blocked by Brick Guard
    with pytest.raises(SuperPhreakError) as bg_err:
        am.debloat_batch("PIXEL9", packages=["com.miui.securitycenter"], dry_run=False)
    assert bg_err.value.category == ErrorCategory.BRICK_GUARD_BLOCKED

    # Freeze & unfreeze + Brick Guard blocking SystemUI
    fr = am.freeze_app("PIXEL9", "com.example.chattyspy", mode="suspend")
    assert fr.normalized_result["verified"] is True
    assert "com.example.chattyspy" in fake.suspended
    am.unfreeze_app("PIXEL9", "com.example.chattyspy")
    assert "com.example.chattyspy" not in fake.suspended

    with pytest.raises(SuperPhreakError) as sys_err:
        am.freeze_app("PIXEL9", "com.android.systemui")
    assert sys_err.value.category == ErrorCategory.BRICK_GUARD_BLOCKED


def test_android_muscle_tracker_scan_spyware_cage_and_full_undo(tmp_path: Path) -> None:
    apk = _make_real_apk(tmp_path / "chatty.apk")
    fake = _StatefulFakeAdb(apk)
    ledger = EvidenceLedger(tmp_path / "cage_state")
    adb = AdbProvider(adb_path="adb", runner=fake.runner)
    am = AndroidMuscle(adb=adb, ledger=ledger)

    # Wireless TCP serial containing colon ':' must sanitize safely on Windows!
    tcp_serial = "192.168.1.50:5555"
    scan = am.scan_device_trackers(tcp_serial, packages=["com.example.chattyspy"])
    lb = scan.normalized_result["leaderboard"]
    assert lb[0]["package_id"] == "com.example.chattyspy"
    assert "AppsFlyer" in lb[0]["trackers"]
    assert lb[0]["tracker_component_count"] >= 1

    # Brick Guard must refuse caging an app tied to a declared capability
    with pytest.raises(SuperPhreakError) as cap_err:
        am.cage_app(tcp_serial, "com.google.android.projection.gearhead", declared_capabilities=["android_auto"])
    assert cap_err.value.category == ErrorCategory.BRICK_GUARD_BLOCKED

    # Apply 5-layer strict Spyware Cage
    cage = am.cage_app(tcp_serial, "com.example.chattyspy", level="strict")
    tx_id = cage.normalized_result["tx_id"]
    assert fake.appops[("com.example.chattyspy", "READ_CLIPBOARD")] == "deny"
    assert fake.appops[("com.example.chattyspy", "RUN_ANY_IN_BACKGROUND")] == "ignore"
    assert fake.standby_buckets["com.example.chattyspy"] == "restricted"
    assert "com.example.chattyspy" not in fake.doze_whitelist
    assert 10242 in fake.netpolicy_blacklist

    # Standalone undo scripts must cover AppOps + Standby Bucket + Doze whitelist restore + NetPolicy!
    undo_sh = Path(cage.normalized_result["undo_artifacts"]["undo_sh"]).read_text(encoding="utf-8")
    undo_ps1 = Path(cage.normalized_result["undo_artifacts"]["undo_ps1"]).read_text(encoding="utf-8-sig")
    assert "set-standby-bucket" in undo_sh and "restrict-background-blacklist" in undo_sh
    assert "+com.example.chattyspy" in undo_sh and "+com.example.chattyspy" in undo_ps1
    assert "set-standby-bucket" in undo_ps1 and "restrict-background-blacklist" in undo_ps1

    # Full rollback via undo_transaction reverts ALL layers including Doze whitelist!
    rb = undo_transaction(tx_id, adb=adb, ledger=ledger)
    assert rb.normalized_result["status"] == "rolled_back"
    assert fake.appops[("com.example.chattyspy", "READ_CLIPBOARD")] == "allow"
    assert fake.standby_buckets["com.example.chattyspy"] == "active"
    assert "com.example.chattyspy" in fake.doze_whitelist
    assert 10242 not in fake.netpolicy_blacklist

    # B2 regression: mid-flight failure at Layer 4 netpolicy preserves ledger custody and trims unexecuted revert!
    fake.fail_netpolicy_add = True
    partial_cage = am.cage_app(tcp_serial, "com.example.chattyspy", level="balanced")
    assert partial_cage.normalized_result["status"] == "partial_failure"
    assert partial_cage.normalized_result["failed_count"] == 1
    p_tx = partial_cage.normalized_result["tx_id"]
    assert ledger.get_transaction(p_tx)["status"] == "partial_failure"
    p_undo_sh = Path(partial_cage.normalized_result["undo_artifacts"]["undo_sh"]).read_text(encoding="utf-8")
    assert "restrict-background-blacklist" not in p_undo_sh
    assert "+com.example.chattyspy" in p_undo_sh
    rb2 = undo_transaction(p_tx, adb=adb, ledger=ledger)
    assert rb2.normalized_result["status"] == "rolled_back"
    assert "com.example.chattyspy" in fake.doze_whitelist
    assert fake.standby_buckets["com.example.chattyspy"] == "active"


def test_android_muscle_clean_dormant_battery_notifications_roles_supply_chain_and_ui_tree(tmp_path: Path) -> None:
    apk = _make_real_apk(tmp_path / "clean.apk")
    fake = _StatefulFakeAdb(apk)
    ledger = EvidenceLedger(tmp_path / "clean_state")
    adb = AdbProvider(adb_path="adb", runner=fake.runner)
    am = AndroidMuscle(adb=adb, ledger=ledger)

    # B4 regression: missing /sdcard/Android/obb must NOT abort deep_clean_scan or execute_clean!
    fake.missing_obb_dir = True
    scan = am.deep_clean_scan("PIXEL9")
    assert scan.normalized_result["corpse_count"] == 1
    assert any("/sdcard/Android/obb" in lim for lim in scan.limitations)
    assert scan.normalized_result["corpses"][0]["package_id"] == "com.gone.bloat"
    assert scan.normalized_result["orphan_apk_count"] == 1
    assert scan.normalized_result["orphan_apks"][0]["path"] == "/sdcard/Download/My App (1).apk"

    exe = am.execute_clean("PIXEL9", dry_run=False)
    assert exe.normalized_result["deleted_count"] == 3
    # Verify spaces & parens in APK filename were POSIX-single-quoted for remote /system/bin/sh!
    assert "'/sdcard/Download/My App (1).apk'" in fake.rm_calls
    assert "'/sdcard/Android/data/com.gone.bloat'" in fake.rm_calls
    assert exe.normalized_result["cache_trim"]["verified"] is True

    dorm = am.find_dormant_apps("PIXEL9", inactive_days=90)
    dorm_pkgs = {d["package_id"] for d in dorm.normalized_result["dormant_apps"]}
    assert "com.example.ancientapp" in dorm_pkgs
    assert "com.example.chattyspy" not in dorm_pkgs

    batt = am.audit_battery_hogs("PIXEL9")
    assert "com.example.chattyspy" in batt.normalized_result["user_doze_whitelist"]
    assert batt.normalized_result["top_wakelocks"][0]["wakelock"] == "*alarm*"

    notif = am.audit_notifications("PIXEL9")
    assert notif.normalized_result["apps"][0] == {"package_id": "com.example.chattyspy", "active_notifications": 2}

    role = am.set_default_role("PIXEL9", "browser", "com.example.chattyspy")
    assert fake.roles["android.app.role.BROWSER"] == "com.example.chattyspy"
    assert role.normalized_result["role_id"] == "android.app.role.BROWSER"

    sc = am.audit_app_supply_chain("PIXEL9")
    assert any(f["package_id"] == "com.example.chattyspy" and f["sideloaded"] for f in sc.normalized_result["flagged_apps"])

    tree = am.dump_ui_tree("PIXEL9")
    assert tree.normalized_result["element_count"] == 1
    assert tree.normalized_result["elements"][0]["text"] == "Ad Privacy"


def test_android_muscle_ui_switchboard_and_full_undo(tmp_path: Path) -> None:
    apk = _make_real_apk(tmp_path / "ui.apk")
    fake = _StatefulFakeAdb(apk)
    ledger = EvidenceLedger(tmp_path / "ui_state")
    adb = AdbProvider(adb_path="adb", runner=fake.runner)
    am = AndroidMuscle(adb=adb, ledger=ledger)

    # Validation guards reject empty/invalid/bool tweaks cleanly
    with pytest.raises(SuperPhreakError):
        am.apply_ui_tweaks("PIXEL9")
    with pytest.raises(SuperPhreakError):
        am.apply_ui_tweaks("PIXEL9", refresh_rate_hz=True)
    with pytest.raises(SuperPhreakError):
        am.apply_ui_tweaks("PIXEL9", private_dns="bad host;id")
    with pytest.raises(SuperPhreakError):
        am.apply_ui_tweaks("PIXEL9", density_dpi="bogus")

    res = am.apply_ui_tweaks(
        "PIXEL9",
        animation_scale=0.5,
        density_dpi=420,
        font_scale=1.1,
        refresh_rate_hz=120,
        dark_mode="yes",
        grayscale=True,
        night_light=True,
        screen_timeout_sec=120,
        haptics=False,
        touch_sounds=False,
        show_clock_seconds=True,
        show_battery_percent=True,
        hide_status_icons=["nfc", "volte"],
        nav_mode="threebutton",
        lockscreen_private_notifications=False,
        private_dns="mullvad",
    )
    tx_id = res.normalized_result["tx_id"]
    assert fake.settings[("global", "window_animation_scale")] == "0.5"
    assert fake.settings[("secure", "icon_blacklist")] == "bluetooth,nfc,volte"
    assert fake.settings[("global", "private_dns_specifier")] == "adblock.dns.mullvad.net"
    assert fake.dark_mode == "yes"
    assert fake.nav_overlay == "com.android.internal.systemui.navbar.threebutton"
    assert fake.density_override == "420"

    # Full rollback reverts settings, dark mode back to 'no', nav bar back to gestural, and DPI reset!
    rb = undo_transaction(tx_id, adb=adb, ledger=ledger)
    assert rb.normalized_result["status"] == "rolled_back"
    assert fake.settings[("global", "window_animation_scale")] == "1.0"
    assert fake.settings[("secure", "icon_blacklist")] == "bluetooth"
    assert ("global", "private_dns_specifier") not in fake.settings
    assert fake.dark_mode == "no"
    assert fake.nav_overlay == "com.android.internal.systemui.navbar.gestural"
    assert fake.density_override is None

    # B2 regression: mid-flight overlay failure still records partial_failure transaction & undoes applied animations!
    fake.fail_overlay_enable = True
    partial_ui = am.apply_ui_tweaks("PIXEL9", animation_scale=0.5, nav_mode="threebutton")
    assert partial_ui.normalized_result["status"] == "partial_failure"
    assert partial_ui.normalized_result["applied_count"] == 3
    assert partial_ui.normalized_result["failed_count"] == 1
    p_tx = partial_ui.normalized_result["tx_id"]
    assert ledger.get_transaction(p_tx)["status"] == "partial_failure"
    p_sh = Path(partial_ui.normalized_result["undo_artifacts"]["undo_sh"]).read_text(encoding="utf-8")
    assert "cmd overlay enable" not in p_sh
    rb_ui = undo_transaction(p_tx, adb=adb, ledger=ledger)
    assert rb_ui.normalized_result["status"] == "rolled_back"
    assert fake.settings[("global", "window_animation_scale")] == "1.0"


# =============================================================================
# 3. iOS MUSCLE (LIVE PKTAP SNIFF, MULTI-PAYLOAD PROFILE, STORAGE/CRASH, TCC, SPRINGBOARD, UNINSTALL)
# =============================================================================


def test_ios_muscle_full_suite_and_tcc_traversal_guard(tmp_path: Path) -> None:
    ledger = EvidenceLedger(tmp_path / "ios_state")
    installed_profiles: dict[str, Path] = {}
    removed_apps: list[str] = []
    springboard_written: list[Any] = []
    crashes_cleared = False

    initial_springboard = [
        [{"bundleIdentifier": "com.apple.mobilephone"}],
        [
            {"bundleIdentifier": "com.apple.mobilesafari"},
            {"bundleIdentifier": "com.burbn.instagram"},
            {"bundleIdentifier": "com.zhiliaoapp.musically"},
        ],
    ]

    def fake_ios_runner(argv: list[str], **_: Any) -> CommandResult:
        nonlocal crashes_cleared
        args = argv[1:]
        if args[0] == "pcap":
            out_path = Path(args[-1])
            out_path.write_bytes(_build_synthetic_pktap_pcap("TikTok", 404, "analytics.tiktokv.com"))
            return _cmd_res(argv, "")
        if args[:2] == ["profile", "install"]:
            p = Path(args[-1])
            pl = plistlib.loads(p.read_bytes())
            installed_profiles[pl["PayloadIdentifier"]] = p
            return _cmd_res(argv, "Installed\n")
        if args[:2] == ["profile", "remove"]:
            pid = args[-1]
            installed_profiles.pop(pid, None)
            return _cmd_res(argv, "Removed\n")
        if args[:2] == ["apps", "list"]:
            payload = {
                "com.burbn.instagram": {
                    "CFBundleDisplayName": "Instagram",
                    "CFBundleShortVersionString": "312.0",
                    "StaticDiskUsage": 250 * 1024 * 1024,
                    "DynamicDiskUsage": 4200 * 1024 * 1024,
                },
                "com.apple.weather": {
                    "CFBundleDisplayName": "Weather",
                    "CFBundleShortVersionString": "18.0",
                    "StaticDiskUsage": 20 * 1024 * 1024,
                    "DynamicDiskUsage": 10 * 1024 * 1024,
                },
            }
            return _cmd_res(argv, json.dumps(payload))
        if args[:2] == ["afc", "ls"]:
            return _cmd_res(argv, "100APPLE\n101APPLE\n")
        if args[:2] == ["crash", "pull"]:
            out_dir = Path(args[-1])
            out_dir.mkdir(parents=True, exist_ok=True)
            if not crashes_cleared:
                ips_hdr = json.dumps({"app_name": "Instagram", "bug_type": "309", "bundleID": "com.burbn.instagram"})
                ips_body = json.dumps({"exception": {"type": "EXC_CRASH", "signal": "SIGABRT"}})
                (out_dir / "Instagram-2026-04-01.ips").write_text(ips_hdr + "\n" + ips_body + "\n", encoding="utf-8")
            return _cmd_res(argv, "Pulled\n")
        if args[:2] == ["crash", "clear"]:
            crashes_cleared = True
            return _cmd_res(argv, "Cleared\n")
        if args[:3] == ["springboard", "state", "get"]:
            return _cmd_res(argv, json.dumps(initial_springboard))
        if args[:3] == ["springboard", "state", "set"]:
            springboard_written.append(json.loads(Path(args[-1]).read_text(encoding="utf-8")))
            return _cmd_res(argv, "Applied\n")
        if args[:2] == ["apps", "uninstall"]:
            removed_apps.append(args[-1])
            return _cmd_res(argv, "Uninstalled\n")
        raise AssertionError(f"Unexpected iOS command: {argv}")

    ios_prov = IosProvider(cli_argv=["pymobiledevice3"], runner=fake_ios_runner)
    im = IosMuscle(ios=ios_prov, ledger=ledger)
    udid = "00008130-0011223344556677"

    # 1. Live PKTAP tracker sniff + auto-DNS install
    sniff = im.sniff_live_trackers(udid, duration_s=5, auto_install_dns_preset="mullvad-adblock")
    tr = sniff.normalized_result["tracker_analysis"]
    assert tr["tracker_host_count"] >= 1
    by_host = {h["hostname"]: h for h in tr["tracker_hosts"]}
    assert "analytics.tiktokv.com" in by_host
    assert by_host["analytics.tiktokv.com"]["processes"] == ["TikTok (pid=404)"]
    assert sniff.normalized_result["auto_installed_dns"]["installed_to_device"] is True

    # 2. Multi-payload sovereignty profile forge + USB install + Undo
    prof = im.forge_and_install_profile(
        udid,
        dns_preset="quad9",
        block_diagnostics=True,
        limit_ad_tracking=True,
        lockscreen_hardening=True,
        install_to_device=True,
    )
    pl = plistlib.loads(Path(prof.normalized_result["output_path"]).read_bytes())
    types_in_profile = [p["PayloadType"] for p in pl["PayloadContent"]]
    assert "com.apple.dnsSettings.managed" in types_in_profile
    assert "com.apple.applicationaccess" in types_in_profile
    restr = [p for p in pl["PayloadContent"] if p["PayloadType"] == "com.apple.applicationaccess"][0]
    assert restr["allowDiagnosticSubmission"] is False
    assert restr["forceLimitAdTracking"] is True
    assert restr["allowUSBRestrictedMode"] is False
    pid = prof.normalized_result["profile_id"]
    assert pid in installed_profiles

    rb = undo_transaction(prof.normalized_result["tx_id"], ios=ios_prov, ledger=ledger)
    assert rb.normalized_result["status"] == "rolled_back"
    assert pid not in installed_profiles

    # 3. Exact Dynamic/Static storage cache ranking + AFC + crash pull/parse/clear + B3 second-pass check
    st = im.audit_storage_and_crashes(udid, pull_crashes=True, clear_crashes=True)
    assert st.normalized_result["top_cache_hogs"][0]["bundle_id"] == "com.burbn.instagram"
    assert st.normalized_result["top_cache_hogs"][0]["dynamic_mb"] == 4200.0
    assert st.normalized_result["crashes"]["ips_count"] == 1
    assert st.normalized_result["crashes"]["cleared_from_device"] is True
    assert crashes_cleared is True

    # B3 regression: rescanning after clear must NOT fabricate stale crashes from the prior directory!
    st2 = im.audit_storage_and_crashes(udid, pull_crashes=True, clear_crashes=False)
    assert st2.normalized_result["crashes"]["ips_count"] == 0

    # 4. Real SQLite TCC.db backup audit + path-traversal guard on malicious fileID
    bkp_dir = tmp_path / "clean_ios_backup"
    bkp_dir.mkdir()
    (bkp_dir / "Info.plist").write_bytes(plistlib.dumps({"Device Name": "Sam iPhone", "Product Type": "iPhone16,2"}))
    (bkp_dir / "Manifest.plist").write_bytes(plistlib.dumps({"IsEncrypted": False, "Applications": {}}))
    tcc_fid = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
    (bkp_dir / tcc_fid[:2]).mkdir()
    tcc_db = bkp_dir / tcc_fid[:2] / tcc_fid
    tconn = sqlite3.connect(tcc_db)
    try:
        tconn.execute("CREATE TABLE access (service TEXT, client TEXT, auth_value INTEGER)")
        tconn.execute("INSERT INTO access VALUES ('kTCCServiceCamera', 'com.burbn.instagram', 2)")
        tconn.execute("INSERT INTO access VALUES ('kTCCServiceAddressBook', 'com.zhiliaoapp.musically', 0)")
        tconn.commit()
    finally:
        tconn.close()
    mconn = sqlite3.connect(bkp_dir / "Manifest.db")
    try:
        mconn.execute("CREATE TABLE Files (fileID TEXT, domain TEXT, relativePath TEXT, flags INTEGER)")
        mconn.execute("INSERT INTO Files VALUES (?, 'HomeDomain', 'Library/TCC/TCC.db', 1)", (tcc_fid,))
        mconn.commit()
    finally:
        mconn.close()

    tcc_ev = im.audit_backup_tcc_permissions(bkp_dir)
    assert tcc_ev.normalized_result["tcc_record_count"] == 2
    assert tcc_ev.normalized_result["granted_count"] == 1
    assert tcc_ev.normalized_result["grants"][0]["sensor"] == "Camera"
    assert tcc_ev.normalized_result["grants"][0]["granted"] is True

    # Adversarial Manifest.db traversal attempt must fail with PATH_SAFETY_VIOLATION
    mconn2 = sqlite3.connect(bkp_dir / "Manifest.db")
    try:
        mconn2.execute("UPDATE Files SET fileID = '../../secret.sqlite'")
        mconn2.commit()
    finally:
        mconn2.close()
    with pytest.raises(SuperPhreakError) as trav_err:
        im.audit_backup_tcc_permissions(bkp_dir)
    assert trav_err.value.category == ErrorCategory.PATH_SAFETY_VIOLATION

    # B5 regression: corrupt Manifest.db must raise clean SuperPhreakError(UNREADABLE_OUTPUT), not raw sqlite3 error
    (bkp_dir / "Manifest.db").write_bytes(b"NOT-A-SQLITE-DB")
    with pytest.raises(SuperPhreakError) as corrupt_db_err:
        im.audit_backup_tcc_permissions(bkp_dir)
    assert corrupt_db_err.value.category == ErrorCategory.UNREADABLE_OUTPUT
    # Cutoff #5 polish: corrupt Manifest.db in inspect_ios_backup must mark coverage=partial (not complete!)
    bkp_insp = inspect_ios_backup(bkp_dir)
    assert bkp_insp.coverage.value == "partial"
    assert bkp_insp.limitations

    # 5. SpringBoard backup & calm declutter
    sb = im.declutter_springboard_calm(udid, folder_name="Quarantine", dry_run=False)
    assert sb.normalized_result["applied"] is True
    assert sb.normalized_result["moved_count"] == 2
    assert Path(sb.normalized_result["original_backup_path"]).exists()
    assert springboard_written[-1][-1][0]["displayName"] == "Quarantine"
    assert len(springboard_written[-1][1]) == 1  # Safari stayed on page 1

    # 6. Batch iOS uninstall with Brick Guard protecting Find My
    with pytest.raises(SuperPhreakError) as fm_err:
        im.uninstall_apps_batch(udid, ["com.apple.findmy"], declared_capabilities=["find_my_iphone"], dry_run=False)
    assert fm_err.value.category == ErrorCategory.BRICK_GUARD_BLOCKED
    un = im.uninstall_apps_batch(udid, ["com.burbn.instagram"], declared_capabilities=["find_my_iphone"], dry_run=False)
    assert un.normalized_result["removed_count"] == 1
    assert "com.burbn.instagram" in removed_apps


# =============================================================================
# 4. R1 / R2 / R3 REGRESSION PROOFS
# =============================================================================


def test_r1_codex_toml_quoted_hash_table_header_preserved(tmp_path: Path) -> None:
    """R1: Quoted '#' inside a TOML table header like [projects."C:\\dev\\c#app"] must survive setup re-runs."""
    fake_home = tmp_path / "home"
    codex_cfg = fake_home / ".codex" / "config.toml"
    codex_cfg.parent.mkdir(parents=True)
    codex_cfg.write_text(
        '[mcp_servers.superphreak]\ncommand = "old"\n\n'
        '[projects."C:\\\\dev\\\\c#app"]\ntrust_level = "trusted"\n',
        encoding="utf-8",
    )
    ledger = EvidenceLedger(tmp_path / "r1_state")
    run_setup(client="codex", dry_run=False, ledger=ledger, home_override=fake_home)
    updated = codex_cfg.read_text(encoding="utf-8")
    assert '[projects."C:\\\\dev\\\\c#app"]' in updated
    assert 'trust_level = "trusted"' in updated
    assert 'command = "superphreak"' in updated


def test_r2_malformed_parser_inputs_raise_clean_superphreak_error(tmp_path: Path) -> None:
    """R2: Malformed files/types raise structured SuperPhreakError, never raw Python exceptions."""
    # Mixed int/str timestamps in App Privacy Report
    ndjson = tmp_path / "mixed.ndjson"
    ndjson.write_text(
        json.dumps({"type": "access", "accessor": {"identifier": "com.a"}, "category": "camera", "kind": "event", "timeStamp": 12345})
        + "\n"
        + json.dumps({"type": "access", "accessor": {"identifier": "com.b"}, "category": "camera", "kind": "event", "timeStamp": "2026-04-01T00:00:00Z"})
        + "\n",
        encoding="utf-8",
    )
    ev = audit_ios_privacy_report(ndjson)
    assert len(ev.normalized_result["sensor_accesses"]) == 2

    # JSON array line 1 in .ips crash log
    bad_ips = tmp_path / "bad.ips"
    bad_ips.write_text("[]\n{}\n", encoding="utf-8")
    with pytest.raises(SuperPhreakError) as ips_err:
        inspect_ios_ips(bad_ips)
    assert ips_err.value.category == ErrorCategory.UNREADABLE_OUTPUT

    # Corrupt Info.plist in iOS backup
    bad_bkp = tmp_path / "corrupt_bkp"
    bad_bkp.mkdir()
    (bad_bkp / "Info.plist").write_bytes(b"NOT-A-VALID-PLIST")
    with pytest.raises(SuperPhreakError) as bkp_err:
        inspect_ios_backup(bad_bkp)
    assert bkp_err.value.category == ErrorCategory.UNREADABLE_OUTPUT

    # Control byte in doh_url
    with pytest.raises(SuperPhreakError) as dns_err:
        build_dns_mobileconfig(doh_url="https://dns.example.com/\x00bad")
    assert dns_err.value.category == ErrorCategory.INVALID_REQUEST


def test_r3_undo_transaction_preserves_integer_zero_fallback(tmp_path: Path) -> None:
    """R3: Integer 0 in revert_parameters fallback must write '0', NOT delete the setting."""
    apk = _make_real_apk(tmp_path / "r3.apk")
    fake = _StatefulFakeAdb(apk)
    ledger = EvidenceLedger(tmp_path / "r3_state")
    adb = AdbProvider(adb_path="adb", runner=fake.runner)

    act = PlannedAction(
        action_id="a1",
        os=DeviceOS.ANDROID,
        kind="set_setting",
        target="airplane_mode_on",
        parameters={"namespace": "global", "key": "airplane_mode_on", "value": "1"},
        revert_kind="set_setting",
        revert_parameters={"namespace": "global", "key": "airplane_mode_on", "value": 0},
    )
    tx_id = "tx-r3zero123456"
    tx_art = prepare_transaction_artifacts(
        tx_id=tx_id,
        device_id="PIXEL9",
        os_kind=DeviceOS.ANDROID,
        actions=[act],
        transactions_root=ledger.transactions_dir,
        prior_settings={},
    )
    ledger.save_transaction(
        tx_id=tx_id,
        device_id="PIXEL9",
        os_name="android",
        status="completed",
        undo_dir=Path(tx_art["tx_dir"]),
        plan=tx_art["manifest"],
        results=[{"action_id": "a1", "status": "applied", "target": "airplane_mode_on"}],
    )
    rb = undo_transaction(tx_id, adb=adb, ledger=ledger)
    assert rb.normalized_result["status"] == "rolled_back"
    assert fake.settings[("global", "airplane_mode_on")] == "0"


# =============================================================================
# 5. CUTOFF #5 REGRESSIONS (B1 ALL-56 MCP TOOLS + B6 TAR.GZ SCRCPY & SYMLINK GUARD)
# =============================================================================


def test_b6_targz_extraction_tar_slip_symlink_and_linux_scrcpy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """B6: Verify .tar.gz extraction, tar-slip/symlink rejection, and Linux scrcpy .tar.gz install."""
    # 1. Valid .tar.gz archive
    good_tar = tmp_path / "scrcpy-linux-x86_64-v3.1.tar.gz"
    with tarfile.open(good_tar, "w:gz") as tf:
        data = b"ELF-SCRCPY"
        ti = tarfile.TarInfo("scrcpy-linux-x86_64-v3.1/scrcpy")
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))
    extracted = _safe_extract_targz(good_tar, tmp_path / "out_ok")
    assert len(extracted) == 1
    assert Path(extracted[0]).read_bytes() == b"ELF-SCRCPY"

    # 2. Tar-slip traversal rejected
    slip_tar = tmp_path / "slip.tar.gz"
    with tarfile.open(slip_tar, "w:gz") as tf:
        data = b"pwn"
        ti = tarfile.TarInfo("../../pwn.txt")
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))
    with pytest.raises(SuperPhreakError) as slip_e:
        _safe_extract_targz(slip_tar, tmp_path / "out_slip")
    assert slip_e.value.category == ErrorCategory.PATH_SAFETY_VIOLATION

    # 3. Symlink member rejected
    sym_tar = tmp_path / "sym.tar.gz"
    with tarfile.open(sym_tar, "w:gz") as tf:
        ti = tarfile.TarInfo("scrcpy-link")
        ti.type = tarfile.SYMTYPE
        ti.linkname = "/etc/passwd"
        tf.addfile(ti)
    with pytest.raises(SuperPhreakError) as sym_e:
        _safe_extract_targz(sym_tar, tmp_path / "out_sym")
    assert sym_e.value.category == ErrorCategory.PATH_SAFETY_VIOLATION

    # 3b. Corrupt .zip and .tar.gz archives raise clean SuperPhreakError(UNREADABLE_OUTPUT), never raw BadZipFile/ReadError
    bad_zip = tmp_path / "corrupt.zip"
    bad_zip.write_bytes(b"NOT-A-ZIP")
    with pytest.raises(SuperPhreakError) as bz_e:
        _safe_extract_zip(bad_zip, tmp_path / "out_bz")
    assert bz_e.value.category == ErrorCategory.UNREADABLE_OUTPUT

    bad_tar = tmp_path / "corrupt.tar.gz"
    bad_tar.write_bytes(b"NOT-A-TARGZ")
    with pytest.raises(SuperPhreakError) as bt_e:
        _safe_extract_targz(bad_tar, tmp_path / "out_bt")
    assert bt_e.value.category == ErrorCategory.UNREADABLE_OUTPUT

    # 4. Linux scrcpy install selects .tar.gz from GitHub release
    tar_bytes = good_tar.read_bytes()
    monkeypatch.setattr(platform, "system", lambda: "Linux")

    def linux_fetcher(url: str, **_: Any) -> bytes:
        if "Genymobile/scrcpy" in url and "releases/latest" in url:
            return json.dumps(
                {
                    "tag_name": "v3.1",
                    "assets": [
                        {
                            "name": "scrcpy-linux-x86_64-v3.1.tar.gz",
                            "browser_download_url": "https://github.com/Genymobile/scrcpy/releases/download/v3.1/scrcpy-linux-x86_64-v3.1.tar.gz",
                        }
                    ],
                }
            ).encode("utf-8")
        return tar_bytes

    ledger = EvidenceLedger(tmp_path / "linux_scrcpy_state")
    tm = ToolsManager(ledger=ledger, fetcher=linux_fetcher)
    ins = tm.install_host_tool("scrcpy")
    assert ins.normalized_result["installed"] is True
    assert ins.normalized_result["asset_name"].endswith(".tar.gz")


def test_b1_all_72_mcp_tools_dispatch_cleanly_including_ios_uninstall_batch(tmp_path: Path) -> None:
    """B1: Every single tool in the 72-tool MCP catalog dispatches cleanly without TypeError/KeyError."""
    ledger = EvidenceLedger(tmp_path / "all56_state")
    apk = _make_real_apk(tmp_path / "sample.apk")
    fake_adb = _StatefulFakeAdb(apk)
    adb = AdbProvider(adb_path="adb", runner=fake_adb.runner)

    def ios_runner(argv: list[str], **_: Any) -> CommandResult:
        args = argv[1:]
        if args[:1] == ["version"]:
            return _cmd_res(argv, "4.20.0\n")
        if args[:2] == ["usbmux", "list"]:
            return _cmd_res(argv, "[]")
        if args[:2] == ["apps", "uninstall"]:
            return _cmd_res(argv, "Uninstalled\n")
        return _cmd_res(argv, "{}")

    ios = IosProvider(cli_argv=["pymobiledevice3"], runner=ios_runner)

    # Specifically verify B1 repro: ios_uninstall_batch dry-run + live skip_blocked through handle_tool_call
    dry = handle_tool_call(
        "ios_uninstall_batch",
        {"udid": "00008130-0011223344556677", "bundle_ids": ["com.burbn.instagram"], "dry_run": True},
        ledger=ledger,
        ios=ios,
    )
    assert dry.get("operation") == "ios_uninstall_batch"
    assert dry["normalized_result"]["brick_guard"]["passed"] is True

    live = handle_tool_call(
        "ios_uninstall_batch",
        {
            "udid": "00008130-0011223344556677",
            "bundle_ids": ["com.apple.findmy", "com.burbn.instagram"],
            "declared_capabilities": ["find_my_iphone"],
            "skip_blocked": True,
            "dry_run": False,
        },
        ledger=ledger,
        ios=ios,
    )
    assert live.get("operation") == "ios_uninstall_batch"
    assert live["normalized_result"]["removed_count"] == 1
    assert live["normalized_result"]["skipped_blocked_count"] == 1

    # Verify catalog contract parity: every tool name is unique and recognized by handle_tool_call
    catalog = get_tool_catalog()
    assert len(catalog) == 72
    assert len({t["name"] for t in catalog}) == 72
    for spec in catalog:
        # Calling with empty args must either succeed or return structured missing-argument/invalid_request error (never unknown tool or crash)
        out = handle_tool_call(spec["name"], {}, ledger=ledger, adb=adb, ios=ios)
        assert isinstance(out, dict)
        if out.get("ok") is False:
            assert "Unknown SuperPhreak tool" not in out["error"]["message"]
            assert "unexpected keyword argument" not in out["error"]["message"]


def test_cutoff8_android_ui_strict_bool_int_and_deck_guards(tmp_path: Path) -> None:
    """Cutoff #8 Blocker #1 + Polish #1-3: Never coerce 'false'/0/1 on Android UI booleans, floats on ints, or bad Deck inputs."""
    import threading
    import urllib.error
    import urllib.request

    from superphreak.deck.server import create_deck_server

    ledger = EvidenceLedger(tmp_path / "cutoff8_ui_state")
    apk = _make_real_apk(tmp_path / "sample_ui.apk")
    fake_adb = _StatefulFakeAdb(apk)
    adb = AdbProvider(adb_path="adb", runner=fake_adb.runner)
    settings_before = dict(fake_adb.settings)

    bool_flags = [
        "grayscale",
        "night_light",
        "haptics",
        "touch_sounds",
        "show_clock_seconds",
        "show_battery_percent",
        "lockscreen_private_notifications",
    ]
    for flag in bool_flags:
        for bad_val in ("false", "true", 0, 1):
            res = handle_tool_call(
                "android_apply_ui_tweaks",
                {"serial": "PIXEL9", flag: bad_val},
                ledger=ledger,
                adb=adb,
            )
            assert res.get("ok") is False and res["error"]["category"] == "invalid_request", f"{flag}={bad_val!r}: {res}"

    # Float truncation on integer UI params must also fail cleanly
    for bad_int_call in (
        {"serial": "PIXEL9", "refresh_rate_hz": 60.9},
        {"serial": "PIXEL9", "screen_timeout_sec": 30.5},
        {"serial": "PIXEL9", "density_dpi": 420.5},
        {"serial": "PIXEL9", "private_dns": True},
    ):
        res = handle_tool_call("android_apply_ui_tweaks", bad_int_call, ledger=ledger, adb=adb)
        assert res.get("ok") is False and res["error"]["category"] == "invalid_request", f"{bad_int_call}: {res}"

    # Verify ZERO ADB setting writes occurred across every rejected call!
    assert fake_adb.settings == settings_before

    # Verify Deck POST routes enforce strict validation cleanly (HTTP 400 invalid_request, zero HTTP 500s)
    srv = create_deck_server(host="127.0.0.1", port=0, ledger=ledger)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        base = f"http://127.0.0.1:{srv.server_address[1]}"

        def _post(route: str, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
            req = urllib.request.Request(
                f"{base}{route}",
                data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=5) as resp:
                    return resp.status, json.loads(resp.read().decode("utf-8"))
            except urllib.error.HTTPError as err:
                return err.code, json.loads(err.read().decode("utf-8"))

        st1, body1 = _post("/api/action/android-ui", {"serial": "SER1234", "lockscreen_private_notifications": "false"})
        assert st1 == 400 and body1["error"]["category"] == "invalid_request"

        st2, body2 = _post("/api/action/android-ui", {"serial": "SER1234", "grayscale": "false", "refresh_rate_hz": 60.9})
        assert st2 == 400 and body2["error"]["category"] == "invalid_request"

        st3, body3 = _post("/api/audit-artifact", {"kind": "apk", "path": "a\x00b.apk"})
        assert st3 == 400 and body3["error"]["category"] == "invalid_request"

        st4, body4 = _post("/api/action/undo", {"tx_id": {"bad": 1}})
        assert st4 == 400 and body4["error"]["category"] == "invalid_request"
    finally:
        srv.shutdown()
        srv.server_close()
