"""Mock-provider tests for Android ADB, iOS pymobiledevice3, SQLite Evidence ledger, Undo rollback, Drift, and Setup."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from superphreak.application.audit import audit_android_device, audit_ios_device, list_connected_devices
from superphreak.application.drift import check_ota_drift
from superphreak.application.remediate import apply_remediation, plan_remediation, undo_transaction
from superphreak.application.setup import run_setup
from superphreak.domain.errors import ErrorCategory, SuperPhreakError
from superphreak.domain.models import DeviceOS
from superphreak.domain.profiles import DeviceManifest, get_preset_manifest
from superphreak.ledger.store import EvidenceLedger
from superphreak.providers.adb_provider import AdbProvider
from superphreak.providers.ios_provider import IosProvider
from superphreak.providers.process import CommandResult


class FakeAndroidDevice:
    """Stateful fake ADB command runner modeling a real Android phone for end-to-end verification."""

    def __init__(self) -> None:
        self.packages: dict[str, tuple[str, bool]] = {
            "com.aura.oobe.samsung": ("/system/priv-app/AppCloud/AppCloud.apk", True),
            "com.facebook.system": ("/system/app/FBInstaller/FBInstaller.apk", True),
            "com.google.android.projection.gearhead": ("/data/app/AA/base.apk", True),
            "com.android.systemui": ("/system/priv-app/SystemUI/SystemUI.apk", True),
        }
        self.settings: dict[tuple[str, str], str | None] = {
            ("global", "window_animation_scale"): "1.0",
            ("global", "transition_animation_scale"): "1.0",
            ("global", "animator_duration_scale"): "1.0",
            ("global", "private_dns_mode"): "opportunistic",
            ("global", "private_dns_specifier"): None,
            ("global", "wifi_scan_always_enabled"): "1",
            ("global", "ble_scan_always_enabled"): "1",
            ("global", "multi_cb"): "1",
            ("secure", "limit_ad_tracking"): "0",
            ("secure", "send_action_app_error"): "1",
        }
        self.calls: list[list[str]] = []

    def run(self, argv: list[str], *, operation: str, timeout_s: float = 30.0, **_: Any) -> CommandResult:
        self.calls.append(list(argv))
        cmd = argv[1:]
        if cmd == ["version"]:
            return CommandResult(argv, 0, "Android Debug Bridge version 1.0.41\n", "", 2, 36, 0)
        if cmd == ["devices", "-l"]:
            return CommandResult(argv, 0, "List of devices attached\nPIXEL9TEST device model:Pixel_9 transport_id:1\n", "", 2, 70, 0)
        if len(cmd) >= 3 and cmd[0] == "-s":
            sh = cmd[2:]
            if sh[:2] == ["shell", "getprop"]:
                props = {
                    "ro.product.manufacturer": "Google",
                    "ro.product.model": "Pixel 9",
                    "ro.build.version.release": "15",
                    "ro.build.version.sdk": "35",
                    "ro.build.version.security_patch": "2026-12-05",
                    "ro.build.fingerprint": "google/tokay/tokay:15/AP4A/123:user/release-keys",
                    "ro.product.cpu.abi": "arm64-v8a",
                    "ro.kernel.qemu": "0",
                }
                return CommandResult(argv, 0, props.get(sh[2], "") + "\n", "", 1, 10, 0)
            if sh[:4] == ["shell", "pm", "list", "packages"]:
                if "-e" in sh:
                    out = "\n".join(f"package:{p}" for p, (_, en) in self.packages.items() if en) + "\n"
                else:
                    out = "\n".join(f"package:{path}={p}" for p, (path, _) in self.packages.items()) + "\n"
                return CommandResult(argv, 0, out, "", 1, len(out), 0)
            if sh[:3] == ["shell", "settings", "get"]:
                val = self.settings.get((sh[3], sh[4]))
                out = ("null" if val is None else val) + "\n"
                return CommandResult(argv, 0, out, "", 1, len(out), 0)
            if sh[:3] == ["shell", "settings", "put"]:
                raw_v = sh[5]
                if len(raw_v) >= 2 and raw_v[0] == "'" and raw_v[-1] == "'":
                    raw_v = raw_v[1:-1].replace("'\\''", "'")
                self.settings[(sh[3], sh[4])] = raw_v
                return CommandResult(argv, 0, "", "", 1, 0, 0)
            if sh[:3] == ["shell", "settings", "delete"]:
                self.settings[(sh[3], sh[4])] = None
                return CommandResult(argv, 0, "Deleted 1 rows\n", "", 1, 15, 0)
            if sh[:3] == ["shell", "dumpsys", "battery"]:
                return CommandResult(argv, 0, "  level: 84\n  temperature: 295\n  voltage: 4120\n  cycle count: 112\n", "", 1, 60, 0)
            if sh[:3] == ["shell", "wm", "size"]:
                return CommandResult(argv, 0, "Physical size: 1080x2424\n", "", 1, 25, 0)
            if sh[:3] == ["shell", "wm", "density"]:
                return CommandResult(argv, 0, "Physical density: 420\n", "", 1, 22, 0)
            if sh[:4] == ["shell", "ls", "-1", "/sdcard/Android/data"]:
                return CommandResult(argv, 0, "com.aura.oobe.samsung\ncom.deleted.oldgame\n", "", 1, 42, 0)
            if sh[:4] == ["shell", "ls", "-1", "/sdcard/Download"]:
                return CommandResult(argv, 0, "old-installer.apk\nphoto.jpg\n", "", 1, 28, 0)
            if sh[:3] == ["shell", "pm", "path"]:
                return CommandResult(argv, 0, "package:/data/app/shizuku/base.apk\n", "", 1, 35, 0)
            if sh[:3] == ["shell", "pm", "uninstall"]:
                pkg = sh[-1]
                self.packages.pop(pkg, None)
                return CommandResult(argv, 0, "Success\n", "", 1, 8, 0)
            if sh[:4] == ["shell", "cmd", "package", "install-existing"]:
                pkg = sh[-1]
                self.packages[pkg] = ("/system/priv-app/Restored/base.apk", True)
                return CommandResult(argv, 0, f"Package {pkg} installed for user: 0\n", "", 1, 40, 0)
            if sh[:3] == ["shell", "pm", "disable-user"]:
                pkg = sh[-1]
                if pkg in self.packages:
                    self.packages[pkg] = (self.packages[pkg][0], False)
                return CommandResult(argv, 0, f"Package {pkg} new state: disabled-user\n", "", 1, 40, 0)
            if sh[:3] == ["shell", "pm", "enable"]:
                pkg = sh[-1]
                if pkg in self.packages:
                    self.packages[pkg] = (self.packages[pkg][0], True)
                return CommandResult(argv, 0, f"Package {pkg} new state: enabled\n", "", 1, 35, 0)
        return CommandResult(argv, 1, "", f"Unhandled fake adb cmd: {argv}", 1, 0, 30)


class FakeIosDevice:
    """Stateful fake pymobiledevice3 runner modeling a non-jailbroken iPhone."""

    def __init__(self) -> None:
        self.profiles: dict[str, dict[str, Any]] = {}

    def run(self, argv: list[str], *, operation: str, timeout_s: float = 30.0, **_: Any) -> CommandResult:
        cmd = argv[1:]
        if cmd == ["version"]:
            return CommandResult(argv, 0, "4.19.0\n", "", 1, 7, 0)
        if cmd == ["usbmux", "list"]:
            return CommandResult(
                argv,
                0,
                json.dumps([{"UniqueDeviceID": "IOS-UDID-001", "ProductType": "iPhone17,1", "ProductVersion": "18.3", "ConnectionType": "USB", "DeviceName": "Test iPhone"}]),
                "",
                1,
                140,
                0,
            )
        if cmd[:2] == ["lockdown", "info"]:
            return CommandResult(argv, 0, json.dumps({"DeviceName": "Test iPhone", "ProductType": "iPhone17,1", "ProductVersion": "18.3"}), "", 1, 80, 0)
        if cmd[:3] == ["diagnostics", "battery", "single"]:
            return CommandResult(
                argv,
                0,
                json.dumps({"CycleCount": 312, "DesignCapacity": 3500, "NominalChargeCapacity": 3185, "CurrentCapacity": 77, "Temperature": 2840, "Voltage": 4050, "IsCharging": False}),
                "",
                1,
                120,
                0,
            )
        if cmd[:2] == ["apps", "list"]:
            return CommandResult(
                argv,
                0,
                json.dumps({"com.burbn.instagram": {"CFBundleDisplayName": "Instagram", "CFBundleShortVersionString": "360.0"}}),
                "",
                1,
                90,
                0,
            )
        if cmd[:2] == ["profile", "list"]:
            payload = {"OrderedIdentifiers": sorted(self.profiles.keys()), "ProfileMetadata": self.profiles}
            return CommandResult(argv, 0, json.dumps(payload), "", 1, 80, 0)
        if cmd[:2] == ["profile", "install"]:
            pid = Path(cmd[-1]).stem
            self.profiles[pid] = {"PayloadDisplayName": pid, "PayloadOrganization": "SuperPhreak"}
            return CommandResult(argv, 0, "Installed\n", "", 1, 10, 0)
        if cmd[:2] == ["profile", "remove"]:
            pid = cmd[-1]
            self.profiles.pop(pid, None)
            return CommandResult(argv, 0, "Removed\n", "", 1, 8, 0)
        return CommandResult(argv, 1, "", f"Unhandled fake ios cmd: {argv}", 1, 0, 30)


def test_android_audit_apply_undo_and_ota_drift_end_to_end(tmp_path: Path) -> None:
    fake = FakeAndroidDevice()
    adb = AdbProvider(adb_path="/fake/adb", runner=fake.run)
    ledger = EvidenceLedger(tmp_path / "state")

    audit_rec = audit_android_device("PIXEL9TEST", adb=adb, ledger=ledger)
    assert audit_rec.normalized_result["enabled_bloat_count"] == 2
    assert audit_rec.normalized_result["battery"]["cycle_count"] == 112
    assert "/sdcard/Android/data/com.deleted.oldgame" in audit_rec.normalized_result["storage_hygiene"]["uninstalled_app_corpses"]
    assert "/sdcard/Download/old-installer.apk" in audit_rec.normalized_result["storage_hygiene"]["orphan_apk_installers"]

    # Summary paging through SQLite ledger
    page = ledger.inspect_view(audit_rec.evidence_id, collection="packages", query="facebook")
    assert page["total_matching"] == 1
    assert page["items"][0]["package_id"] == "com.facebook.system"

    # Brick Guard blocks removing Android Auto when capability declared
    bad_manifest = DeviceManifest(
        name="bad-plan",
        os=DeviceOS.ANDROID,
        declared_capabilities=["android_auto"],
        disable_packages=["com.google.android.projection.gearhead"],
    )
    with pytest.raises(SuperPhreakError) as excinfo:
        apply_remediation(bad_manifest, device_id="PIXEL9TEST", adb=adb, ledger=ledger)
    assert excinfo.value.category == ErrorCategory.BRICK_GUARD_BLOCKED

    # Safe preset apply WITHOUT manually injecting installed_packages (queries live device!)
    preset = get_preset_manifest("android-everyday-clean")
    assert preset is not None
    applied = apply_remediation(
        preset, device_id="PIXEL9TEST", adb=adb, ledger=ledger
    )
    assert applied.normalized_result["status"] == "completed"
    assert "com.aura.oobe.samsung" not in fake.packages
    assert fake.settings[("global", "window_animation_scale")] == "0.5"
    assert fake.settings[("global", "private_dns_specifier")] == "dns.quad9.net"

    undo_ps1 = Path(applied.normalized_result["undo_artifacts"]["undo_ps1"])
    undo_sh = Path(applied.normalized_result["undo_artifacts"]["undo_sh"])
    assert undo_ps1.exists() and undo_sh.exists()
    assert "install-existing" in undo_sh.read_text(encoding="utf-8")
    assert "1.0" in undo_ps1.read_text(encoding="utf-8")

    # Drift check right after apply -> in sync!
    drift_clean = check_ota_drift(preset, device_id="PIXEL9TEST", adb=adb, ledger=ledger)
    assert drift_clean.normalized_result["in_sync"] is True

    # Roll back via undo_transaction -> restores bloat packages & original 1.0 animations!
    tx_id = applied.normalized_result["tx_id"]
    rolled = undo_transaction(tx_id, adb=adb, ledger=ledger)
    assert rolled.normalized_result["status"] == "rolled_back"
    assert "com.aura.oobe.samsung" in fake.packages
    assert fake.settings[("global", "window_animation_scale")] == "1.0"
    assert fake.settings[("global", "private_dns_specifier")] is None

    # Drift check after rollback -> detects regressions!
    drift_dirty = check_ota_drift(preset, device_id="PIXEL9TEST", adb=adb, ledger=ledger)
    assert drift_dirty.normalized_result["in_sync"] is False
    assert drift_dirty.normalized_result["drift_count"] >= 3


def test_ios_audit_profile_apply_undo_and_drift(tmp_path: Path) -> None:
    fake_ios = FakeIosDevice()
    fake_adb = FakeAndroidDevice()
    ios = IosProvider(cli_argv=["/fake/pymobiledevice3"], runner=fake_ios.run)
    adb = AdbProvider(adb_path="/fake/adb", runner=fake_adb.run)
    ledger = EvidenceLedger(tmp_path / "state")

    devs = list_connected_devices(adb=adb, ios=ios, ledger=ledger)
    assert devs.normalized_result["device_count"] == 2

    aud = audit_ios_device("IOS-UDID-001", ios=ios, ledger=ledger)
    assert aud.normalized_result["battery"]["cycle_count"] == 312
    assert aud.normalized_result["battery"]["max_capacity_percent"] == 91
    assert aud.normalized_result["encrypted_dns_profile_detected"] is False

    preset = get_preset_manifest("ios-privacy-hardened")
    assert preset is not None
    applied = apply_remediation(preset, device_id="IOS-UDID-001", ios=ios, ledger=ledger)
    assert applied.normalized_result["status"] == "completed"
    assert "com.superphreak.dns.mullvad_adblock" in fake_ios.profiles

    drift_ok = check_ota_drift(preset, device_id="IOS-UDID-001", ios=ios, ledger=ledger)
    assert drift_ok.normalized_result["in_sync"] is True

    tx_id = applied.normalized_result["tx_id"]
    undone = undo_transaction(tx_id, ios=ios, ledger=ledger)
    assert undone.normalized_result["status"] == "rolled_back"
    assert "com.superphreak.dns.mullvad_adblock" not in fake_ios.profiles

    drift_missing = check_ota_drift(preset, device_id="IOS-UDID-001", ios=ios, ledger=ledger)
    assert drift_missing.normalized_result["in_sync"] is False
    assert drift_missing.normalized_result["deltas"][0]["kind"] == "profile_missing"


def test_setup_dry_run_and_additive_backup_merge(tmp_path: Path) -> None:
    import tomllib

    fake_home = tmp_path / "home"
    codex_cfg = fake_home / ".codex" / "config.toml"
    codex_cfg.parent.mkdir(parents=True)
    codex_cfg.write_text('model = "gpt-5"\n\n[mcp_servers.existing]\ncommand = "foo"\n', encoding="utf-8")
    ledger = EvidenceLedger(tmp_path / "state")

    dry = run_setup(client="codex", dry_run=True, home_override=fake_home, ledger=ledger)
    assert dry.normalized_result["applied"] is False
    assert "superphreak" not in tomllib.loads(codex_cfg.read_text(encoding="utf-8"))["mcp_servers"]

    real = run_setup(client="codex", dry_run=False, home_override=fake_home, ledger=ledger)
    assert real.normalized_result["applied"] is True
    assert real.normalized_result["config_format"] == "toml"
    backup_path = Path(real.normalized_result["backup_path"])
    assert backup_path.exists()
    merged = tomllib.loads(codex_cfg.read_text(encoding="utf-8"))
    assert merged["model"] == "gpt-5"
    assert "existing" in merged["mcp_servers"]
    assert merged["mcp_servers"]["superphreak"]["args"] == ["mcp"]
    assert (fake_home / ".codex" / "skills" / "superphreak" / "SKILL.md").exists()
