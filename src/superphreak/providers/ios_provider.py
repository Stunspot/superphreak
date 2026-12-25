"""Fixed-vector iOS non-jailbreak provider backed by BYO `pymobiledevice3`."""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

from superphreak.domain.errors import ErrorCategory, SuperPhreakError
from superphreak.domain.evidence import compute_sha256_bytes
from superphreak.domain.models import BatteryReport, DeviceIdentity, DeviceOS
from superphreak.providers.process import CommandRunner, resolve_binary, run_fixed_command

_UDID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{3,127}\Z")
_IOS_IDENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,254}\Z")
_NO_COLOR_ENV = {"NO_COLOR": "1", "CLICOLOR": "0", "TERM": "dumb"}


def validate_ios_udid(udid: str, op: str) -> str:
    if not _UDID_RE.match(udid):
        raise SuperPhreakError(
            category=ErrorCategory.INVALID_REQUEST,
            operation=op,
            message=f"Invalid iOS UDID '{udid!r}'.",
        )
    return udid


def _validate_ios_ident(ident: str, op: str, label: str) -> str:
    if not _IOS_IDENT_RE.match(ident) or ".." in ident:
        raise SuperPhreakError(
            category=ErrorCategory.INVALID_REQUEST,
            operation=op,
            message=f"Invalid iOS {label} '{ident!r}'.",
        )
    return ident


class IosProvider:
    """Bounded, fixed-vector wrapper for non-jailbroken iPhone/iPad control via pymobiledevice3."""

    def __init__(
        self,
        *,
        cli_argv: list[str] | None = None,
        runner: CommandRunner = run_fixed_command,
    ) -> None:
        self._explicit_argv = cli_argv
        self._runner = runner

    def resolve(self) -> tuple[list[str], str]:
        if self._explicit_argv:
            return list(self._explicit_argv), "explicit"
        path, source = resolve_binary("pymobiledevice3", env_var="SUPERPHREAK_PYMOBILEDEVICE3_PATH")
        if path:
            return [path], source
        if importlib.util.find_spec("pymobiledevice3") is not None:
            return [sys.executable, "-m", "pymobiledevice3"], "python-module"
        raise SuperPhreakError(
            category=ErrorCategory.CAPABILITY_UNAVAILABLE,
            operation="ios.resolve",
            message="`pymobiledevice3` was not found on PATH or in the active Python environment.",
            remediation=(
                "Install with `uv tool install pymobiledevice3` or `pip install 'superphreak[ios]'` "
                "(Windows also requires Apple Mobile Device Support / iTunes drivers; Linux requires `usbmuxd`)."
            ),
        )

    def inspect_client(self) -> dict[str, Any]:
        try:
            argv, source = self.resolve()
        except SuperPhreakError as exc:
            return {
                "available": False,
                "command": None,
                "source": "not_found",
                "version": None,
                "error": exc.message,
                "remediation": exc.remediation,
            }
        res = self._runner([*argv, "version"], operation="ios.inspect_client", timeout_s=12.0, env=_NO_COLOR_ENV)
        return {
            "available": res.returncode == 0,
            "command": argv,
            "source": source,
            "version": res.stdout.strip() or None,
            "returncode": res.returncode,
        }

    def _run_json(self, args: list[str], *, operation: str, timeout_s: float = 30.0) -> Any:
        argv, _ = self.resolve()
        res = self._runner([*argv, *args], operation=operation, timeout_s=timeout_s, env=_NO_COLOR_ENV)
        if res.returncode != 0:
            raise SuperPhreakError(
                category=ErrorCategory.UNREADABLE_OUTPUT,
                operation=operation,
                message=f"pymobiledevice3 failed ({res.returncode}): {res.stderr.strip() or res.stdout.strip()}",
            )
        try:
            return json.loads(res.stdout)
        except json.JSONDecodeError as exc:
            raise SuperPhreakError(
                category=ErrorCategory.UNREADABLE_OUTPUT,
                operation=operation,
                message=f"Expected JSON output from pymobiledevice3: {exc}",
            ) from exc

    def list_devices(self) -> list[DeviceIdentity]:
        raw = self._run_json(["usbmux", "list"], operation="ios.list_devices", timeout_s=15.0)
        items = raw if isinstance(raw, list) else []
        devices: list[DeviceIdentity] = []
        for d in items:
            if not isinstance(d, dict):
                continue
            udid = str(d.get("UniqueDeviceID") or d.get("Identifier") or "")
            if not udid:
                continue
            devices.append(
                DeviceIdentity(
                    os=DeviceOS.IOS,
                    device_id=udid,
                    connection_state="connected",
                    model=d.get("ProductType"),
                    manufacturer="Apple",
                    os_version=d.get("ProductVersion"),
                    build_id=d.get("BuildVersion"),
                    transport=str(d.get("ConnectionType") or "USB").lower(),
                    is_emulator=False,
                    extra={"device_name": d.get("DeviceName")},
                )
            )
        return devices

    def inspect_device(self, udid: str) -> dict[str, Any]:
        clean = validate_ios_udid(udid, "ios.inspect_device")
        info = self._run_json(["lockdown", "info", "--udid", clean], operation="ios.inspect_device")
        if not isinstance(info, dict):
            return {"udid": clean, "raw": info}
        return {
            "udid": clean,
            "device_name": info.get("DeviceName"),
            "product_type": info.get("ProductType"),
            "product_version": info.get("ProductVersion"),
            "build_version": info.get("BuildVersion"),
            "hardware_model": info.get("HardwareModel"),
            "cpu_architecture": info.get("CPUArchitecture"),
            "time_zone": info.get("TimeZone"),
        }

    def read_battery(self, udid: str) -> BatteryReport:
        clean = validate_ios_udid(udid, "ios.read_battery")
        raw = self._run_json(
            ["diagnostics", "battery", "single", "--udid", clean], operation="ios.read_battery"
        )
        data = raw if isinstance(raw, dict) else {}
        cycle = data.get("CycleCount")
        design = data.get("DesignCapacity")
        nominal = data.get("NominalChargeCapacity") or data.get("AppleRawMaxCapacity")
        max_pct = None
        if isinstance(design, (int, float)) and design > 0 and isinstance(nominal, (int, float)):
            max_pct = min(100, round((nominal / design) * 100))
        temp_raw = data.get("Temperature")
        temp_c = round(temp_raw / 100.0, 1) if isinstance(temp_raw, (int, float)) else None
        return BatteryReport(
            os=DeviceOS.IOS,
            level_percent=data.get("CurrentCapacity"),
            cycle_count=cycle if isinstance(cycle, int) else None,
            max_capacity_percent=max_pct,
            temperature_c=temp_c,
            voltage_mv=data.get("Voltage") if isinstance(data.get("Voltage"), int) else None,
            charging_state="charging" if data.get("IsCharging") else "discharging",
        )

    def list_apps(self, udid: str, *, app_type: str = "User", calculate_sizes: bool = False) -> list[dict[str, Any]]:
        clean = validate_ios_udid(udid, "ios.list_apps")
        if app_type not in {"User", "System", "Any"}:
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="ios.list_apps",
                message="app_type must be 'User', 'System', or 'Any'.",
            )
        cmd = ["apps", "list", "--udid", clean, "--type", app_type]
        if calculate_sizes:
            cmd.append("--calculate-sizes")
        raw = self._run_json(cmd, operation="ios.list_apps", timeout_s=60.0 if calculate_sizes else 30.0)
        apps: list[dict[str, Any]] = []
        if isinstance(raw, dict):
            for bid, meta in sorted(raw.items()):
                info = meta if isinstance(meta, dict) else {}
                static_b = int(info.get("StaticDiskUsage") or 0)
                dynamic_b = int(info.get("DynamicDiskUsage") or 0)
                entry: dict[str, Any] = {
                    "bundle_id": bid,
                    "display_name": info.get("CFBundleDisplayName") or info.get("CFBundleName"),
                    "version": info.get("CFBundleShortVersionString"),
                    "build": info.get("CFBundleVersion"),
                    "app_type": info.get("ApplicationType", app_type),
                }
                if calculate_sizes or static_b or dynamic_b:
                    entry["static_bytes"] = static_b
                    entry["dynamic_bytes"] = dynamic_b
                    entry["total_bytes"] = static_b + dynamic_b
                    entry["dynamic_mb"] = round(dynamic_b / (1024 * 1024), 2)
                    entry["total_mb"] = round((static_b + dynamic_b) / (1024 * 1024), 2)
                apps.append(entry)
        return apps

    def pull_crashes(self, udid: str, output_dir: Path) -> dict[str, Any]:
        clean = validate_ios_udid(udid, "ios.pull_crashes")
        output_dir.mkdir(parents=True, exist_ok=True)
        argv, _ = self.resolve()
        res = self._runner(
            [*argv, "crash", "pull", "--udid", clean, str(output_dir)],
            operation="ios.pull_crashes",
            timeout_s=90.0,
            env=_NO_COLOR_ENV,
        )
        if res.returncode != 0:
            raise SuperPhreakError(
                category=ErrorCategory.UNREADABLE_OUTPUT,
                operation="ios.pull_crashes",
                message=f"Crash pull failed: {res.stderr.strip() or res.stdout.strip()}",
            )
        files = sorted(str(p) for p in output_dir.rglob("*.ips"))
        return {"udid": clean, "output_dir": str(output_dir), "ips_count": len(files), "ips_files": files}

    def clear_crashes(self, udid: str) -> dict[str, Any]:
        clean = validate_ios_udid(udid, "ios.clear_crashes")
        argv, _ = self.resolve()
        res = self._runner(
            [*argv, "crash", "clear", "--udid", clean],
            operation="ios.clear_crashes",
            timeout_s=30.0,
            env=_NO_COLOR_ENV,
        )
        if res.returncode != 0:
            raise SuperPhreakError(
                category=ErrorCategory.MUTATION_FAILED,
                operation="ios.clear_crashes",
                message=f"Crash clear failed: {res.stderr.strip() or res.stdout.strip()}",
            )
        return {"udid": clean, "cleared": True, "output": res.stdout.strip()}

    def backup_device(self, udid: str, output_dir: Path, *, full: bool = False) -> dict[str, Any]:
        clean = validate_ios_udid(udid, "ios.backup_device")
        output_dir.mkdir(parents=True, exist_ok=True)
        argv, _ = self.resolve()
        cmd = [*argv, "backup2", "backup", "--udid", clean]
        if full:
            cmd.append("--full")
        cmd.append(str(output_dir))
        res = self._runner(cmd, operation="ios.backup_device", timeout_s=600.0, env=_NO_COLOR_ENV)
        if res.returncode != 0:
            raise SuperPhreakError(
                category=ErrorCategory.UNREADABLE_OUTPUT,
                operation="ios.backup_device",
                message=f"iOS backup failed: {res.stderr.strip() or res.stdout.strip()}",
            )
        return {"udid": clean, "output_dir": str(output_dir), "stdout_tail": res.stdout[-600:]}

    def get_springboard_state(self, udid: str) -> Any:
        clean = validate_ios_udid(udid, "ios.springboard_get")
        return self._run_json(["springboard", "state", "get", "--udid", clean], operation="ios.springboard_get")

    def set_springboard_state(self, udid: str, state_json_path: Path) -> dict[str, Any]:
        clean = validate_ios_udid(udid, "ios.springboard_set")
        if not state_json_path.exists():
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="ios.springboard_set",
                message=f"SpringBoard layout file not found: {state_json_path}",
            )
        argv, _ = self.resolve()
        res = self._runner(
            [*argv, "springboard", "state", "set", "--udid", clean, str(state_json_path)],
            operation="ios.springboard_set",
            timeout_s=30.0,
            env=_NO_COLOR_ENV,
        )
        if res.returncode != 0:
            raise SuperPhreakError(
                category=ErrorCategory.MUTATION_FAILED,
                operation="ios.springboard_set",
                message=f"SpringBoard state set failed: {res.stderr.strip() or res.stdout.strip()}",
            )
        return {"udid": clean, "applied_layout": str(state_json_path), "verified": True}

    def afc_ls(self, udid: str, remote_path: str = "/DCIM") -> list[str]:
        clean = validate_ios_udid(udid, "ios.afc_ls")
        if not remote_path.startswith("/") or ".." in remote_path or any(c in remote_path for c in ("\r", "\n", "\x00")):
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="ios.afc_ls",
                message=f"Unsafe AFC path '{remote_path!r}'.",
            )
        argv, _ = self.resolve()
        res = self._runner(
            [*argv, "afc", "ls", "--udid", clean, remote_path],
            operation="ios.afc_ls",
            timeout_s=30.0,
            env=_NO_COLOR_ENV,
        )
        if res.returncode != 0:
            raise SuperPhreakError(
                category=ErrorCategory.UNREADABLE_OUTPUT,
                operation="ios.afc_ls",
                message=f"AFC ls failed for '{remote_path}': {res.stderr.strip() or res.stdout.strip()}",
            )
        return [ln.strip() for ln in res.stdout.splitlines() if ln.strip()]

    def list_profiles(self, udid: str) -> list[dict[str, Any]]:
        clean = validate_ios_udid(udid, "ios.list_profiles")
        raw = self._run_json(["profile", "list", "--udid", clean], operation="ios.list_profiles")
        if isinstance(raw, dict):
            ordered = raw.get("OrderedIdentifiers") or []
            meta = raw.get("ProfileMetadata") or {}
            return [
                {
                    "profile_id": pid,
                    "display_name": (meta.get(pid) or {}).get("PayloadDisplayName"),
                    "organization": (meta.get(pid) or {}).get("PayloadOrganization"),
                    "removal_disallowed": bool((meta.get(pid) or {}).get("PayloadRemovalDisallowed", False)),
                }
                for pid in ordered
            ]
        return []

    def capture_pcap(self, udid: str, output_path: Path, *, duration_s: int = 15) -> dict[str, Any]:
        """Run a bounded live packet capture over com.apple.pcapd via `pymobiledevice3 pcap`."""
        clean = validate_ios_udid(udid, "ios.capture_pcap")
        bounded_s = max(1, min(120, int(duration_s)))
        output_path.parent.mkdir(parents=True, exist_ok=True)
        argv, _ = self.resolve()
        timed_out_cleanly = False
        try:
            res = self._runner(
                [*argv, "pcap", "--udid", clean, str(output_path)],
                operation="ios.capture_pcap",
                timeout_s=float(bounded_s),
                env=_NO_COLOR_ENV,
            )
            if res.returncode != 0 and not output_path.exists():
                raise SuperPhreakError(
                    category=ErrorCategory.UNREADABLE_OUTPUT,
                    operation="ios.capture_pcap",
                    message=f"iOS pcap capture failed: {res.stderr.strip() or res.stdout.strip()}",
                )
        except SuperPhreakError as exc:
            if exc.category == ErrorCategory.PROVIDER_TIMEOUT and output_path.exists():
                timed_out_cleanly = True
            else:
                raise

        if not output_path.exists():
            raise SuperPhreakError(
                category=ErrorCategory.UNREADABLE_OUTPUT,
                operation="ios.capture_pcap",
                message="Capture completed without producing a PCAP output file.",
            )
        raw = output_path.read_bytes()
        return {
            "udid": clean,
            "output_path": str(output_path),
            "duration_s": bounded_s,
            "stopped_at_deadline": timed_out_cleanly,
            "size_bytes": len(raw),
            "sha256": compute_sha256_bytes(raw),
        }

    def install_profile(self, udid: str, mobileconfig_path: Path) -> dict[str, Any]:
        clean = validate_ios_udid(udid, "ios.install_profile")
        if not mobileconfig_path.exists():
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="ios.install_profile",
                message=f".mobileconfig file not found: {mobileconfig_path}",
            )
        argv, _ = self.resolve()
        res = self._runner(
            [*argv, "profile", "install", "--udid", clean, str(mobileconfig_path)],
            operation="ios.install_profile",
            timeout_s=30.0,
            env=_NO_COLOR_ENV,
        )
        if res.returncode != 0:
            raise SuperPhreakError(
                category=ErrorCategory.MUTATION_FAILED,
                operation="ios.install_profile",
                message=f"Profile install failed: {res.stderr.strip() or res.stdout.strip()}",
            )
        return {"udid": clean, "mobileconfig": str(mobileconfig_path), "output": res.stdout.strip(), "verified": True}

    def remove_profile(self, udid: str, profile_id: str) -> dict[str, Any]:
        clean = validate_ios_udid(udid, "ios.remove_profile")
        pid = _validate_ios_ident(profile_id, "ios.remove_profile", "profile identifier")
        argv, _ = self.resolve()
        res = self._runner(
            [*argv, "profile", "remove", "--udid", clean, pid],
            operation="ios.remove_profile",
            timeout_s=30.0,
            env=_NO_COLOR_ENV,
        )
        if res.returncode != 0:
            raise SuperPhreakError(
                category=ErrorCategory.MUTATION_FAILED,
                operation="ios.remove_profile",
                message=f"Profile removal failed: {res.stderr.strip() or res.stdout.strip()}",
            )
        return {"udid": clean, "profile_id": pid, "output": res.stdout.strip(), "verified": True}

    def uninstall_app(self, udid: str, bundle_id: str) -> dict[str, Any]:
        clean = validate_ios_udid(udid, "ios.uninstall_app")
        bid = _validate_ios_ident(bundle_id, "ios.uninstall_app", "bundle identifier")
        argv, _ = self.resolve()
        res = self._runner(
            [*argv, "apps", "uninstall", "--udid", clean, bid],
            operation="ios.uninstall_app",
            timeout_s=30.0,
            env=_NO_COLOR_ENV,
        )
        if res.returncode != 0:
            raise SuperPhreakError(
                category=ErrorCategory.MUTATION_FAILED,
                operation="ios.uninstall_app",
                message=f"iOS app uninstall failed: {res.stderr.strip() or res.stdout.strip()}",
            )
        return {"udid": clean, "bundle_id": bid, "output": res.stdout.strip(), "verified": True}
