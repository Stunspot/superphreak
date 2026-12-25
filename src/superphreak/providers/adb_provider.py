"""Fixed-vector Android Debug Bridge (ADB) provider — safe against local and remote shell injection."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from superphreak.domain.errors import ErrorCategory, SuperPhreakError
from superphreak.domain.evidence import compute_sha256_bytes
from superphreak.domain.models import BatteryReport, DeviceIdentity, DeviceOS, PackageRecord
from superphreak.parsers.feeds import HIGH_RISK_ANDROID_PERMISSIONS, FeedRegistry, default_feed_registry
from superphreak.providers.process import CommandRunner, resolve_binary, run_fixed_command

_SERIAL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}\Z")
_PACKAGE_RE = re.compile(r"^[A-Za-z0-9_]+(\.[A-Za-z0-9_]+)+\Z")
_SETTING_KEY_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}\Z")
_APPOP_RE = re.compile(r"^[A-Z0-9_:]{2,64}\Z")
_PERM_RE = re.compile(r"^android\.permission\.[A-Z0-9_]{2,80}\Z")
_CACHE_SIZE_RE = re.compile(r"^[0-9]{1,4}[KMG]?\Z")
_HOST_PORT_RE = re.compile(r"^(?:(?:[0-9]{1,3}\.){3}[0-9]{1,3}|[A-Za-z0-9][A-Za-z0-9.-]{0,252}):([0-9]{1,5})\Z")
_PAIR_CODE_RE = re.compile(r"^[0-9]{6}\Z")
_SDCARD_BACKUP_RE = re.compile(r"^/sdcard/(?:DCIM|Download|Movies|Pictures|Documents|Music|Recordings|Podcasts|Audiobooks)/[^\x00\r\n]+?\Z")
_SHELL_SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9_@%+=:,./-]+\Z")
_ANDROID_CLI_ERROR_RE = re.compile(
    r"^(?:"
    r"usage:\s+(?:adb\s+shell\s+)?(?:content|pm|am|cmd|settings|wm|dumpsys)\b|"
    r"Error while accessing provider:|"
    r"Exception occurred while executing|"
    r"(?:java|android)\.[A-Za-z0-9_.$]*Exception:|"
    r"Security\s*exception:|"
    r"Permission Denial:|"
    r"Unknown package:|"
    r"Error:\s+|"
    r"Unknown command\b|"
    r"Unknown option\b|"
    r"Can't find service:|"
    r"Failure\s+\[|"
    r"/system/bin/sh:"
    r")",
    re.IGNORECASE,
)
_VALID_NS = {"global", "secure", "system"}
_VALID_APPOP_MODES = {"allow", "ignore", "deny", "default", "foreground"}
_GETPROP_ALLOWLIST = [
    "ro.product.manufacturer",
    "ro.product.model",
    "ro.build.version.release",
    "ro.build.version.sdk",
    "ro.build.version.security_patch",
    "ro.build.fingerprint",
    "ro.product.cpu.abi",
    "ro.kernel.qemu",
]


def validate_android_serial(serial: str, op: str) -> str:
    if not _SERIAL_RE.match(serial):
        raise SuperPhreakError(
            category=ErrorCategory.INVALID_REQUEST,
            operation=op,
            message=f"Invalid Android device serial '{serial!r}'.",
        )
    return serial


def android_shell_quote(value: str, op: str = "adb.shell_quote") -> str:
    """POSIX-single-quote a value for Android's remote `/system/bin/sh -c` evaluation."""
    if any(ch in value for ch in ("\x00", "\r", "\n")):
        raise SuperPhreakError(
            category=ErrorCategory.INVALID_REQUEST,
            operation=op,
            message="Refusing control/newline bytes inside Android shell argument.",
        )
    return "'" + value.replace("'", "'\\''") + "'"


def android_shell_token(value: str, op: str = "adb.shell_quote") -> str:
    """Return a bare shell-safe Android token, or POSIX-single-quote any token with spaces/metacharacters/empty."""
    if any(ch in value for ch in ("\x00", "\r", "\n")):
        raise SuperPhreakError(
            category=ErrorCategory.INVALID_REQUEST,
            operation=op,
            message="Refusing control/newline bytes inside Android shell argument.",
        )
    if value and _SHELL_SAFE_TOKEN_RE.match(value):
        return value
    return android_shell_quote(value, op)


def detect_android_cli_error(output: str) -> str | None:
    """Detect Android CLI usage/exception banners that frequently exit with returncode 0."""
    checked = 0
    for raw in output.splitlines():
        line = raw.strip()
        if not line:
            continue
        # Legitimate structured data rows come first; never false-positive on SMS bodies or package dumps.
        if line.startswith(("Row:", "package:", "Package [", "total ")):
            return None
        if _ANDROID_CLI_ERROR_RE.match(line):
            return line[:200]
        checked += 1
        if checked >= 6:
            break
    return None


def _validate_pkg(pkg: str, op: str) -> str:
    if not _PACKAGE_RE.match(pkg):
        raise SuperPhreakError(
            category=ErrorCategory.INVALID_REQUEST,
            operation=op,
            message=f"Invalid Android package identifier '{pkg!r}'.",
        )
    return pkg


def _validate_inspect_pkg(pkg: str, op: str) -> str:
    if pkg == "android":
        return pkg
    return _validate_pkg(pkg, op)


def _validate_permission(permission: str, op: str) -> str:
    if not isinstance(permission, str) or not _PERM_RE.match(permission):
        raise SuperPhreakError(
            category=ErrorCategory.INVALID_REQUEST,
            operation=op,
            message=f"Invalid Android permission identifier '{permission!r}'.",
        )
    return permission


def _validate_host_port(host_port: str, op: str) -> str:
    hp = str(host_port or "").strip()
    m = _HOST_PORT_RE.match(hp)
    if not m:
        raise SuperPhreakError(
            category=ErrorCategory.INVALID_REQUEST,
            operation=op,
            message=f"Invalid IP:port endpoint '{hp!r}'. Expected e.g. '192.168.1.42:37123'.",
        )
    port = int(m.group(1))
    if not (1 <= port <= 65535):
        raise SuperPhreakError(
            category=ErrorCategory.INVALID_REQUEST,
            operation=op,
            message=f"Port {port} out of valid TCP range (1..65535).",
        )
    host = hp.rsplit(":", 1)[0]
    if all(part.isdigit() for part in host.split(".")):
        octets = [int(p) for p in host.split(".")]
        if len(octets) != 4 or any(o > 255 for o in octets):
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation=op,
                message=f"Invalid IPv4 address '{host}'.",
            )
    return hp


class AdbProvider:
    """Bounded, fixed-argument ADB wrapper for read-only inspection and reversible --user 0 mutations."""

    def __init__(
        self,
        *,
        adb_path: str | None = None,
        runner: CommandRunner = run_fixed_command,
    ) -> None:
        self._explicit_path = adb_path
        self._runner = runner

    def resolve(self) -> tuple[str, str]:
        if self._explicit_path:
            return self._explicit_path, "explicit"
        path, source = resolve_binary("adb", env_var="SUPERPHREAK_ADB_PATH")
        if path:
            return path, source
        # Fallback to SuperPhreak's managed bin directory (~/.superphreak/bin/adb/platform-tools/adb[.exe]).
        from superphreak.ledger.store import default_state_dir

        managed_root = default_state_dir() / "bin"
        if managed_root.exists():
            for cand in managed_root.rglob("adb*"):
                if cand.is_file() and cand.name.lower() in {"adb", "adb.exe"}:
                    return str(cand), "superphreak-managed-bin"
        raise SuperPhreakError(
            category=ErrorCategory.CAPABILITY_UNAVAILABLE,
            operation="adb.resolve",
            message="Android `adb` binary was not found on PATH, SUPERPHREAK_ADB_PATH, or ~/.superphreak/bin.",
            remediation="Run `superphreak tools install adb` or install Android Platform Tools on PATH.",
        )

    def inspect_client(self) -> dict[str, Any]:
        """Probe `adb version` without contacting or starting the ADB server."""
        try:
            binary, source = self.resolve()
        except SuperPhreakError as exc:
            return {
                "available": False,
                "binary_path": None,
                "path_source": "not_found",
                "version": None,
                "error": exc.message,
                "remediation": exc.remediation,
            }
        res = self._runner([binary, "version"], operation="adb.inspect_client", timeout_s=10.0)
        version_line = res.stdout.splitlines()[0].strip() if res.stdout.strip() else None
        return {
            "available": res.returncode == 0,
            "binary_path": binary,
            "path_source": source,
            "version": version_line,
            "returncode": res.returncode,
        }

    def _run_device_result(
        self,
        serial: str,
        args: list[str],
        *,
        operation: str,
        timeout_s: float = 30.0,
        allow_nonzero: bool = False,
        check_cli_error: bool = False,
    ) -> Any:
        clean_serial = validate_android_serial(serial, operation)
        binary, _ = self.resolve()
        res = self._runner([binary, "-s", clean_serial, *args], operation=operation, timeout_s=timeout_s)
        if res.returncode != 0:
            err_lower = (res.stderr or res.stdout).lower()
            if "device unauthorized" in err_lower or "unauthorized" in res.stderr.lower():
                raise SuperPhreakError(
                    category=ErrorCategory.DEVICE_UNAUTHORIZED,
                    operation=operation,
                    message=f"Android device '{clean_serial}' has not authorized USB debugging for this computer.",
                    remediation="Unlock the phone and tap 'Allow USB debugging' on the RSA prompt, then retry.",
                )
            if "not found" in err_lower and "device" in err_lower:
                raise SuperPhreakError(
                    category=ErrorCategory.DEVICE_NOT_FOUND,
                    operation=operation,
                    message=f"Android device '{clean_serial}' is not connected.",
                    remediation="Run `superphreak devices` to check connected serials.",
                )
            if not allow_nonzero:
                raise SuperPhreakError(
                    category=ErrorCategory.UNREADABLE_OUTPUT,
                    operation=operation,
                    message=f"ADB exited with code {res.returncode}: {res.stderr.strip() or res.stdout.strip()}",
                    details={"returncode": res.returncode},
                )
        if check_cli_error:
            cli_err = detect_android_cli_error(res.stdout) or detect_android_cli_error(res.stderr)
            if cli_err:
                raise SuperPhreakError(
                    category=ErrorCategory.UNREADABLE_OUTPUT,
                    operation=operation,
                    message=f"Android shell command reported an error (exit {res.returncode}): {cli_err}",
                    details={"returncode": res.returncode, "cli_error": cli_err},
                )
        return res

    def _run_device(
        self,
        serial: str,
        args: list[str],
        *,
        operation: str,
        timeout_s: float = 30.0,
        allow_nonzero: bool = False,
        check_cli_error: bool = False,
    ) -> str:
        return str(
            self._run_device_result(
                serial,
                args,
                operation=operation,
                timeout_s=timeout_s,
                allow_nonzero=allow_nonzero,
                check_cli_error=check_cli_error,
            ).stdout
        )

    def run_shell_argv_result(
        self,
        serial: str,
        argv: list[str],
        *,
        operation: str,
        timeout_s: float = 30.0,
        allow_nonzero: bool = False,
        check_cli_error: bool = False,
    ) -> Any:
        """Run an Android `adb shell` command with automatic per-token POSIX quoting so `/system/bin/sh` never splits multi-word args."""
        if not argv:
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation=operation,
                message="Android shell command argv cannot be empty.",
            )
        quoted_args = [android_shell_token(str(tok), operation) for tok in argv]
        return self._run_device_result(
            serial,
            ["shell", *quoted_args],
            operation=operation,
            timeout_s=timeout_s,
            allow_nonzero=allow_nonzero,
            check_cli_error=check_cli_error,
        )

    def run_shell_argv(
        self,
        serial: str,
        argv: list[str],
        *,
        operation: str,
        timeout_s: float = 30.0,
        allow_nonzero: bool = False,
        check_cli_error: bool = False,
    ) -> str:
        return str(
            self.run_shell_argv_result(
                serial,
                argv,
                operation=operation,
                timeout_s=timeout_s,
                allow_nonzero=allow_nonzero,
                check_cli_error=check_cli_error,
            ).stdout
        )

    def list_devices(self) -> list[DeviceIdentity]:
        binary, _ = self.resolve()
        res = self._runner([binary, "devices", "-l"], operation="adb.list_devices", timeout_s=15.0)
        if res.returncode != 0:
            raise SuperPhreakError(
                category=ErrorCategory.UNREADABLE_OUTPUT,
                operation="adb.list_devices",
                message=f"`adb devices -l` failed: {res.stderr.strip()}",
            )
        devices: list[DeviceIdentity] = []
        for line in res.stdout.splitlines():
            s = line.strip()
            if not s or s.startswith("List of devices") or s.startswith("* daemon"):
                continue
            parts = s.split()
            if len(parts) < 2:
                continue
            serial, state = parts[0], parts[1]
            meta: dict[str, str] = {}
            for tok in parts[2:]:
                if ":" in tok:
                    k, v = tok.split(":", 1)
                    meta[k] = v
            is_emu = serial.startswith("emulator-")
            if "._adb-tls-connect._tcp" in serial or "._adb._tcp" in serial:
                transport = "wireless_tls"
            elif ":" in serial:
                transport = "tcp"
            else:
                transport = "usb"
            devices.append(
                DeviceIdentity(
                    os=DeviceOS.ANDROID,
                    device_id=serial,
                    connection_state=state,
                    model=meta.get("model"),
                    transport=transport,
                    is_emulator=is_emu,
                    extra=meta,
                )
            )
        return devices

    def inspect_device(self, serial: str) -> dict[str, Any]:
        clean_serial = validate_android_serial(serial, "adb.inspect_device")
        props: dict[str, str | None] = {}
        for prop in _GETPROP_ALLOWLIST:
            val = self._run_device(clean_serial, ["shell", "getprop", prop], operation="adb.inspect_device").strip()
            props[prop] = val or None
        qemu = props.get("ro.kernel.qemu")
        return {
            "serial": clean_serial,
            "manufacturer": props.get("ro.product.manufacturer"),
            "model": props.get("ro.product.model"),
            "android_version": props.get("ro.build.version.release"),
            "sdk_int": int(props["ro.build.version.sdk"]) if (props.get("ro.build.version.sdk") or "").isdigit() else None,
            "security_patch": props.get("ro.build.version.security_patch"),
            "fingerprint": props.get("ro.build.fingerprint"),
            "primary_abi": props.get("ro.product.cpu.abi"),
            "emulator_observed": True if qemu == "1" else (False if qemu is not None else None),
            "properties": props,
        }

    def list_packages(
        self,
        serial: str,
        *,
        scope: str = "all",
        feeds: FeedRegistry | None = None,
    ) -> list[PackageRecord]:
        flag_map = {"all": [], "third_party": ["-3"], "system": ["-s"], "enabled": ["-e"], "disabled": ["-d"]}
        if scope not in flag_map:
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="adb.list_packages",
                message=f"Invalid package scope '{scope}'. Choose from: {', '.join(sorted(flag_map))}",
            )
        registry = feeds or default_feed_registry()
        out = self._run_device(
            serial, ["shell", "pm", "list", "packages", "-f", *flag_map[scope]], operation="adb.list_packages"
        )
        enabled_set: set[str] | None = None
        if scope == "all":
            en_out = self._run_device(
                serial, ["shell", "pm", "list", "packages", "-e"], operation="adb.list_packages"
            )
            enabled_set = {
                ln.strip()[8:] for ln in en_out.splitlines() if ln.strip().startswith("package:")
            }

        records: list[PackageRecord] = []
        for line in out.splitlines():
            s = line.strip()
            if not s.startswith("package:") or "=" not in s:
                continue
            body = s[8:]
            apk_path, pkg = body.rsplit("=", 1)
            bloat = registry.classify_bloat(pkg)
            is_enabled = (
                True
                if scope == "enabled"
                else False
                if scope == "disabled"
                else (pkg in enabled_set if enabled_set is not None else None)
            )
            records.append(
                PackageRecord(
                    package_id=pkg,
                    os=DeviceOS.ANDROID,
                    scope=scope if scope in {"system", "third_party"} else (
                        "third_party" if apk_path.startswith("/data/app") else "system"
                    ),
                    enabled=is_enabled,
                    apk_path=apk_path,
                    bloat_tier=bloat["tier"] if bloat else None,
                    bloat_source=bloat.get("source") if bloat else None,
                    bloat_notes=bloat.get("notes") if bloat else None,
                )
            )
        return sorted(records, key=lambda r: r.package_id)

    def list_package_installers(
        self,
        serial: str,
        *,
        scope: str = "third_party",
    ) -> dict[str, str | None]:
        """Fast single-call installer discovery via `pm list packages -i` (~80ms across all installed apps)."""
        flag_map = {"all": [], "third_party": ["-3"], "system": ["-s"]}
        if scope not in flag_map:
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="adb.list_package_installers",
                message=f"Invalid package scope '{scope}'.",
            )
        out = self._run_device(
            serial, ["shell", "pm", "list", "packages", *flag_map[scope], "-i"], operation="adb.list_package_installers"
        )
        installers: dict[str, str | None] = {}
        for line in out.splitlines():
            s = line.strip()
            if not s.startswith("package:") or "installer=" not in s:
                continue
            pkg_part, inst_part = s.split("installer=", 1)
            pkg = pkg_part.strip()[8:].strip()
            inst = inst_part.strip()
            if pkg:
                installers[pkg] = None if not inst or inst == "null" else inst
        return installers

    def inspect_package(self, serial: str, package_id: str) -> dict[str, Any]:
        pkg = _validate_inspect_pkg(package_id, "adb.inspect_package")
        out = self._run_device(serial, ["shell", "dumpsys", "package", pkg], operation="adb.inspect_package")
        version_name = None
        version_code = None
        installer = None
        granted_perms: list[str] = []
        requested_perms: list[str] = []
        section = None
        for raw_line in out.splitlines():
            line = raw_line.strip()
            if line.startswith("versionName="):
                version_name = line.split("=", 1)[1].strip()
            elif line.startswith("versionCode="):
                version_code = line.split()[0].split("=", 1)[1].strip()
            elif line.startswith("installerPackageName="):
                installer = line.split("=", 1)[1].strip()
            elif line.startswith("requested permissions:"):
                section = "requested"
                continue
            elif line.startswith("install permissions:") or line.startswith("runtime permissions:"):
                section = "granted"
                continue
            elif line.endswith(":") and not line.startswith("android.permission."):
                section = None
                continue
            if section == "requested" and "." in line and " " not in line:
                requested_perms.append(line.rstrip(":"))
            elif section == "granted" and "granted=true" in line:
                perm = line.split(":", 1)[0].strip()
                granted_perms.append(perm)

        risky = []
        for perm in sorted(set(granted_perms) | set(requested_perms)):
            if perm in HIGH_RISK_ANDROID_PERMISSIONS:
                lvl, reason = HIGH_RISK_ANDROID_PERMISSIONS[perm]
                risky.append(
                    {
                        "permission": perm,
                        "risk_level": lvl,
                        "state": "granted" if perm in granted_perms else "requested",
                        "reason": reason,
                    }
                )

        return {
            "package_id": pkg,
            "version_name": version_name,
            "version_code": version_code,
            "installer": installer,
            "requested_permissions": sorted(set(requested_perms)),
            "granted_permissions": sorted(set(granted_perms)),
            "risky_permissions": risky,
        }

    def read_setting(self, serial: str, namespace: str, key: str) -> str | None:
        if namespace not in _VALID_NS or not _SETTING_KEY_RE.match(key):
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="adb.read_setting",
                message=f"Invalid setting selector {namespace}/{key}.",
            )
        val = self.run_shell_argv(
            serial, ["settings", "get", namespace, key], operation="adb.read_setting", check_cli_error=True
        ).strip()
        return None if val in {"", "null"} else val

    def write_setting(self, serial: str, namespace: str, key: str, value: str) -> dict[str, Any]:
        if namespace not in _VALID_NS or not _SETTING_KEY_RE.match(key):
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="adb.write_setting",
                message=f"Invalid setting selector {namespace}/{key}.",
            )
        quoted_val = android_shell_quote(value, "adb.write_setting")
        self._run_device(
            serial,
            ["shell", "settings", "put", namespace, key, quoted_val],
            operation="adb.write_setting",
            check_cli_error=True,
        )
        verified = self.read_setting(serial, namespace, key)
        return {
            "namespace": namespace,
            "key": key,
            "requested_value": value,
            "observed_after": verified,
            "verified": verified == value,
        }

    def delete_setting(self, serial: str, namespace: str, key: str) -> dict[str, Any]:
        if namespace not in _VALID_NS or not _SETTING_KEY_RE.match(key):
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="adb.delete_setting",
                message=f"Invalid setting selector {namespace}/{key}.",
            )
        self.run_shell_argv(
            serial, ["settings", "delete", namespace, key], operation="adb.delete_setting", check_cli_error=True
        )
        verified = self.read_setting(serial, namespace, key)
        return {"namespace": namespace, "key": key, "observed_after": verified, "verified": verified is None}

    def read_display(self, serial: str) -> dict[str, Any]:
        size_out = self.run_shell_argv(serial, ["wm", "size"], operation="adb.read_display")
        dens_out = self.run_shell_argv(serial, ["wm", "density"], operation="adb.read_display")
        return {"size_raw": size_out.strip(), "density_raw": dens_out.strip()}

    def set_display_density(self, serial: str, density: str) -> dict[str, Any]:
        arg = "reset" if str(density) == "reset" else str(int(density))
        self.run_shell_argv(serial, ["wm", "density", arg], operation="adb.set_display_density", check_cli_error=True)
        after = self.read_display(serial)
        verified = ("override" not in after["density_raw"].lower()) if arg == "reset" else (arg in after["density_raw"])
        return {"requested": arg, "after": after, "verified": verified}

    def read_battery(self, serial: str) -> BatteryReport:
        out = self._run_device(serial, ["shell", "dumpsys", "battery"], operation="adb.read_battery")
        kv: dict[str, str] = {}
        for line in out.splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                kv[k.strip().lower()] = v.strip()
        level = int(kv["level"]) if kv.get("level", "").isdigit() else None
        temp_raw = int(kv["temperature"]) if kv.get("temperature", "").lstrip("-").isdigit() else None
        volt = int(kv["voltage"]) if kv.get("voltage", "").isdigit() else None
        cycles = int(kv["cycle count"]) if kv.get("cycle count", "").isdigit() else None
        unknowns: list[str] = []
        if cycles is None:
            unknowns.append("Kernel/OEM did not expose battery cycle count via `dumpsys battery`.")
        return BatteryReport(
            os=DeviceOS.ANDROID,
            level_percent=level,
            cycle_count=cycles,
            temperature_c=round(temp_raw / 10.0, 1) if temp_raw is not None else None,
            voltage_mv=volt,
            charging_state=kv.get("status"),
            unknowns=unknowns,
        )

    def audit_storage_corpses(self, serial: str, installed_packages: set[str]) -> dict[str, Any]:
        """Identify leftover /sdcard/Android/data folders from uninstalled apps and orphan APKs in Download."""
        data_out = self._run_device(
            serial, ["shell", "ls", "-1", "/sdcard/Android/data"], operation="adb.audit_storage", allow_nonzero=True
        )
        corpses: list[str] = []
        for entry in data_out.splitlines():
            name = entry.strip()
            if name and _PACKAGE_RE.match(name) and name not in installed_packages:
                corpses.append(f"/sdcard/Android/data/{name}")

        dl_out = self._run_device(
            serial, ["shell", "ls", "-1", "/sdcard/Download"], operation="adb.audit_storage", allow_nonzero=True
        )
        orphan_apks = [
            f"/sdcard/Download/{ln.strip()}"
            for ln in dl_out.splitlines()
            if ln.strip().lower().endswith((".apk", ".apks", ".xapk"))
        ]
        return {
            "uninstalled_app_corpses": sorted(corpses),
            "orphan_apk_installers": sorted(orphan_apks),
            "note": "Read-only storage hygiene discovery (SD Maid SE semantics); never deletes user files without explicit approval.",
        }

    def check_shizuku(self, serial: str) -> dict[str, Any]:
        """Check if Shizuku is installed without crashing when `pm path` exits 1 for absent packages."""
        clean_serial = validate_android_serial(serial, "adb.check_shizuku")
        binary, _ = self.resolve()
        res = self._runner(
            [binary, "-s", clean_serial, "shell", "pm", "path", "moe.shizuku.privileged.api"],
            operation="adb.check_shizuku",
            timeout_s=15.0,
        )
        if res.returncode != 0 and res.stderr.strip():
            err_lower = res.stderr.lower()
            if "unauthorized" in err_lower:
                raise SuperPhreakError(
                    category=ErrorCategory.DEVICE_UNAUTHORIZED,
                    operation="adb.check_shizuku",
                    message=f"Android device '{clean_serial}' is unauthorized.",
                )
            if "not found" in err_lower and "device" in err_lower:
                raise SuperPhreakError(
                    category=ErrorCategory.DEVICE_NOT_FOUND,
                    operation="adb.check_shizuku",
                    message=f"Android device '{clean_serial}' is not connected.",
                )
        installed = res.returncode == 0 and res.stdout.strip().startswith("package:")
        return {
            "shizuku_installed": installed,
            "package": "moe.shizuku.privileged.api",
            "recommended_on_device_companions": [
                "Canta (on-device UAD debloater via Shizuku)",
                "App Manager (MuntashirAkon — components, AppOps, trackers)",
                "SD Maid SE (real corpse/cache cleaning via Shizuku)",
                "RethinkDNS (zero-root local VPN firewall + DNS logger)",
                "Obtainium (direct GitHub/F-Droid app updates)",
            ],
        }

    def pull_package_apks(self, serial: str, package_id: str, output_dir: Path) -> dict[str, Any]:
        clean_serial = validate_android_serial(serial, "adb.pull_package_apks")
        pkg = _validate_pkg(package_id, "adb.pull_package_apks")
        paths_out = self._run_device(clean_serial, ["shell", "pm", "path", pkg], operation="adb.pull_package_apks")
        device_paths = [
            ln.strip()[8:] for ln in paths_out.splitlines() if ln.strip().startswith("package:")
        ]
        if not device_paths:
            raise SuperPhreakError(
                category=ErrorCategory.UNREADABLE_OUTPUT,
                operation="adb.pull_package_apks",
                message=f"No APK paths returned for package '{pkg}'.",
            )
        output_root = output_dir.resolve()
        output_root.mkdir(parents=True, exist_ok=True)
        binary, _ = self.resolve()
        pulled: list[dict[str, Any]] = []
        for dpath in device_paths:
            fname = dpath.rsplit("/", 1)[-1]
            if (
                not fname
                or fname in {".", ".."}
                or any(ch in fname for ch in ("/", "\\", ":", "\x00"))
            ):
                raise SuperPhreakError(
                    category=ErrorCategory.PATH_SAFETY_VIOLATION,
                    operation="adb.pull_package_apks",
                    message=f"Unsafe device APK filename '{fname}' from '{dpath}'.",
                )
            dest = (output_root / fname).resolve()
            if not dest.is_relative_to(output_root):
                raise SuperPhreakError(
                    category=ErrorCategory.PATH_SAFETY_VIOLATION,
                    operation="adb.pull_package_apks",
                    message=f"Refusing path traversal destination '{dest}'.",
                )
            res = self._runner(
                [binary, "-s", clean_serial, "pull", dpath, str(dest)],
                operation="adb.pull_package_apks",
                timeout_s=180.0,
            )
            if res.returncode != 0 or not dest.exists():
                raise SuperPhreakError(
                    category=ErrorCategory.UNREADABLE_OUTPUT,
                    operation="adb.pull_package_apks",
                    message=f"Failed to pull '{dpath}': {res.stderr.strip()}",
                )
            data = dest.read_bytes()
            pulled.append(
                {
                    "device_path": dpath,
                    "local_path": str(dest),
                    "size_bytes": len(data),
                    "sha256": compute_sha256_bytes(data),
                }
            )
        return {"package_id": pkg, "files": pulled}

    def read_appop(self, serial: str, package_id: str, op: str) -> str | None:
        pkg = _validate_pkg(package_id, "adb.read_appop")
        if not _APPOP_RE.match(op):
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="adb.read_appop",
                message=f"Invalid AppOp '{op}'.",
            )
        out = self._run_device(serial, ["shell", "cmd", "appops", "get", pkg, op], operation="adb.read_appop").lower()
        for mode in ("allow", "ignore", "deny", "foreground", "default"):
            if f": {mode}" in out or f" {mode}" in out:
                return mode
        return None

    # ---------------- MUTATING OPERATIONS (FIXED VECTORS, EXPLICITLY REVERSIBLE) ----------------

    def disable_package(self, serial: str, package_id: str, *, user: int = 0) -> dict[str, Any]:
        pkg = _validate_pkg(package_id, "adb.disable_package")
        out = self.run_shell_argv(
            serial,
            ["pm", "disable-user", "--user", str(int(user)), pkg],
            operation="adb.disable_package",
            check_cli_error=True,
        )
        low = out.lower()
        verified = "disabled" in low and "cannot be" not in low and "not disabled" not in low
        return {"package_id": pkg, "action": "disable_package", "output": out.strip(), "verified": verified}

    def enable_package(self, serial: str, package_id: str, *, user: int = 0) -> dict[str, Any]:
        pkg = _validate_pkg(package_id, "adb.enable_package")
        out = self.run_shell_argv(
            serial,
            ["pm", "enable", "--user", str(int(user)), pkg],
            operation="adb.enable_package",
            check_cli_error=True,
        )
        low = out.lower()
        verified = "enabled" in low and "cannot be" not in low and "not enabled" not in low
        return {"package_id": pkg, "action": "enable_package", "output": out.strip(), "verified": verified}

    def uninstall_user0(self, serial: str, package_id: str, *, user: int = 0) -> dict[str, Any]:
        pkg = _validate_pkg(package_id, "adb.uninstall_user0")
        out = self.run_shell_argv(
            serial,
            ["pm", "uninstall", "--user", str(int(user)), pkg],
            operation="adb.uninstall_user0",
            check_cli_error=True,
        )
        low = out.lower()
        verified = "success" in low and "failure" not in low
        return {"package_id": pkg, "action": "uninstall_user0", "output": out.strip(), "verified": verified}

    def install_existing(self, serial: str, package_id: str, *, user: int = 0) -> dict[str, Any]:
        pkg = _validate_pkg(package_id, "adb.install_existing")
        out = self.run_shell_argv(
            serial,
            ["cmd", "package", "install-existing", "--user", str(int(user)), pkg],
            operation="adb.install_existing",
            check_cli_error=True,
        )
        low = out.lower()
        verified = (
            "installed" in low
            and "not installed" not in low
            and "doesn't exist" not in low
            and "cannot be" not in low
            and "failed" not in low
        )
        return {"package_id": pkg, "action": "install_existing", "output": out.strip(), "verified": verified}

    def set_appop(self, serial: str, package_id: str, op: str, mode: str) -> dict[str, Any]:
        pkg = _validate_pkg(package_id, "adb.set_appop")
        if not _APPOP_RE.match(op) or mode not in _VALID_APPOP_MODES:
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="adb.set_appop",
                message=f"Invalid AppOp '{op}' or mode '{mode}'.",
            )
        self.run_shell_argv(serial, ["cmd", "appops", "set", pkg, op, mode], operation="adb.set_appop", check_cli_error=True)
        after = self.run_shell_argv(serial, ["cmd", "appops", "get", pkg, op], operation="adb.set_appop", check_cli_error=True)
        return {"package_id": pkg, "op": op, "mode": mode, "observed_after": after.strip(), "verified": mode in after.lower()}

    def trim_caches(self, serial: str, target_free: str = "10G") -> dict[str, Any]:
        if not _CACHE_SIZE_RE.match(target_free):
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="adb.trim_caches",
                message=f"Invalid cache trim size '{target_free!r}'.",
            )
        out = self.run_shell_argv(
            serial, ["pm", "trim-caches", target_free], operation="adb.trim_caches", check_cli_error=True
        )
        return {"target_free": target_free, "output": out.strip(), "verified": True}

    def pair_wireless(self, host_port: str, pairing_code: str) -> dict[str, Any]:
        """Pair with Android Wireless Debugging using an IP:port and 6-digit pairing code (fixed vector, zero shell)."""
        clean_hp = _validate_host_port(host_port, "adb.pair_wireless")
        clean_code = str(pairing_code or "").strip()
        if not _PAIR_CODE_RE.match(clean_code):
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="adb.pair_wireless",
                message="Wireless Debugging pairing code must be exactly 6 digits.",
            )
        binary, _ = self.resolve()
        res = self._runner([binary, "pair", clean_hp, clean_code], operation="adb.pair_wireless", timeout_s=25.0)
        combined = (res.stdout + "\n" + res.stderr).strip()
        ok = res.returncode == 0 and "successfully paired" in combined.lower()
        if not ok:
            raise SuperPhreakError(
                category=ErrorCategory.DEVICE_UNAUTHORIZED,
                operation="adb.pair_wireless",
                message=f"Wireless pairing with {clean_hp} failed: {combined or f'exit {res.returncode}'}",
                remediation="Verify both devices are on the same Wi-Fi and re-check the pairing IP:port and 6-digit code.",
            )
        return {"host_port": clean_hp, "paired": True, "output": combined}

    def connect_wireless(self, host_port: str) -> dict[str, Any]:
        """Connect to a paired Android Wireless Debugging endpoint (IP:port)."""
        clean_hp = _validate_host_port(host_port, "adb.connect_wireless")
        binary, _ = self.resolve()
        res = self._runner([binary, "connect", clean_hp], operation="adb.connect_wireless", timeout_s=20.0)
        combined = (res.stdout + "\n" + res.stderr).strip()
        low = combined.lower()
        ok = res.returncode == 0 and ("connected to" in low or "already connected" in low) and "cannot connect" not in low
        if not ok:
            raise SuperPhreakError(
                category=ErrorCategory.DEVICE_NOT_FOUND,
                operation="adb.connect_wireless",
                message=f"Could not connect to {clean_hp}: {combined or f'exit {res.returncode}'}",
                remediation="Check the main Wireless Debugging IP:port (different from the pairing port) on your phone.",
            )
        return {"host_port": clean_hp, "connected": True, "output": combined}

    def list_package_version_codes(self, serial: str, *, scope: str = "third_party") -> dict[str, str]:
        """Read installed package versionCodes in one fast ADB call for smart APK scan caching."""
        clean_serial = validate_android_serial(serial, "adb.list_version_codes")
        args = ["shell", "pm", "list", "packages", "--show-versioncode"]
        if scope == "third_party":
            args.append("-3")
        try:
            out = self._run_device(clean_serial, args, operation="adb.list_version_codes", timeout_s=20.0)
        except SuperPhreakError:
            return {}
        versions: dict[str, str] = {}
        for line in out.splitlines():
            m = re.match(r"^package:([A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+)\s+versionCode:(\S+)", line.strip())
            if m:
                versions[m.group(1)] = m.group(2)
        return versions

    def revoke_permission(self, serial: str, package_id: str, permission: str) -> dict[str, Any]:
        """Revoke a dangerous runtime permission reversibly via `pm revoke` with fail-closed readback verification."""
        pkg = _validate_pkg(package_id, "adb.revoke_permission")
        perm = _validate_permission(permission, "adb.revoke_permission")
        out = self._run_device(serial, ["shell", "pm", "revoke", pkg, perm], operation="adb.revoke_permission")
        verified = False
        try:
            dp = self._run_device(serial, ["shell", "dumpsys", "package", pkg], operation="adb.revoke_permission")
            for ln in dp.splitlines():
                if f"{perm}:" in ln and "granted=" in ln:
                    verified = "granted=false" in ln.lower()
                    break
        except SuperPhreakError:
            verified = False
        return {
            "package_id": pkg,
            "permission": perm,
            "action": "revoke_permission",
            "output": out.strip(),
            "verified": verified,
        }

    def grant_permission(self, serial: str, package_id: str, permission: str) -> dict[str, Any]:
        """Grant/restore a runtime permission via `pm grant` with fail-closed readback verification."""
        pkg = _validate_pkg(package_id, "adb.grant_permission")
        perm = _validate_permission(permission, "adb.grant_permission")
        out = self._run_device(serial, ["shell", "pm", "grant", pkg, perm], operation="adb.grant_permission")
        verified = False
        try:
            dp = self._run_device(serial, ["shell", "dumpsys", "package", pkg], operation="adb.grant_permission")
            for ln in dp.splitlines():
                if f"{perm}:" in ln and "granted=" in ln:
                    verified = "granted=true" in ln.lower()
                    break
        except SuperPhreakError:
            verified = False
        return {
            "package_id": pkg,
            "permission": perm,
            "action": "grant_permission",
            "output": out.strip(),
            "verified": verified,
        }

    def pull_sdcard_file(self, serial: str, device_path: str, dest_dir: Path) -> dict[str, Any]:
        """Safely pull a single media/user file from an allowlisted /sdcard folder to local disk with SHA-256."""
        clean_serial = validate_android_serial(serial, "adb.pull_sdcard_file")
        if (
            not isinstance(device_path, str)
            or ".." in device_path.split("/")
            or not _SDCARD_BACKUP_RE.match(device_path)
        ):
            raise SuperPhreakError(
                category=ErrorCategory.PATH_SAFETY_VIOLATION,
                operation="adb.pull_sdcard_file",
                message=f"Refusing backup outside allowlisted /sdcard user media folders: '{device_path!r}'.",
            )
        raw_leaf = device_path.rsplit("/", 1)[-1]
        safe_leaf = re.sub(r"[^A-Za-z0-9._ -]", "_", raw_leaf).strip(". ")
        if not safe_leaf or safe_leaf in {".", ".."}:
            raise SuperPhreakError(
                category=ErrorCategory.PATH_SAFETY_VIOLATION,
                operation="adb.pull_sdcard_file",
                message=f"Unsafe filename in device path '{device_path}'.",
            )
        root = dest_dir.resolve()
        root.mkdir(parents=True, exist_ok=True)
        dest = (root / safe_leaf).resolve()
        if not dest.is_relative_to(root):
            raise SuperPhreakError(
                category=ErrorCategory.PATH_SAFETY_VIOLATION,
                operation="adb.pull_sdcard_file",
                message=f"Refusing path traversal destination '{dest}'.",
            )
        # Avoid overwriting identically named files from different subfolders
        stem, suffix = dest.stem, dest.suffix
        counter = 1
        while dest.exists():
            dest = (root / f"{stem}_{counter}{suffix}").resolve()
            counter += 1
        binary, _ = self.resolve()
        res = self._runner(
            [binary, "-s", clean_serial, "pull", device_path, str(dest)],
            operation="adb.pull_sdcard_file",
            timeout_s=300.0,
        )
        if res.returncode != 0 or not dest.exists():
            raise SuperPhreakError(
                category=ErrorCategory.UNREADABLE_OUTPUT,
                operation="adb.pull_sdcard_file",
                message=f"Failed to back up '{device_path}': {res.stderr.strip() or res.stdout.strip()}",
            )
        data = dest.read_bytes()
        return {
            "device_path": device_path,
            "local_path": str(dest),
            "size_bytes": len(data),
            "size_mb": round(len(data) / (1024 * 1024), 2),
            "sha256": compute_sha256_bytes(data),
        }

    def install_apk(self, serial: str, apk_path: Path) -> dict[str, Any]:
        """Install a verified local .apk onto an Android handset via fixed-vector `adb install -r`."""
        clean_serial = validate_android_serial(serial, "adb.install_apk")
        resolved = apk_path.resolve()
        if not resolved.exists() or not resolved.is_file() or resolved.suffix.lower() != ".apk":
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="adb.install_apk",
                message=f"Invalid APK file path '{apk_path}'.",
            )
        binary, _ = self.resolve()
        res = self._runner(
            [binary, "-s", clean_serial, "install", "-r", str(resolved)],
            operation="adb.install_apk",
            timeout_s=180.0,
        )
        combined = (res.stdout + "\n" + res.stderr).strip()
        ok = res.returncode == 0 and "success" in combined.lower()
        if not ok:
            raise SuperPhreakError(
                category=ErrorCategory.MUTATION_FAILED,
                operation="adb.install_apk",
                message=f"APK install failed for '{resolved.name}': {combined or f'exit {res.returncode}'}",
            )
        return {"apk_path": str(resolved), "output": combined, "verified": True}

    def uninstall_user_app(self, serial: str, package_id: str) -> dict[str, Any]:
        """Uninstall a user-installed third-party Android app via `adb uninstall <pkg>`."""
        clean_serial = validate_android_serial(serial, "adb.uninstall_user_app")
        pkg = _validate_pkg(package_id, "adb.uninstall_user_app")
        binary, _ = self.resolve()
        res = self._runner(
            [binary, "-s", clean_serial, "uninstall", pkg],
            operation="adb.uninstall_user_app",
            timeout_s=60.0,
        )
        combined = (res.stdout + "\n" + res.stderr).strip()
        ok = res.returncode == 0 and "success" in combined.lower()
        return {"package_id": pkg, "action": "uninstall_user_app", "output": combined, "verified": ok}
