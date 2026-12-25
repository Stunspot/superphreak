"""Pre-write atomic transaction journals and zero-dependency standalone Undo scripts (.sh & .ps1)."""

from __future__ import annotations

import json
import re
import shlex
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from superphreak.domain.errors import ErrorCategory, SuperPhreakError
from superphreak.domain.evidence import compute_sha256_bytes
from superphreak.domain.models import DeviceOS, PlannedAction
from superphreak.providers.adb_provider import android_shell_quote, validate_android_serial
from superphreak.providers.ios_provider import validate_ios_udid
from superphreak.providers.ssh_ios_provider import build_ssh_argv, posix_sh_quote, validate_ssh_target

_TX_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{2,63}\Z")
_ANDROID_PKG_RE = re.compile(r"^[A-Za-z0-9_]+(\.[A-Za-z0-9_]+)+\Z")
_SETTING_KEY_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}\Z")
_APPOP_RE = re.compile(r"^[A-Z0-9_:]{2,64}\Z")
_PERM_RE = re.compile(r"^android\.permission\.[A-Z0-9_]{2,80}\Z")
_IOS_PROFILE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,127}\Z")
_JB_TWEAK_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
_JB_DPKG_RE = re.compile(r"^[a-z0-9][a-z0-9+.-]{1,127}\Z")
_JB_DAEMON_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,127}\Z")
_JB_SAFE_DYLIB_DIR_RE = re.compile(
    r"^(?:/var/jb|/var/containers/Bundle/Application/\.jbroot-[A-Za-z0-9._-]{4,64})?/(?:Library/MobileSubstrate/DynamicLibraries|usr/lib/TweakInject)\Z"
)
_JB_SAFE_PREFIX_RE = re.compile(r"^(?:|/var/jb|/var/containers/Bundle/Application/\.jbroot-[A-Za-z0-9._-]{4,64})\Z")
_JB_SAFE_HOSTS_RE = re.compile(
    r"^(?:/|/var/jb/|/var/containers/Bundle/Application/\.jbroot-[A-Za-z0-9._-]{4,64}/)etc/hosts\Z"
)
_JB_SAFE_CHOICY_BAK_RE = re.compile(
    r"^/var/mobile/Library/Preferences/com\.opa334\.choicyprefs\.plist\.superphreak(?:\.[A-Za-z0-9_-]{3,64})?\.bak\Z"
)
_VALID_NS = {"global", "secure", "system"}
_VALID_APPOP_MODES = {"allow", "ignore", "deny", "default", "foreground"}
_VALID_STANDBY_BUCKETS = {"active", "working_set", "frequent", "rare", "restricted"}
_VALID_DARK_MODES = {"yes", "no", "auto"}
_VALID_NAV_OVERLAYS = {
    "com.android.internal.systemui.navbar.gestural",
    "com.android.internal.systemui.navbar.threebutton",
}
# PowerShell treats ASCII ' plus Unicode U+2018..U+201B as single-quote string delimiters!
_PS_SINGLE_QUOTES = ("'", "\u2018", "\u2019", "\u201a", "\u201b")


def _ps_quote(value: str) -> str:
    if any(ch in value for ch in ("\x00", "\r", "\n")):
        raise SuperPhreakError(
            category=ErrorCategory.INVALID_REQUEST,
            operation="transactions.ps_quote",
            message="Refusing control/newline bytes inside PowerShell undo argument.",
        )
    escaped = value
    for q in _PS_SINGLE_QUOTES:
        escaped = escaped.replace(q, q + q)
    return "'" + escaped + "'"


def _validate_tx_id(tx_id: str) -> str:
    if not _TX_ID_RE.match(tx_id):
        raise SuperPhreakError(
            category=ErrorCategory.INVALID_REQUEST,
            operation="transactions.prepare",
            message=f"Unsafe transaction ID '{tx_id!r}'.",
        )
    return tx_id


def _validate_device_id(device_id: str, os_kind: DeviceOS) -> str:
    if os_kind == DeviceOS.IOS:
        return validate_ios_udid(device_id, "transactions.prepare")
    if os_kind == DeviceOS.IOS_JB:
        return validate_ssh_target(device_id, "transactions.prepare")
    return validate_android_serial(device_id, "transactions.prepare")


def _revert_argv_for_action(
    action: PlannedAction,
    device_id: str,
    prior_settings: dict[str, str | None] | None = None,
    prior_appops: dict[str, str | None] | None = None,
) -> list[str] | None:
    rk = action.revert_kind
    rp = action.revert_parameters or {}
    if not rk:
        return None

    if action.os == DeviceOS.ANDROID:
        if rk in {"enable_package", "install_existing"}:
            if not _ANDROID_PKG_RE.match(action.target):
                raise SuperPhreakError(
                    category=ErrorCategory.INVALID_REQUEST,
                    operation="transactions.prepare",
                    message=f"Unsafe Android package identifier '{action.target!r}' in revert action.",
                )
            user = str(int(rp.get("user", 0)))
            if rk == "enable_package":
                return ["adb", "-s", device_id, "shell", "pm", "enable", "--user", user, action.target]
            return ["adb", "-s", device_id, "shell", "cmd", "package", "install-existing", "--user", user, action.target]
        if rk in {"set_setting", "delete_or_restore_setting"}:
            ns = str(rp.get("namespace", action.parameters.get("namespace", "global")))
            key = str(rp.get("key", action.target))
            if ns not in _VALID_NS or not _SETTING_KEY_RE.match(key):
                raise SuperPhreakError(
                    category=ErrorCategory.INVALID_REQUEST,
                    operation="transactions.prepare",
                    message=f"Unsafe Android setting selector '{ns}/{key!r}' in revert action.",
                )
            prior_lookup = f"{ns}/{key}"
            if prior_settings is not None and prior_lookup in prior_settings:
                prior_val = prior_settings[prior_lookup]
                if prior_val is None:
                    return ["adb", "-s", device_id, "shell", "settings", "delete", ns, key]
                return [
                    "adb", "-s", device_id, "shell", "settings", "put", ns, key,
                    android_shell_quote(str(prior_val), "transactions.prepare"),
                ]
            val = rp.get("value")
            if val is None or val == "":
                return ["adb", "-s", device_id, "shell", "settings", "delete", ns, key]
            return [
                "adb", "-s", device_id, "shell", "settings", "put", ns, key,
                android_shell_quote(str(val), "transactions.prepare"),
            ]
        if rk == "set_appop":
            op = str(rp.get("op", action.parameters.get("op", "")))
            lookup = f"{action.target}/{op}"
            mode = (prior_appops or {}).get(lookup) or str(rp.get("mode", "allow"))
            if not _ANDROID_PKG_RE.match(action.target) or not _APPOP_RE.match(op) or mode not in _VALID_APPOP_MODES:
                raise SuperPhreakError(
                    category=ErrorCategory.INVALID_REQUEST,
                    operation="transactions.prepare",
                    message=f"Unsafe AppOp revert parameters for '{action.target!r}' / '{op!r}' / '{mode!r}'.",
                )
            return ["adb", "-s", device_id, "shell", "cmd", "appops", "set", action.target, op, mode]
        if rk == "set_display_density":
            raw_d = rp.get("density", "reset")
            d_str = "reset" if str(raw_d) == "reset" else str(int(raw_d))
            if d_str != "reset" and not (160 <= int(d_str) <= 720):
                raise SuperPhreakError(
                    category=ErrorCategory.INVALID_REQUEST,
                    operation="transactions.prepare",
                    message=f"Unsafe display density '{d_str}' in revert action.",
                )
            return ["adb", "-s", device_id, "shell", "wm", "density", d_str]
        if rk == "set_standby_bucket":
            bucket = str(rp.get("bucket", "active"))
            if not _ANDROID_PKG_RE.match(action.target) or bucket not in _VALID_STANDBY_BUCKETS:
                raise SuperPhreakError(
                    category=ErrorCategory.INVALID_REQUEST,
                    operation="transactions.prepare",
                    message=f"Unsafe standby bucket revert '{action.target!r}' / '{bucket!r}'.",
                )
            return ["adb", "-s", device_id, "shell", "am", "set-standby-bucket", action.target, bucket]
        if rk == "remove_netpolicy_bg_blacklist":
            raw_uid = rp.get("uid")
            if isinstance(raw_uid, bool) or raw_uid is None or not str(raw_uid).isdigit():
                raise SuperPhreakError(
                    category=ErrorCategory.INVALID_REQUEST,
                    operation="transactions.prepare",
                    message=f"Unsafe netpolicy UID '{raw_uid!r}' in revert action.",
                )
            return ["adb", "-s", device_id, "shell", "cmd", "netpolicy", "remove", "restrict-background-blacklist", str(int(raw_uid))]
        if rk == "set_dark_mode":
            mode = str(rp.get("mode", "auto"))
            if mode not in _VALID_DARK_MODES:
                raise SuperPhreakError(
                    category=ErrorCategory.INVALID_REQUEST,
                    operation="transactions.prepare",
                    message=f"Unsafe dark mode '{mode!r}' in revert action.",
                )
            return ["adb", "-s", device_id, "shell", "cmd", "uimode", "night", mode]
        if rk == "set_nav_overlay":
            ov = str(rp.get("overlay", "com.android.internal.systemui.navbar.gestural"))
            if ov not in _VALID_NAV_OVERLAYS:
                raise SuperPhreakError(
                    category=ErrorCategory.INVALID_REQUEST,
                    operation="transactions.prepare",
                    message=f"Unsafe nav overlay '{ov!r}' in revert action.",
                )
            return ["adb", "-s", device_id, "shell", "cmd", "overlay", "enable", ov]
        if rk == "restore_doze_whitelist":
            if not _ANDROID_PKG_RE.match(action.target):
                raise SuperPhreakError(
                    category=ErrorCategory.INVALID_REQUEST,
                    operation="transactions.prepare",
                    message=f"Unsafe Android package identifier '{action.target!r}' in Doze whitelist revert.",
                )
            return ["adb", "-s", device_id, "shell", "dumpsys", "deviceidle", "whitelist", f"+{action.target}"]
        if rk in {"grant_permission", "revoke_permission"}:
            perm = str(rp.get("permission", action.parameters.get("permission", "")))
            if not _ANDROID_PKG_RE.match(action.target) or not _PERM_RE.match(perm):
                raise SuperPhreakError(
                    category=ErrorCategory.INVALID_REQUEST,
                    operation="transactions.prepare",
                    message=f"Unsafe permission revert parameters for '{action.target!r}' / '{perm!r}'.",
                )
            sub = "grant" if rk == "grant_permission" else "revoke"
            return ["adb", "-s", device_id, "shell", "pm", sub, action.target, perm]

    if action.os == DeviceOS.IOS:
        if rk == "remove_ios_profile":
            pid = str(rp.get("profile_id", action.target))
            if not _IOS_PROFILE_ID_RE.match(pid) or ".." in pid:
                raise SuperPhreakError(
                    category=ErrorCategory.INVALID_REQUEST,
                    operation="transactions.prepare",
                    message=f"Unsafe iOS profile identifier '{pid!r}' in revert action.",
                )
            return ["pymobiledevice3", "profile", "remove", "--udid", device_id, pid]

    if action.os == DeviceOS.IOS_JB:
        id_file = rp.get("identity_file")
        prefix = str(rp.get("prefix", "/var/jb"))
        if ".." in prefix or not _JB_SAFE_PREFIX_RE.match(prefix):
            raise SuperPhreakError(
                category=ErrorCategory.PATH_SAFETY_VIOLATION,
                operation="transactions.prepare",
                message=f"Unsafe jailbreak prefix '{prefix!r}' in revert action.",
            )
        path_env = (
            f"{prefix}/usr/bin:{prefix}/bin:{prefix}/usr/sbin:/usr/bin:/bin:/usr/sbin:/sbin"
            if prefix
            else "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
        )
        p_export = f"PATH={posix_sh_quote(path_env)}"
        if rk == "jb_toggle_tweak":
            base = action.target
            dylib_dir = str(rp.get("dylib_dir", "/var/jb/Library/MobileSubstrate/DynamicLibraries"))
            en = bool(rp.get("enabled", True))
            if (
                not _JB_TWEAK_RE.match(base)
                or ".." in base
                or ".." in dylib_dir
                or not _JB_SAFE_DYLIB_DIR_RE.match(dylib_dir)
            ):
                raise SuperPhreakError(
                    category=ErrorCategory.INVALID_REQUEST,
                    operation="transactions.prepare",
                    message=f"Unsafe jailbreak tweak revert target '{base!r}' / '{dylib_dir!r}'.",
                )
            src = f"{dylib_dir}/{base}.dylib.disabled" if en else f"{dylib_dir}/{base}.dylib"
            dst = f"{dylib_dir}/{base}.dylib" if en else f"{dylib_dir}/{base}.dylib.disabled"
            return build_ssh_argv(device_id, f"{p_export} mv -f {posix_sh_quote(src)} {posix_sh_quote(dst)}", identity_file=id_file)
        if rk == "jb_toggle_daemon":
            label = action.target
            en = bool(rp.get("enabled", True))
            if not _JB_DAEMON_RE.match(label) or ".." in label:
                raise SuperPhreakError(
                    category=ErrorCategory.INVALID_REQUEST,
                    operation="transactions.prepare",
                    message=f"Unsafe jailbreak daemon revert '{label!r}'.",
                )
            sub = "enable" if en else "disable"
            return build_ssh_argv(
                device_id,
                f"{p_export} launchctl {sub} {posix_sh_quote(f'system/{label}')}",
                identity_file=id_file,
            )
        if rk == "jb_install_dpkg":
            pkg = action.target
            if not _JB_DPKG_RE.match(pkg) or ".." in pkg:
                raise SuperPhreakError(
                    category=ErrorCategory.INVALID_REQUEST,
                    operation="transactions.prepare",
                    message=f"Unsafe jailbreak dpkg revert '{pkg!r}'.",
                )
            return build_ssh_argv(
                device_id,
                f"DEBIAN_FRONTEND=noninteractive {p_export} apt-get install -y {posix_sh_quote(pkg)}",
                identity_file=id_file,
            )
        if rk == "jb_restore_hosts":
            hpath = str(rp.get("hosts_path", "/etc/hosts"))
            if ".." in hpath or not _JB_SAFE_HOSTS_RE.match(hpath):
                raise SuperPhreakError(
                    category=ErrorCategory.PATH_SAFETY_VIOLATION,
                    operation="transactions.prepare",
                    message=f"Unsafe hosts path '{hpath!r}' in revert action.",
                )
            q = posix_sh_quote(hpath)
            qt = posix_sh_quote(hpath + ".superphreak.undo")
            cmd = f"{p_export} sed '/^# >>> SUPERPHREAK BLOCKLIST START$/,/^# <<< SUPERPHREAK BLOCKLIST END$/d' {q} > {qt} && {p_export} chmod 644 {qt} && {p_export} mv -f {qt} {q}"
            return build_ssh_argv(device_id, cmd, identity_file=id_file)
        if rk == "jb_restore_choicy":
            q_dst = posix_sh_quote("/var/mobile/Library/Preferences/com.opa334.choicyprefs.plist")
            existed_before = bool(rp.get("existed_before", True))
            if not existed_before:
                return build_ssh_argv(device_id, f"{p_export} rm -f {q_dst}", identity_file=id_file)
            bak = str(rp.get("backup_path", "/var/mobile/Library/Preferences/com.opa334.choicyprefs.plist.superphreak.bak"))
            if ".." in bak or not _JB_SAFE_CHOICY_BAK_RE.match(bak):
                raise SuperPhreakError(
                    category=ErrorCategory.PATH_SAFETY_VIOLATION,
                    operation="transactions.prepare",
                    message=f"Unsafe Choicy backup path '{bak!r}' in revert action.",
                )
            q_src = posix_sh_quote(bak)
            return build_ssh_argv(
                device_id,
                f"if [ -f {q_src} ]; then {p_export} mv -f {q_src} {q_dst}; else exit 1; fi",
                identity_file=id_file,
            )

    return None


def prepare_transaction_artifacts(
    *,
    tx_id: str,
    device_id: str,
    os_kind: DeviceOS,
    actions: list[PlannedAction],
    transactions_root: Path,
    prior_settings: dict[str, str | None] | None = None,
    prior_appops: dict[str, str | None] | None = None,
) -> dict[str, Any]:
    """Write transaction.json + standalone resilient undo.sh + undo.ps1 (UTF-8 BOM) BEFORE touching any phone state."""
    clean_tx_id = _validate_tx_id(tx_id)
    clean_device_id = _validate_device_id(device_id, os_kind)

    tx_dir = transactions_root / clean_tx_id
    tx_dir.mkdir(parents=True, exist_ok=True)
    created_at = datetime.now(timezone.utc).isoformat(timespec="seconds")

    revert_commands: list[list[str]] = []
    for act in reversed(actions):
        argv = _revert_argv_for_action(
            act, clean_device_id, prior_settings=prior_settings, prior_appops=prior_appops
        )
        if argv:
            revert_commands.append(argv)

    sh_lines = [
        "#!/usr/bin/env bash",
        "# SuperPhreak Standalone Zero-Dependency Undo Script",
        f"# Transaction: {clean_tx_id}",
        f"# Device: {clean_device_id} ({os_kind.value})",
        f"# Generated: {created_at}",
        "set -u",
        "FAILURES=0",
        "",
    ]
    ps_lines = [
        "# SuperPhreak Standalone Zero-Dependency Undo Script (PowerShell)",
        f"# Transaction: {clean_tx_id}",
        f"# Device: {clean_device_id} ({os_kind.value})",
        f"# Generated: {created_at}",
        "$Failures = 0",
        "",
    ]
    if not revert_commands:
        sh_lines.append("echo 'No automated revert commands recorded for this transaction.'")
        ps_lines.append("Write-Output 'No automated revert commands recorded for this transaction.'")
    else:
        for cmd in revert_commands:
            sh_cmd = " ".join(shlex.quote(tok) for tok in cmd)
            sh_lines.append(f"{sh_cmd} || {{ echo 'WARN: revert step failed'; FAILURES=$((FAILURES+1)); }}")
            ps_cmd = "& " + " ".join(_ps_quote(tok) for tok in cmd)
            ps_lines.append(f"{ps_cmd}; if ($LASTEXITCODE -ne 0) {{ Write-Warning 'Revert step failed'; $Failures++ }}")
        sh_lines.append("")
        sh_lines.append('if [ "$FAILURES" -gt 0 ]; then exit 1; fi')
        ps_lines.append("")
        ps_lines.append("if ($Failures -gt 0) { exit 1 }")

    sh_bytes = ("\n".join(sh_lines) + "\n").encode("utf-8")
    # UTF-8 BOM ensures Windows PowerShell 5.1 and PowerShell 7 decode non-ASCII values consistently.
    ps_bytes = ("\n".join(ps_lines) + "\n").encode("utf-8-sig")
    sh_path = tx_dir / "undo.sh"
    ps_path = tx_dir / "undo.ps1"
    sh_path.write_bytes(sh_bytes)
    ps_path.write_bytes(ps_bytes)

    manifest = {
        "schema": "superphreak.transaction/v1",
        "tx_id": clean_tx_id,
        "device_id": clean_device_id,
        "os": os_kind.value,
        "created_at": created_at,
        "actions": [a.to_dict() for a in actions],
        "prior_settings": prior_settings or {},
        "prior_appops": prior_appops or {},
        "revert_commands": revert_commands,
        "undo_scripts": {
            "sh": {"path": str(sh_path), "sha256": compute_sha256_bytes(sh_bytes)},
            "ps1": {"path": str(ps_path), "sha256": compute_sha256_bytes(ps_bytes)},
        },
    }
    tx_json_bytes = (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    tx_json_path = tx_dir / "transaction.json"
    tx_json_path.write_bytes(tx_json_bytes)

    return {
        "tx_id": clean_tx_id,
        "tx_dir": str(tx_dir),
        "transaction_json": str(tx_json_path),
        "undo_sh": str(sh_path),
        "undo_ps1": str(ps_path),
        "revert_command_count": len(revert_commands),
        "manifest": manifest,
    }
