"""Deep Android Execution Muscle: multi-OEM debloat, Spyware Cage, real CCleaner, UI/UX switchboard, and app maintenance."""

from __future__ import annotations

import json
import re
import shutil
import time
import uuid
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from superphreak.domain.brick_guard import (
    ALL_KNOWN_LAUNCHERS,
    CAPABILITY_DEPENDENCY_GRAPH,
    HARD_PROTECTED_PACKAGES,
    evaluate_actions,
)
from superphreak.domain.errors import ErrorCategory, SuperPhreakError
from superphreak.domain.evidence import (
    ClaimBasis,
    CoverageStatus,
    EvidenceRecord,
    compute_sha256_bytes,
    make_evidence,
)
from superphreak.domain.models import DeviceOS, PlannedAction
from superphreak.ledger.store import EvidenceLedger
from superphreak.ledger.transactions import prepare_transaction_artifacts
from superphreak.parsers.apk_static import inspect_apk_static
from superphreak.parsers.feeds import FeedRegistry, default_feed_registry
from superphreak.parsers.ios_sms import (
    is_otp_message,
    mask_address,
    render_sms_export,
    summarize_messages,
)
from superphreak.parsers.photo_exif import inspect_jpeg_exif, strip_jpeg_metadata
from superphreak.providers.adb_provider import (
    AdbProvider,
    _validate_inspect_pkg,
    _validate_pkg,
    android_shell_quote,
    validate_android_serial,
)

# Safe status-bar icon blacklist tokens recognized by Android SystemUI.
STATUS_BAR_ICONS: tuple[str, ...] = (
    "volume",
    "bluetooth",
    "alarm_clock",
    "nfc",
    "wifi",
    "ethernet",
    "hotspot",
    "cast",
    "managed_profile",
    "rotate",
    "headset",
    "zen",
    "location",
    "data_saver",
    "volte",
    "vowifi",
)

ANDROID_ROLE_MAP: dict[str, str] = {
    "browser": "android.app.role.BROWSER",
    "home": "android.app.role.HOME",
    "sms": "android.app.role.SMS",
    "dialer": "android.app.role.DIALER",
    "assistant": "android.app.role.ASSISTANT",
}

PRIVATE_DNS_HOSTS: dict[str, str] = {
    "quad9": "dns.quad9.net",
    "mullvad": "adblock.dns.mullvad.net",
    "mullvad-base": "base.dns.mullvad.net",
    "adguard": "dns.adguard-dns.com",
    "cloudflare": "security.cloudflare-dns.com",
}

_CAGE_BALANCED_OPS: list[str] = [
    "RUN_ANY_IN_BACKGROUND",
    "RUN_IN_BACKGROUND",
    "WAKE_LOCK",
    "READ_CLIPBOARD",
    "ACCESS_BACKGROUND_LOCATION",
]

_CAGE_STRICT_EXTRA_OPS: list[str] = [
    "POST_NOTIFICATION",
    "SYSTEM_ALERT_WINDOW",
    "GET_USAGE_STATS",
    "START_FOREGROUND",
]

# Real-world sensitive Android sensors & spy-surface permissions audited on the "Spy Sensors" lens.
SENSITIVE_SENSOR_SPECS: tuple[dict[str, Any], ...] = (
    {"id": "camera", "label": "Camera", "permission": "android.permission.CAMERA", "revocable": True, "mode": "pm_revoke", "tone": "crimson", "why": "Can capture photos and video through your phone's cameras."},
    {"id": "microphone", "label": "Microphone", "permission": "android.permission.RECORD_AUDIO", "revocable": True, "mode": "pm_revoke", "tone": "crimson", "why": "Can record room audio and voice through your microphone."},
    {"id": "bg_location", "label": "Always-On GPS", "permission": "android.permission.ACCESS_BACKGROUND_LOCATION", "revocable": True, "mode": "pm_revoke", "tone": "crimson", "why": "Can track your physical movements even when the app is closed."},
    {"id": "location", "label": "Precise Location", "permission": "android.permission.ACCESS_FINE_LOCATION", "revocable": True, "mode": "pm_revoke", "tone": "amber", "why": "Can read your exact GPS coordinates while active."},
    {"id": "sms", "label": "Read SMS / 2FA", "permission": "android.permission.READ_SMS", "revocable": True, "mode": "pm_revoke", "tone": "crimson", "why": "Can read incoming text messages including bank 2FA login codes."},
    {"id": "contacts", "label": "Contacts Book", "permission": "android.permission.READ_CONTACTS", "revocable": True, "mode": "pm_revoke", "tone": "amber", "why": "Can harvest names, phone numbers, and emails from your address book."},
    {"id": "call_log", "label": "Call History", "permission": "android.permission.READ_CALL_LOG", "revocable": True, "mode": "pm_revoke", "tone": "amber", "why": "Can inspect who you called, when, and for how long."},
    {"id": "overlay", "label": "Draw Over Screen", "permission": "android.permission.SYSTEM_ALERT_WINDOW", "revocable": True, "mode": "appop_deny", "tone": "crimson", "why": "Can float invisible or fake windows on top of other apps."},
    {"id": "accessibility", "label": "Screen Reader", "permission": "android.permission.BIND_ACCESSIBILITY_SERVICE", "revocable": False, "mode": "settings_guide", "tone": "crimson", "why": "Active Accessibility service can read screen contents and tap buttons."},
)
_SENSOR_BY_PERM: dict[str, dict[str, Any]] = {s["permission"]: s for s in SENSITIVE_SENSOR_SPECS}

_SAFE_CLEAN_CORPSE_RE = re.compile(
    r"^/sdcard/Android/(data|obb|media)/[A-Za-z0-9_]+(\.[A-Za-z0-9_]+)+\Z"
)
_SAFE_CLEAN_APK_RE = re.compile(
    r"^/sdcard/Download/[A-Za-z0-9._ ()-]+\.(apk|apks|xapk)\Z", re.IGNORECASE
)
_DNS_HOST_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+\Z"
)
_NAV_OVERLAYS: dict[str, str] = {
    "gestural": "com.android.internal.systemui.navbar.gestural",
    "threebutton": "com.android.internal.systemui.navbar.threebutton",
}

UI_TWEAK_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "animation_scale",
        "density_dpi",
        "font_scale",
        "refresh_rate_hz",
        "dark_mode",
        "grayscale",
        "night_light",
        "screen_timeout_sec",
        "haptics",
        "touch_sounds",
        "show_clock_seconds",
        "show_battery_percent",
        "hide_status_icons",
        "nav_mode",
        "lockscreen_private_notifications",
        "private_dns",
    }
)


_UI_BOOL_KEYS: frozenset[str] = frozenset(
    {
        "grayscale",
        "night_light",
        "haptics",
        "touch_sounds",
        "show_clock_seconds",
        "show_battery_percent",
        "lockscreen_private_notifications",
    }
)
_UI_INT_KEYS: frozenset[str] = frozenset({"refresh_rate_hz", "screen_timeout_sec"})
_UI_FLOAT_KEYS: frozenset[str] = frozenset({"animation_scale", "font_scale"})
_UI_STR_KEYS: frozenset[str] = frozenset({"dark_mode", "nav_mode", "private_dns"})


def _validate_ui_tweak_types(kwargs: dict[str, Any], operation: str) -> None:
    """Strictly validate UI tweak parameter types BEFORE touching ADB or building actions."""
    for key in _UI_BOOL_KEYS:
        val = kwargs.get(key)
        if val is not None and not isinstance(val, bool):
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation=operation,
                message=f"'{key}' must be a boolean (true/false), not {type(val).__name__}.",
            )
    for key in _UI_INT_KEYS:
        val = kwargs.get(key)
        if val is not None and (isinstance(val, bool) or not isinstance(val, int)):
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation=operation,
                message=f"'{key}' must be an integer, not {type(val).__name__}.",
            )
    for key in _UI_FLOAT_KEYS:
        val = kwargs.get(key)
        if val is not None and (isinstance(val, bool) or not isinstance(val, (int, float))):
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation=operation,
                message=f"'{key}' must be numeric, not {type(val).__name__}.",
            )
    for key in _UI_STR_KEYS:
        val = kwargs.get(key)
        if val is not None and (not isinstance(val, str) or "\x00" in val):
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation=operation,
                message=f"'{key}' must be a string, not {type(val).__name__}.",
            )
    if "density_dpi" in kwargs and kwargs["density_dpi"] is not None:
        dv = kwargs["density_dpi"]
        valid_int = isinstance(dv, int) and not isinstance(dv, bool)
        valid_str = isinstance(dv, str) and (dv.strip() == "reset" or dv.strip().isdigit())
        if not (valid_int or valid_str):
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation=operation,
                message="density_dpi must be 'reset' or an integer 160..720.",
            )
    if "hide_status_icons" in kwargs and kwargs["hide_status_icons"] is not None:
        icons = kwargs["hide_status_icons"]
        if not isinstance(icons, list) or not all(isinstance(ic, str) for ic in icons):
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation=operation,
                message="hide_status_icons must be a list of strings.",
            )


def extract_ui_tweak_kwargs(payload: dict[str, Any], operation: str) -> dict[str, Any]:
    """Allowlist and type-check UI switchboard kwargs so unknown keys or bad types raise clean INVALID_REQUEST."""
    unknown = sorted(set(payload.keys()) - UI_TWEAK_ALLOWED_KEYS)
    if unknown:
        raise SuperPhreakError(
            category=ErrorCategory.INVALID_REQUEST,
            operation=operation,
            message=f"Unsupported UI tweak parameter(s): {', '.join(unknown)}.",
        )
    filtered = {k: v for k, v in payload.items() if k in UI_TWEAK_ALLOWED_KEYS}
    _validate_ui_tweak_types(filtered, operation)
    return filtered


COMMON_ANDROID_GLITCHES: dict[str, dict[str, str]] = {
    "stuck_downloads": {
        "title": "Unstick Frozen Downloads",
        "plain_summary": "Resets Android's Download Manager and Play Store queue and trims OS caches without touching your accounts or already-downloaded files.",
    },
    "play_store_pending": {
        "title": "Fix Play Store 'Pending...' Loop",
        "plain_summary": "Restarts Play Store and Google Services download workers and clears stuck install staging cache.",
    },
    "notification_storm": {
        "title": "Stop a Runaway Notification Flood",
        "plain_summary": "Finds third-party apps currently spamming 3+ live notifications and force-stops them cleanly.",
    },
    "private_dns_rescue": {
        "title": "Rescue Broken Wi-Fi / Private DNS",
        "plain_summary": "Switches a broken custom Private DNS hostname back to Automatic (opportunistic) with full Undo custody so Wi-Fi loads pages again.",
    },
    "media_rescan": {
        "title": "Fix Missing Gallery Photos / Downloads",
        "plain_summary": "Pokes Android's media indexer on Camera and Downloads so new photos and saved files actually show up in Gallery.",
    },
}

_INSTALLER_BUCKETS: dict[str, str] = {
    "com.android.vending": "google_play",
    "com.sec.android.app.samsungapps": "galaxy_store",
    "org.fdroid.fdroid": "fdroid_foss",
    "com.looker.droidify": "fdroid_foss",
    "dev.imranr.obtainium": "obtainium",
    "com.android.chrome": "chrome_webapk",
    "com.amazon.venezia": "amazon_appstore",
}


def _safe_serial_dir_segment(serial: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", serial)


_DEFAULT_ANDROID_CAPABILITIES: tuple[str, ...] = (
    "banking_play_integrity",
    "google_play_store",
    "rcs_messaging",
    "biometrics_passkeys",
    "find_my_device",
)

_SAFE_MEDIA_DELETE_RE = re.compile(
    r"^/sdcard/(?:DCIM|Download|Movies|Pictures|Documents|Music|Recordings|Podcasts|Audiobooks)/[^\x00\r\n]+?\Z"
)
_IMG_ROW_RE = re.compile(
    r"^Row:\s+\d+\s+_id=([^,]*),\s+_display_name=(.*?),\s+_size=([^,]*),\s+bucket_display_name=(.*?),\s+date_modified=([^,]*),\s+relative_path=(.*?),\s+mime_type=(.*)$"
)
_VID_ROW_RE = re.compile(
    r"^Row:\s+\d+\s+_id=([^,]*),\s+_display_name=(.*?),\s+_size=([^,]*),\s+bucket_display_name=(.*?),\s+date_modified=([^,]*),\s+relative_path=(.*?),\s+duration=([^,]*),\s+mime_type=(.*)$"
)
_SMS_ROW_RE = re.compile(
    r"^_id=([^,]*),\s+thread_id=([^,]*),\s+address=(.*?),\s+date=([^,]*),\s+type=([^,]*),\s+read=([^,]*),\s+body=(.*)$",
    re.DOTALL,
)
_MMS_ROW_RE = re.compile(
    r"^Row:\s+\d+\s+_id=([^,]*),\s+thread_id=([^,]*),\s+date=([^,]*),\s+m_size=(.*)$"
)
_SHA256_LINE_RE = re.compile(r"^([0-9a-fA-F]{64})\s+\*?(/sdcard/.*)$")


def _validate_sdcard_media_path(path: str, operation: str) -> str:
    """Fail-closed validation for allowlisted /sdcard user media paths (no traversal, no control bytes)."""
    p = str(path or "").strip()
    if (
        not p
        or p.endswith("/")
        or any(ch in p for ch in ("\x00", "\r", "\n"))
        or ".." in p.split("/")
        or not _SAFE_MEDIA_DELETE_RE.match(p)
    ):
        raise SuperPhreakError(
            category=ErrorCategory.PATH_SAFETY_VIOLATION,
            operation=operation,
            message=f"Refusing media path outside allowlisted /sdcard user media folders: '{p!r}'.",
        )
    return p


def _epoch_sec_to_month(epoch_s: int) -> str:
    if epoch_s <= 0:
        return "undated"
    try:
        return datetime.fromtimestamp(epoch_s, tz=timezone.utc).strftime("%Y-%m")
    except (OSError, OverflowError, ValueError):
        return "undated"


def _epoch_ms_to_iso(epoch_ms: int) -> str | None:
    if epoch_ms <= 0:
        return None
    try:
        return datetime.fromtimestamp(epoch_ms / 1000.0, tz=timezone.utc).strftime("%Y-%m-%d %H:%M")
    except (OSError, OverflowError, ValueError):
        return None


class AndroidMuscle:
    """Real deterministic Android mutation and deep-inspection engine over fixed-vector ADB."""

    def __init__(
        self,
        *,
        adb: AdbProvider | None = None,
        ledger: EvidenceLedger | None = None,
        feeds: FeedRegistry | None = None,
    ) -> None:
        self.adb = adb or AdbProvider()
        self.ledger = ledger or EvidenceLedger()
        self.feeds = feeds or default_feed_registry(self.ledger.feeds_dir)

    def _get_live_pkg_sets(self, serial: str) -> tuple[set[str], set[str], list[Any]]:
        pkgs = self.adb.list_packages(serial, scope="all", feeds=self.feeds)
        installed = {p.package_id for p in pkgs}
        enabled = {p.package_id for p in pkgs if p.enabled is True}
        return installed, enabled, pkgs

    def _extract_uid(self, serial: str, package_id: str) -> int | None:
        pkg = _validate_pkg(package_id, "android.extract_uid")
        out = self.adb._run_device(serial, ["shell", "dumpsys", "package", pkg], operation="android.extract_uid")
        m = re.search(r"\b(?:userId|appId)=(\d+)\b", out)
        return int(m.group(1)) if m else None

    # =========================================================================
    # 1. MULTI-OEM BLOATWARE RIPPER & APP FREEZER (pm suspend / disable / user0)
    # =========================================================================

    def debloat_batch(
        self,
        serial: str,
        *,
        tier: str = "recommended",
        oem: str | None = None,
        packages: list[str] | None = None,
        mode: str = "uninstall_user0",
        declared_capabilities: list[str] | None = None,
        skip_blocked: bool = False,
        dry_run: bool = True,
        progress_cb: Callable[[int, int, str, str], None] | None = None,
    ) -> EvidenceRecord:
        """Scan live phone bloat across OEMs/UAD-NG, pass Brick Guard, write Undo scripts, and rip safely."""
        clean_serial = validate_android_serial(serial, "android.debloat_batch")
        if mode not in {"uninstall_user0", "disable"}:
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="android.debloat_batch",
                message="mode must be 'uninstall_user0' or 'disable'.",
            )
        if tier not in {"recommended", "advanced"}:
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="android.debloat_batch",
                message="tier must be 'recommended' or 'advanced'.",
            )
        if oem is not None and not isinstance(oem, str):
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="android.debloat_batch",
                message="oem filter must be a string.",
            )
        if packages is not None and not isinstance(packages, list):
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="android.debloat_batch",
                message="packages must be a list of package IDs.",
            )
        allowed_tiers = {"safe", "recommended"} if tier == "recommended" else {"safe", "recommended", "advanced"}
        installed, enabled, pkgs = self._get_live_pkg_sets(clean_serial)

        targets: list[tuple[str, str]] = []
        if packages:
            for p in packages:
                clean_p = _validate_pkg(str(p), "android.debloat_batch")
                if clean_p in installed:
                    meta = self.feeds.classify_bloat(clean_p) or {}
                    targets.append((clean_p, meta.get("notes", "Explicitly selected by user")))
        else:
            for rec in pkgs:
                if rec.enabled is False:
                    continue
                meta = self.feeds.classify_bloat(rec.package_id)
                if not meta:
                    continue
                if meta.get("tier") not in allowed_tiers:
                    continue
                if oem and meta.get("oem") and meta.get("oem") != oem.lower():
                    continue
                targets.append((rec.package_id, meta.get("notes", "Classified bloatware")))

        kind = "uninstall_user0" if mode == "uninstall_user0" else "disable_package"
        rev_kind = "install_existing" if mode == "uninstall_user0" else "enable_package"
        actions = [
            PlannedAction(
                action_id=f"debloat#{i}",
                os=DeviceOS.ANDROID,
                kind=kind,
                target=pkg,
                parameters={"user": 0},
                revert_kind=rev_kind,
                revert_parameters={"user": 0},
                risk_tier=tier,
                reason=note,
                mutates_target=True,
            )
            for i, (pkg, note) in enumerate(targets, start=1)
        ]

        verdict = evaluate_actions(
            actions,
            declared_capabilities=declared_capabilities,
            installed_packages=installed,
            enabled_packages=enabled,
        )

        if dry_run:
            rec = make_evidence(
                operation="android_debloat_batch",
                subject={"kind": "android_device", "serial": clean_serial},
                normalized_result={
                    "serial": clean_serial,
                    "dry_run": True,
                    "mode": mode,
                    "tier": tier,
                    "oem_filter": oem,
                    "candidate_count": len(targets),
                    "brick_guard": verdict.to_dict(),
                },
                provider="superphreak-android-muscle",
                claim_basis=ClaimBasis.DERIVED,
                coverage=CoverageStatus.COMPLETE,
                mutates_target=False,
            )
            self.ledger.save_evidence(rec)
            return rec

        if packages and not verdict.passed and not skip_blocked:
            raise SuperPhreakError(
                category=ErrorCategory.BRICK_GUARD_BLOCKED,
                operation="android.debloat_batch",
                message=(
                    f"Brick Guard blocked {len(verdict.blocked_actions)} explicitly requested package(s): "
                    f"{verdict.findings[0].message}"
                ),
                details={"brick_guard": verdict.to_dict()},
            )

        if not verdict.safe_actions:
            rec = make_evidence(
                operation="android_debloat_batch",
                subject={"kind": "android_device", "serial": clean_serial},
                normalized_result={
                    "serial": clean_serial,
                    "dry_run": False,
                    "tx_id": None,
                    "status": "no_safe_targets",
                    "applied_count": 0,
                    "failed_count": 0,
                    "blocked_by_brick_guard": len(verdict.blocked_actions),
                    "undo_artifacts": None,
                    "results": [],
                },
                provider="superphreak-android-muscle",
                claim_basis=ClaimBasis.OBSERVED,
                coverage=CoverageStatus.COMPLETE,
                mutates_target=False,
            )
            self.ledger.save_evidence(rec)
            return rec

        tx_id = f"tx-{uuid.uuid4().hex[:12]}"
        tx_art = prepare_transaction_artifacts(
            tx_id=tx_id,
            device_id=clean_serial,
            os_kind=DeviceOS.ANDROID,
            actions=verdict.safe_actions,
            transactions_root=self.ledger.transactions_dir,
        )

        results: list[dict[str, Any]] = []
        executed: list[PlannedAction] = []
        failed = 0
        unverified_count = 0
        total_safe = len(verdict.safe_actions)
        for idx, act in enumerate(verdict.safe_actions, start=1):
            if progress_cb is not None:
                progress_cb(idx - 1, total_safe, act.target, "running")
            try:
                res = (
                    self.adb.uninstall_user0(clean_serial, act.target)
                    if mode == "uninstall_user0"
                    else self.adb.disable_package(clean_serial, act.target)
                )
                ok = bool(res.get("verified"))
                if not ok:
                    unverified_count += 1
                st_label = "applied" if ok else "unverified"
                results.append({"action_id": act.action_id, "target": act.target, "status": st_label, "result": res})
                executed.append(act)
                if progress_cb is not None:
                    progress_cb(idx, total_safe, act.target, st_label)
            except SuperPhreakError as exc:
                failed += 1
                results.append({"action_id": act.action_id, "target": act.target, "status": "failed", "error": exc.message})
                if progress_cb is not None:
                    progress_cb(idx, total_safe, act.target, "failed")

        if failed > 0:
            tx_art = prepare_transaction_artifacts(
                tx_id=tx_id,
                device_id=clean_serial,
                os_kind=DeviceOS.ANDROID,
                actions=executed,
                transactions_root=self.ledger.transactions_dir,
            )

        if failed == 0 and unverified_count == 0:
            status = "completed"
        elif executed:
            status = "partial_failure"
        else:
            status = "failed"
        self.ledger.save_transaction(
            tx_id=tx_id,
            device_id=clean_serial,
            os_name="android",
            status=status,
            undo_dir=Path(tx_art["tx_dir"]),
            plan=tx_art["manifest"],
            results=results,
        )
        rec = make_evidence(
            operation="android_debloat_batch",
            subject={"kind": "android_device", "serial": clean_serial, "tx_id": tx_id},
            normalized_result={
                "serial": clean_serial,
                "dry_run": False,
                "tx_id": tx_id,
                "status": status,
                "applied_count": sum(1 for r in results if r["status"] == "applied"),
                "unverified_count": unverified_count,
                "failed_count": failed,
                "blocked_by_brick_guard": len(verdict.blocked_actions),
                "undo_artifacts": {"undo_sh": tx_art["undo_sh"], "undo_ps1": tx_art["undo_ps1"]},
                "results": results,
            },
            provider="superphreak-android-muscle",
            claim_basis=ClaimBasis.OBSERVED,
            coverage=CoverageStatus.COMPLETE if status == "completed" else CoverageStatus.PARTIAL,
            mutates_target=True,
        )
        self.ledger.save_evidence(rec)
        return rec

    def freeze_app(
        self,
        serial: str,
        package_id: str,
        *,
        mode: str = "suspend",
        declared_capabilities: list[str] | None = None,
    ) -> EvidenceRecord:
        """Freeze an app via `pm suspend` (grays out icon cleanly) or `pm disable-user`, guarded by Brick Guard."""
        clean_serial = validate_android_serial(serial, "android.freeze_app")
        pkg = _validate_pkg(package_id, "android.freeze_app")
        installed, enabled, _ = self._get_live_pkg_sets(clean_serial)
        check_act = PlannedAction(
            action_id="freeze#1",
            os=DeviceOS.ANDROID,
            kind="disable_package",
            target=pkg,
            revert_kind="enable_package",
        )
        verdict = evaluate_actions(
            [check_act],
            declared_capabilities=declared_capabilities,
            installed_packages=installed,
            enabled_packages=enabled,
        )
        if not verdict.passed:
            raise SuperPhreakError(
                category=ErrorCategory.BRICK_GUARD_BLOCKED,
                operation="android.freeze_app",
                message=f"Brick Guard blocked freezing '{pkg}': {verdict.findings[0].message}",
                details={"brick_guard": verdict.to_dict()},
            )
        if mode == "suspend":
            out = self.adb.run_shell_argv(
                clean_serial, ["pm", "suspend", "--user", "0", pkg], operation="android.freeze_app", check_cli_error=True
            )
            low = out.lower()
            verified = ("suspended" in low or "true" in low) and "cannot be" not in low and "not suspended" not in low and ": false" not in low
        elif mode == "disable":
            dres = self.adb.disable_package(clean_serial, pkg)
            out = dres["output"]
            verified = bool(dres["verified"])
        else:
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="android.freeze_app",
                message="mode must be 'suspend' or 'disable'.",
            )
        rec = make_evidence(
            operation="android_freeze_app",
            subject={"kind": "android_package", "serial": clean_serial, "package_id": pkg},
            normalized_result={"serial": clean_serial, "package_id": pkg, "mode": mode, "verified": verified, "output": out.strip()},
            provider="superphreak-android-muscle",
            claim_basis=ClaimBasis.OBSERVED,
            coverage=CoverageStatus.COMPLETE if verified else CoverageStatus.PARTIAL,
            mutates_target=True,
        )
        self.ledger.save_evidence(rec)
        return rec

    def unfreeze_app(self, serial: str, package_id: str) -> EvidenceRecord:
        """Unfreeze a previously suspended or disabled app cleanly."""
        clean_serial = validate_android_serial(serial, "android.unfreeze_app")
        pkg = _validate_pkg(package_id, "android.unfreeze_app")
        uns_out = self.adb.run_shell_argv(
            clean_serial, ["pm", "unsuspend", "--user", "0", pkg], operation="android.unfreeze_app", check_cli_error=True
        )
        en_res = self.adb.enable_package(clean_serial, pkg)
        verified = bool(en_res.get("verified"))
        rec = make_evidence(
            operation="android_unfreeze_app",
            subject={"kind": "android_package", "serial": clean_serial, "package_id": pkg},
            normalized_result={
                "serial": clean_serial,
                "package_id": pkg,
                "unsuspend_output": uns_out.strip(),
                "enable_result": en_res,
                "verified": verified,
            },
            provider="superphreak-android-muscle",
            claim_basis=ClaimBasis.OBSERVED,
            coverage=CoverageStatus.COMPLETE if verified else CoverageStatus.PARTIAL,
            mutates_target=True,
        )
        self.ledger.save_evidence(rec)
        return rec

    # =========================================================================
    # 2. LIVE BULK TRACKER HUNTER & 5-LAYER SPYWARE CAGE
    # =========================================================================

    def scan_device_trackers(
        self,
        serial: str,
        *,
        limit: int = 25,
        packages: list[str] | None = None,
        use_cache: bool = True,
        progress_cb: Callable[[int, int, str, bool], None] | None = None,
    ) -> EvidenceRecord:
        """Pull installed third-party APKs over ADB, run pure-Python DEX+AXML scans with version-keyed cache, and rank worst spying apps."""
        clean_serial = validate_android_serial(serial, "android.scan_trackers")
        cache_root = self.ledger.state_dir / "apk_cache" / _safe_serial_dir_segment(clean_serial)
        cache_root.mkdir(parents=True, exist_ok=True)
        cache_file = cache_root / "tracker_cache.json"

        disk_cache: dict[str, dict[str, Any]] = {}
        if use_cache and cache_file.exists():
            try:
                loaded = json.loads(cache_file.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    disk_cache = {k: v for k, v in loaded.items() if isinstance(k, str) and isinstance(v, dict)}
            except (OSError, json.JSONDecodeError):
                disk_cache = {}

        version_codes = self.adb.list_package_version_codes(clean_serial, scope="third_party") if use_cache else {}

        if packages:
            target_pkgs = [_validate_pkg(p, "android.scan_trackers") for p in packages]
            total_third_party = len(target_pkgs)
        else:
            third_party = self.adb.list_packages(clean_serial, scope="third_party", feeds=self.feeds)
            total_third_party = len(third_party)
            target_pkgs = [p.package_id for p in third_party[: max(1, min(300, int(limit)))]]

        leaderboard: list[dict[str, Any]] = []
        scan_errors: list[dict[str, str]] = []
        cached_hits = 0
        cache_dirty = False
        total_targets = len(target_pkgs)

        for idx, pkg in enumerate(target_pkgs, start=1):
            cur_vc = version_codes.get(pkg)
            cached_row = disk_cache.get(pkg) if use_cache else None
            # Reuse cached result strictly when versionCode matches and local metadata is intact.
            if (
                cached_row is not None
                and cur_vc is not None
                and cached_row.get("version_code") == cur_vc
                and isinstance(cached_row.get("trackers"), list)
            ):
                cached_hits += 1
                leaderboard.append({**cached_row, "package_id": pkg, "from_cache": True})
                if progress_cb is not None:
                    progress_cb(idx, total_targets, pkg, True)
                continue

            try:
                pulled = self.adb.pull_package_apks(clean_serial, pkg, cache_root / pkg)
                base_files = [f for f in pulled["files"] if f["local_path"].endswith("base.apk")] or pulled["files"]
                apk_ev = inspect_apk_static(Path(base_files[0]["local_path"]), feeds=self.feeds)
                ar = apk_ev.normalized_result
                # Also inspect declared tracker Receivers/Services from dumpsys package.
                dp_out = self.adb._run_device(clean_serial, ["shell", "dumpsys", "package", pkg], operation="android.scan_trackers")
                tracker_components = sorted(
                    {
                        m.group(0)
                        for m in re.finditer(r"[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+){2,}/[A-Za-z0-9_.$]+", dp_out)
                        if self.feeds.match_dex_class(m.group(0).split("/", 1)[1].lstrip("."))
                    }
                )
                row = {
                    "package_id": pkg,
                    "app_label": ar.get("app_label"),
                    "version_code": cur_vc or ar.get("version_code"),
                    "tracker_count": ar["tracker_count"],
                    "trackers": [t["tracker_name"] for t in ar["trackers"]],
                    "risky_permission_count": len(ar["risky_permissions"]),
                    "risky_permissions": [p["permission"] for p in ar["risky_permissions"]],
                    "tracker_component_count": len(tracker_components),
                    "tracker_components": tracker_components[:15],
                    "security_flags": ar["security_flags"],
                    "apk_sha256": base_files[0]["sha256"],
                    "local_apk_path": base_files[0]["local_path"],
                    "from_cache": False,
                }
                leaderboard.append(row)
                if cur_vc is not None:
                    disk_cache[pkg] = {k: v for k, v in row.items() if k != "from_cache"}
                    cache_dirty = True
                if progress_cb is not None:
                    progress_cb(idx, total_targets, pkg, False)
            except SuperPhreakError as exc:
                scan_errors.append({"package_id": pkg, "error": exc.message})
                if progress_cb is not None:
                    progress_cb(idx, total_targets, pkg, False)

        if cache_dirty:
            try:
                tmp_cache = cache_root / "tracker_cache.json.tmp"
                tmp_cache.write_text(json.dumps(disk_cache, indent=2) + "\n", encoding="utf-8")
                tmp_cache.replace(cache_file)
            except OSError:
                pass

        leaderboard.sort(key=lambda x: (-x["tracker_count"], -x["risky_permission_count"], x["package_id"]))
        remaining_unscanned = max(0, total_third_party - len(target_pkgs))
        rec = make_evidence(
            operation="android_scan_trackers",
            subject={"kind": "android_device", "serial": clean_serial},
            normalized_result={
                "serial": clean_serial,
                "total_third_party_count": total_third_party,
                "scanned_count": len(leaderboard),
                "cached_hits": cached_hits,
                "remaining_unscanned_count": remaining_unscanned,
                "error_count": len(scan_errors),
                "apps_with_trackers": sum(1 for x in leaderboard if x["tracker_count"] > 0),
                "leaderboard": leaderboard,
                "errors": scan_errors,
            },
            provider="superphreak-android-muscle",
            claim_basis=ClaimBasis.OBSERVED,
            coverage=CoverageStatus.COMPLETE if (not scan_errors and remaining_unscanned == 0) else CoverageStatus.PARTIAL,
            mutates_target=False,
        )
        self.ledger.save_evidence(rec)
        return rec

    def audit_runtime_permissions(
        self,
        serial: str,
        *,
        limit: int = 160,
    ) -> EvidenceRecord:
        """Audit granted sensitive runtime sensors (Camera, Mic, GPS, SMS, Contacts, Call Log, Overlay, Accessibility) on third-party apps."""
        clean_serial = validate_android_serial(serial, "android.audit_permissions")
        third_party = {p.package_id for p in self.adb.list_packages(clean_serial, scope="third_party", feeds=self.feeds)}
        app_grants: dict[str, set[str]] = {}
        limitations: list[str] = []

        # Fast single-shot bulk `dumpsys package packages` scan on real handsets.
        bulk_found_headers = False
        try:
            bulk_out = self.adb._run_device(
                clean_serial, ["shell", "dumpsys", "package", "packages"], operation="android.audit_permissions", timeout_s=45.0
            )
            cur_pkg: str | None = None
            for line in bulk_out.splitlines():
                hm = re.match(r"^\s*Package \[([A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+)\]", line)
                if hm:
                    bulk_found_headers = True
                    cand = hm.group(1)
                    cur_pkg = cand if cand in third_party else None
                    continue
                if cur_pkg is None or "granted=true" not in line:
                    continue
                pm = re.search(r"(android\.permission\.[A-Z0-9_]+):\s*granted=true\b", line)
                if pm and pm.group(1) in _SENSOR_BY_PERM:
                    app_grants.setdefault(cur_pkg, set()).add(pm.group(1))
        except SuperPhreakError as exc:
            limitations.append(f"Bulk dumpsys package scan unavailable ({exc.message}); using per-app fallback.")

        if not bulk_found_headers and third_party:
            for pkg in sorted(third_party)[: max(1, min(200, int(limit)))]:
                try:
                    info = self.adb.inspect_package(clean_serial, pkg)
                    for rp in info.get("risky_permissions") or []:
                        if rp.get("state") == "granted" and rp.get("permission") in _SENSOR_BY_PERM:
                            app_grants.setdefault(pkg, set()).add(str(rp["permission"]))
                except SuperPhreakError:
                    continue

        # Also check live enabled Accessibility Services (prime stalkerware/screen-reader surface).
        try:
            acc_val = self.adb.read_setting(clean_serial, "secure", "enabled_accessibility_services")
            if acc_val:
                for entry in acc_val.split(":"):
                    pkg_part = entry.strip().split("/", 1)[0]
                    if pkg_part and pkg_part in third_party:
                        app_grants.setdefault(pkg_part, set()).add("android.permission.BIND_ACCESSIBILITY_SERVICE")
        except SuperPhreakError:
            pass

        sensors: list[dict[str, Any]] = []
        for spec in SENSITIVE_SENSOR_SPECS:
            perm = spec["permission"]
            holders = sorted(pkg for pkg, perms in app_grants.items() if perm in perms)
            sensors.append(
                {
                    "sensor_id": spec["id"],
                    "label": spec["label"],
                    "permission": perm,
                    "revocable": spec["revocable"],
                    "mode": spec["mode"],
                    "tone": spec["tone"],
                    "why": spec["why"],
                    "app_count": len(holders),
                    "apps": holders,
                }
            )

        by_app = sorted(
            (
                {
                    "package_id": pkg,
                    "permission_count": len(perms),
                    "permissions": sorted(perms),
                    "sensor_ids": [_SENSOR_BY_PERM[p]["id"] for p in sorted(perms) if p in _SENSOR_BY_PERM],
                    "sensor_labels": [_SENSOR_BY_PERM[p]["label"] for p in sorted(perms) if p in _SENSOR_BY_PERM],
                }
                for pkg, perms in app_grants.items()
                if perms
            ),
            key=lambda x: (-x["permission_count"], x["package_id"]),
        )

        rec = make_evidence(
            operation="android_audit_runtime_permissions",
            subject={"kind": "android_device", "serial": clean_serial},
            normalized_result={
                "serial": clean_serial,
                "total_third_party_count": len(third_party),
                "apps_with_sensitive_perms": len(by_app),
                "sensors": sensors,
                "by_app": by_app,
            },
            provider="superphreak-android-muscle",
            claim_basis=ClaimBasis.OBSERVED,
            coverage=CoverageStatus.COMPLETE if not limitations else CoverageStatus.PARTIAL,
            mutates_target=False,
            limitations=limitations,
        )
        self.ledger.save_evidence(rec)
        return rec

    def revoke_app_permission(
        self,
        serial: str,
        package_id: str,
        permission: str,
        *,
        declared_capabilities: list[str] | None = None,
    ) -> EvidenceRecord:
        """Reversibly revoke a granted dangerous sensor permission with Brick Guard check and Undo Vault scripts."""
        clean_serial = validate_android_serial(serial, "android.revoke_permission")
        pkg = _validate_pkg(package_id, "android.revoke_permission")
        spec = _SENSOR_BY_PERM.get(permission)
        if not spec or not spec.get("revocable"):
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="android.revoke_permission",
                message=f"Permission '{permission}' cannot be revoked directly over ADB.",
                remediation="For Accessibility Services, disable it manually under Android Settings -> Accessibility.",
            )

        if spec["mode"] == "appop_deny":
            prior_op = self.adb.read_appop(clean_serial, pkg, "SYSTEM_ALERT_WINDOW")
            act = PlannedAction(
                action_id="perm.revoke#1",
                os=DeviceOS.ANDROID,
                kind="set_appop",
                target=pkg,
                parameters={"op": "SYSTEM_ALERT_WINDOW", "mode": "deny"},
                revert_kind="set_appop",
                revert_parameters={"op": "SYSTEM_ALERT_WINDOW", "mode": prior_op or "allow"},
                reason="Revoke Draw Over Other Apps overlay access",
            )
            prior_appops = {f"{pkg}/SYSTEM_ALERT_WINDOW": prior_op}
        else:
            act = PlannedAction(
                action_id="perm.revoke#1",
                os=DeviceOS.ANDROID,
                kind="revoke_permission",
                target=pkg,
                parameters={"permission": permission},
                revert_kind="grant_permission",
                revert_parameters={"permission": permission},
                reason=f"Reversibly revoke {spec['label']} ({permission})",
            )
            prior_appops = None

        verdict = evaluate_actions([act], declared_capabilities=declared_capabilities)
        if not verdict.passed:
            raise SuperPhreakError(
                category=ErrorCategory.BRICK_GUARD_BLOCKED,
                operation="android.revoke_permission",
                message=f"Brick Guard refused revoking '{permission}' on '{pkg}': {verdict.findings[0].message}",
                details={"brick_guard": verdict.to_dict()},
            )

        tx_id = f"tx-{uuid.uuid4().hex[:12]}"
        tx_art = prepare_transaction_artifacts(
            tx_id=tx_id,
            device_id=clean_serial,
            os_kind=DeviceOS.ANDROID,
            actions=[act],
            transactions_root=self.ledger.transactions_dir,
            prior_appops=prior_appops,
        )

        try:
            if spec["mode"] == "appop_deny":
                res = self.adb.set_appop(clean_serial, pkg, "SYSTEM_ALERT_WINDOW", "deny")
            else:
                res = self.adb.revoke_permission(clean_serial, pkg, permission)
        except SuperPhreakError:
            shutil.rmtree(Path(tx_art["tx_dir"]), ignore_errors=True)
            raise
        verified = bool(res.get("verified"))
        status = "completed" if verified else "partial_failure"
        tx_results = [{"action_id": act.action_id, "status": "applied" if verified else "unverified", "target": pkg, "result": res}]
        self.ledger.save_transaction(
            tx_id=tx_id,
            device_id=clean_serial,
            os_name="android",
            status=status,
            undo_dir=Path(tx_art["tx_dir"]),
            plan=tx_art["manifest"],
            results=tx_results,
        )
        rec = make_evidence(
            operation="android_revoke_permission",
            subject={"kind": "android_package", "serial": clean_serial, "package_id": pkg, "tx_id": tx_id},
            normalized_result={
                "serial": clean_serial,
                "package_id": pkg,
                "permission": permission,
                "sensor_label": spec["label"],
                "tx_id": tx_id,
                "status": status,
                "verified": verified,
                "result": res,
                "undo_artifacts": {"undo_sh": tx_art["undo_sh"], "undo_ps1": tx_art["undo_ps1"]},
            },
            provider="superphreak-android-muscle",
            claim_basis=ClaimBasis.OBSERVED,
            coverage=CoverageStatus.COMPLETE if verified else CoverageStatus.PARTIAL,
            mutates_target=True,
        )
        self.ledger.save_evidence(rec)
        return rec

    def uninstall_third_party_app(
        self,
        serial: str,
        package_id: str,
        *,
        declared_capabilities: list[str] | None = None,
    ) -> EvidenceRecord:
        """Safely uninstall a user-installed third-party Android app (refusing system/protected apps)."""
        clean_serial = validate_android_serial(serial, "android.uninstall_third_party")
        pkg = _validate_pkg(package_id, "android.uninstall_third_party")
        third_party = {p.package_id for p in self.adb.list_packages(clean_serial, scope="third_party", feeds=self.feeds)}
        if pkg not in third_party:
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="android.uninstall_third_party",
                message=f"'{pkg}' is not an installed third-party user app. Use reversible debloat for pre-installed OEM apps.",
            )
        act = PlannedAction(
            action_id="app.uninstall#1",
            os=DeviceOS.ANDROID,
            kind="uninstall_user_app",
            target=pkg,
            parameters={"user": 0},
            revert_kind=None,
            revert_parameters={},
            reason="User-confirmed uninstall of third-party app",
        )
        installed_set: set[str] | None = None
        enabled_set: set[str] | None = None
        try:
            installed_set, enabled_set, _ = self._get_live_pkg_sets(clean_serial)
        except SuperPhreakError:
            pass
        verdict = evaluate_actions(
            [act],
            declared_capabilities=declared_capabilities,
            installed_packages=installed_set,
            enabled_packages=enabled_set,
        )
        if not verdict.passed:
            raise SuperPhreakError(
                category=ErrorCategory.BRICK_GUARD_BLOCKED,
                operation="android.uninstall_third_party",
                message=f"Brick Guard refused uninstalling '{pkg}': {verdict.findings[0].message}",
                details={"brick_guard": verdict.to_dict()},
            )
        res = self.adb.uninstall_user_app(clean_serial, pkg)
        verified = bool(res.get("verified"))
        rec = make_evidence(
            operation="android_uninstall_third_party",
            subject={"kind": "android_package", "serial": clean_serial, "package_id": pkg},
            normalized_result={
                "serial": clean_serial,
                "package_id": pkg,
                "status": "completed" if verified else "failed",
                "verified": verified,
                "result": res,
            },
            provider="superphreak-android-muscle",
            claim_basis=ClaimBasis.OBSERVED,
            coverage=CoverageStatus.COMPLETE if verified else CoverageStatus.PARTIAL,
            mutates_target=verified,
        )
        self.ledger.save_evidence(rec)
        return rec

    def backup_media_files(
        self,
        serial: str,
        paths: list[str],
        *,
        progress_cb: Callable[[int, int, str, str], None] | None = None,
    ) -> EvidenceRecord:
        """Pull user-selected /sdcard media files to a local SHA-256-verified backup folder (read-only on phone)."""
        clean_serial = validate_android_serial(serial, "android.backup_media")
        if not isinstance(paths, list) or not paths or not all(isinstance(p, str) and p.strip() for p in paths):
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="android.backup_media",
                message="paths must be a non-empty list of /sdcard file paths.",
            )
        bounded = [p.strip() for p in paths[:25]]
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        dest_dir = self.ledger.state_dir / "backups" / _safe_serial_dir_segment(clean_serial) / stamp
        pulled: list[dict[str, Any]] = []
        errors: list[dict[str, str]] = []
        total_files = len(bounded)
        for idx, dpath in enumerate(bounded, start=1):
            if progress_cb is not None:
                progress_cb(idx - 1, total_files, dpath.rsplit("/", 1)[-1], "running")
            try:
                pulled.append(self.adb.pull_sdcard_file(clean_serial, dpath, dest_dir))
                if progress_cb is not None:
                    progress_cb(idx, total_files, dpath.rsplit("/", 1)[-1], "backed_up")
            except SuperPhreakError as exc:
                if exc.category == ErrorCategory.PATH_SAFETY_VIOLATION:
                    raise
                errors.append({"path": dpath, "error": exc.message})
                if progress_cb is not None:
                    progress_cb(idx, total_files, dpath.rsplit("/", 1)[-1], "failed")
        total_mb = round(sum(float(f["size_mb"]) for f in pulled), 2)
        manifest_path: str | None = None
        if pulled:
            manifest_path = str(self._record_backup_manifest(clean_serial, pulled))
        rec = make_evidence(
            operation="android_backup_media",
            subject={"kind": "android_device", "serial": clean_serial},
            normalized_result={
                "serial": clean_serial,
                "backup_dir": str(dest_dir.resolve()) if pulled else None,
                "manifest_path": manifest_path,
                "backed_up_count": len(pulled),
                "total_mb": total_mb,
                "files": pulled,
                "errors": errors,
            },
            provider="superphreak-android-muscle",
            claim_basis=ClaimBasis.OBSERVED,
            coverage=CoverageStatus.COMPLETE if not errors else CoverageStatus.PARTIAL,
            mutates_target=False,
        )
        self.ledger.save_evidence(rec)
        return rec

    def cage_app(
        self,
        serial: str,
        package_id: str,
        *,
        level: str = "balanced",
        declared_capabilities: list[str] | None = None,
    ) -> EvidenceRecord:
        """Apply 5-layer reversible Spyware Cage (NetPolicy bg-block + Standby restricted + Doze strip + AppOps)."""
        clean_serial = validate_android_serial(serial, "android.cage_app")
        pkg = _validate_pkg(package_id, "android.cage_app")
        if level not in {"balanced", "strict"}:
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="android.cage_app",
                message="level must be 'balanced' or 'strict'.",
            )
        ops = list(_CAGE_BALANCED_OPS) + (list(_CAGE_STRICT_EXTRA_OPS) if level == "strict" else [])
        actions = [
            PlannedAction(
                action_id=f"cage.appop#{i}",
                os=DeviceOS.ANDROID,
                kind="set_appop",
                target=pkg,
                parameters={"op": op, "mode": "deny" if op in {"READ_CLIPBOARD", "SYSTEM_ALERT_WINDOW"} else "ignore"},
                revert_kind="set_appop",
                revert_parameters={"op": op, "mode": "allow"},
                reason=f"Spyware Cage ({level}): restrict {op}",
            )
            for i, op in enumerate(ops, start=1)
        ]
        verdict = evaluate_actions(actions, declared_capabilities=declared_capabilities)
        if not verdict.passed:
            raise SuperPhreakError(
                category=ErrorCategory.BRICK_GUARD_BLOCKED,
                operation="android.cage_app",
                message=f"Brick Guard refused caging '{pkg}': {verdict.findings[0].message}",
                details={"brick_guard": verdict.to_dict()},
            )

        prior_appops: dict[str, str | None] = {}
        for act in actions:
            op = str(act.parameters["op"])
            prior_appops[f"{pkg}/{op}"] = self.adb.read_appop(clean_serial, pkg, op)

        # Observe prior user Doze whitelist membership so Undo restores it accurately if stripped.
        was_doze_whitelisted = False
        try:
            wl_out = self.adb._run_device(clean_serial, ["shell", "dumpsys", "deviceidle", "whitelist"], operation="android.cage_app")
            for ln in wl_out.splitlines():
                parts = [p.strip() for p in ln.split(",")]
                if len(parts) >= 2 and parts[0] == "user" and parts[1] == pkg:
                    was_doze_whitelisted = True
                    break
        except SuperPhreakError:
            pass

        # Resolve UID upfront so standby bucket, Doze whitelist & netpolicy are all covered by Undo.
        uid = self._extract_uid(clean_serial, pkg)
        standby_act = PlannedAction(
            action_id="cage.standby#1",
            os=DeviceOS.ANDROID,
            kind="set_standby_bucket",
            target=pkg,
            parameters={"bucket": "restricted"},
            revert_kind="set_standby_bucket",
            revert_parameters={"bucket": "active"},
            reason=f"Spyware Cage ({level}): restrict standby bucket",
        )
        doze_act = PlannedAction(
            action_id="cage.doze#1",
            os=DeviceOS.ANDROID,
            kind="remove_doze_whitelist",
            target=pkg,
            parameters={},
            revert_kind="restore_doze_whitelist" if was_doze_whitelisted else None,
            revert_parameters={},
            reason=f"Spyware Cage ({level}): strip from Doze battery whitelist",
        )
        netpolicy_act: PlannedAction | None = None
        if uid is not None:
            netpolicy_act = PlannedAction(
                action_id="cage.netpolicy#1",
                os=DeviceOS.ANDROID,
                kind="add_netpolicy_bg_blacklist",
                target=pkg,
                parameters={"uid": uid},
                revert_kind="remove_netpolicy_bg_blacklist",
                revert_parameters={"uid": uid},
                reason=f"Spyware Cage ({level}): block background network data for UID {uid}",
            )

        full_actions: list[PlannedAction] = [*actions, standby_act, doze_act]
        if netpolicy_act is not None:
            full_actions.append(netpolicy_act)

        tx_id = f"tx-{uuid.uuid4().hex[:12]}"
        tx_art = prepare_transaction_artifacts(
            tx_id=tx_id,
            device_id=clean_serial,
            os_kind=DeviceOS.ANDROID,
            actions=full_actions,
            transactions_root=self.ledger.transactions_dir,
            prior_appops=prior_appops,
        )

        executed_actions: list[PlannedAction] = []
        tx_results: list[dict[str, Any]] = []
        failed_count = 0
        unverified_count = 0

        # Layer 1: AppOps lockdowns
        appop_results: list[dict[str, Any]] = []
        for act in actions:
            try:
                res = self.adb.set_appop(clean_serial, pkg, str(act.parameters["op"]), str(act.parameters["mode"]))
                appop_results.append(res)
                ok = bool(res.get("verified"))
                if not ok:
                    unverified_count += 1
                executed_actions.append(act)
                tx_results.append({"action_id": act.action_id, "status": "applied" if ok else "unverified", "target": pkg, "result": res})
            except SuperPhreakError as exc:
                failed_count += 1
                tx_results.append({"action_id": act.action_id, "status": "failed", "target": pkg, "error": exc.message})

        # Layer 2: App Standby Bucket -> restricted
        standby_out: str | None = None
        try:
            standby_out = self.adb.run_shell_argv(
                clean_serial,
                ["am", "set-standby-bucket", pkg, "restricted"],
                operation="android.cage_app",
                check_cli_error=True,
            ).strip()
            executed_actions.append(standby_act)
            tx_results.append({"action_id": standby_act.action_id, "status": "applied", "target": pkg, "output": standby_out})
        except SuperPhreakError as exc:
            failed_count += 1
            tx_results.append({"action_id": standby_act.action_id, "status": "failed", "target": pkg, "error": exc.message})

        # Layer 3: Strip from Doze / battery optimization whitelist
        doze_out: str | None = None
        try:
            doze_out = self.adb.run_shell_argv(
                clean_serial,
                ["dumpsys", "deviceidle", "whitelist", f"-{pkg}"],
                operation="android.cage_app",
                check_cli_error=True,
            ).strip()
            executed_actions.append(doze_act)
            tx_results.append({"action_id": doze_act.action_id, "status": "applied", "target": pkg, "output": doze_out})
        except SuperPhreakError as exc:
            failed_count += 1
            tx_results.append({"action_id": doze_act.action_id, "status": "failed", "target": pkg, "error": exc.message})

        # Layer 4: Restrict background network data via netpolicy UID blacklist
        netpolicy_out: str | None = None
        if netpolicy_act is not None and uid is not None:
            try:
                netpolicy_out = self.adb.run_shell_argv(
                    clean_serial,
                    ["cmd", "netpolicy", "add", "restrict-background-blacklist", str(uid)],
                    operation="android.cage_app",
                    check_cli_error=True,
                ).strip()
                executed_actions.append(netpolicy_act)
                tx_results.append({"action_id": netpolicy_act.action_id, "status": "applied", "target": pkg, "output": netpolicy_out})
            except SuperPhreakError as exc:
                failed_count += 1
                tx_results.append({"action_id": netpolicy_act.action_id, "status": "failed", "target": pkg, "error": exc.message})

        # Layer 5: Force-stop currently running background instance
        force_stop_error: str | None = None
        try:
            self.adb.run_shell_argv(
                clean_serial, ["am", "force-stop", pkg], operation="android.cage_app", check_cli_error=True
            )
        except SuperPhreakError as exc:
            force_stop_error = exc.message

        # Refresh standalone undo.sh / undo.ps1 strictly to executed actions if any step failed.
        if failed_count > 0:
            tx_art = prepare_transaction_artifacts(
                tx_id=tx_id,
                device_id=clean_serial,
                os_kind=DeviceOS.ANDROID,
                actions=executed_actions,
                transactions_root=self.ledger.transactions_dir,
                prior_appops=prior_appops,
            )

        if failed_count == 0 and unverified_count == 0:
            status = "completed"
        elif executed_actions:
            status = "partial_failure"
        else:
            status = "failed"

        self.ledger.save_transaction(
            tx_id=tx_id,
            device_id=clean_serial,
            os_name="android",
            status=status,
            undo_dir=Path(tx_art["tx_dir"]),
            plan=tx_art["manifest"],
            results=tx_results,
        )

        rec = make_evidence(
            operation="android_cage_app",
            subject={"kind": "android_package", "serial": clean_serial, "package_id": pkg, "tx_id": tx_id},
            normalized_result={
                "serial": clean_serial,
                "package_id": pkg,
                "level": level,
                "tx_id": tx_id,
                "status": status,
                "uid": uid,
                "was_doze_whitelisted": was_doze_whitelisted,
                "applied_count": sum(1 for r in tx_results if r["status"] == "applied"),
                "unverified_count": unverified_count,
                "failed_count": failed_count,
                "appops_applied": appop_results,
                "standby_bucket": {"target": "restricted", "output": standby_out},
                "doze_whitelist_removed": doze_out,
                "netpolicy_bg_restricted": netpolicy_out,
                "force_stop_error": force_stop_error,
                "undo_artifacts": {"undo_sh": tx_art["undo_sh"], "undo_ps1": tx_art["undo_ps1"]},
                "results": tx_results,
            },
            provider="superphreak-android-muscle",
            claim_basis=ClaimBasis.OBSERVED,
            coverage=CoverageStatus.COMPLETE if status == "completed" else CoverageStatus.PARTIAL,
            mutates_target=bool(executed_actions),
        )
        self.ledger.save_evidence(rec)
        return rec

    def uncage_app(self, serial: str, package_id: str) -> EvidenceRecord:
        """Remove Spyware Cage restrictions (AppOps, Standby Bucket, background network policy)."""
        clean_serial = validate_android_serial(serial, "android.uncage_app")
        pkg = _validate_pkg(package_id, "android.uncage_app")
        restored = []
        for op in _CAGE_BALANCED_OPS + _CAGE_STRICT_EXTRA_OPS:
            restored.append(self.adb.set_appop(clean_serial, pkg, op, "allow"))
        self.adb.run_shell_argv(
            clean_serial, ["am", "set-standby-bucket", pkg, "active"], operation="android.uncage_app", check_cli_error=True
        )
        uid = self._extract_uid(clean_serial, pkg)
        if uid is not None:
            self.adb.run_shell_argv(
                clean_serial,
                ["cmd", "netpolicy", "remove", "restrict-background-blacklist", str(uid)],
                operation="android.uncage_app",
                check_cli_error=True,
            )
        rec = make_evidence(
            operation="android_uncage_app",
            subject={"kind": "android_package", "serial": clean_serial, "package_id": pkg},
            normalized_result={"serial": clean_serial, "package_id": pkg, "uid": uid, "restored_appops": len(restored)},
            provider="superphreak-android-muscle",
            claim_basis=ClaimBasis.OBSERVED,
            coverage=CoverageStatus.COMPLETE,
            mutates_target=True,
        )
        self.ledger.save_evidence(rec)
        return rec

    # =========================================================================
    # 3. REAL CCLEANER ENGINE (STORAGE PROFILER, CORPSES, DUPLICATES, DORMANT, BATTERY)
    # =========================================================================

    def deep_clean_scan(self, serial: str) -> EvidenceRecord:
        """Size-ranked SD Maid SE-style scan: folder sizes, uninstalled corpses, orphan APKs, huge & duplicate files."""
        clean_serial = validate_android_serial(serial, "android.deep_clean_scan")
        installed, _, _ = self._get_live_pkg_sets(clean_serial)

        # 1. Top-level /sdcard storage hogs via individual du -ks probes (missing dirs never abort the scan!)
        storage_dirs = [
            "/sdcard/Download",
            "/sdcard/DCIM",
            "/sdcard/Pictures",
            "/sdcard/Movies",
            "/sdcard/Documents",
            "/sdcard/Android/data",
            "/sdcard/Android/media",
            "/sdcard/Android/obb",
        ]
        folder_sizes: list[dict[str, Any]] = []
        limitations: list[str] = []
        for sdir in storage_dirs:
            try:
                du_res = self.adb._run_device_result(
                    clean_serial, ["shell", "du", "-ks", sdir], operation="android.deep_clean_scan", allow_nonzero=True
                )
            except SuperPhreakError:
                limitations.append(f"Could not measure {sdir} (missing or restricted).")
                continue
            parsed_any = False
            for line in du_res.stdout.splitlines():
                parts = line.strip().split(None, 1)
                if len(parts) == 2 and parts[0].isdigit():
                    kb = int(parts[0])
                    folder_sizes.append({"path": parts[1], "size_kb": kb, "size_mb": round(kb / 1024.0, 2)})
                    parsed_any = True
            if du_res.returncode != 0:
                limitations.append(
                    f"Partial or restricted storage measurement for {sdir}."
                    if parsed_any
                    else f"Could not measure {sdir} (missing or restricted)."
                )
        folder_sizes.sort(key=lambda x: -x["size_kb"])

        # 2. Uninstalled app corpses across Android/{data,obb,media} (allow_nonzero keeps readable folders if one sibling is restricted!)
        corpses: list[dict[str, Any]] = []
        for sub in ("data", "obb", "media"):
            base = f"/sdcard/Android/{sub}"
            try:
                res_c = self.adb._run_device_result(
                    clean_serial, ["shell", "du", "-ks", f"{base}/*"], operation="android.deep_clean_scan", allow_nonzero=True
                )
            except SuperPhreakError:
                limitations.append(f"Could not enumerate {base} (empty or Android 11+ Scoped Storage restricted).")
                continue
            parsed_any = False
            for line in res_c.stdout.splitlines():
                parts = line.strip().split(None, 1)
                if len(parts) != 2 or not parts[0].isdigit():
                    continue
                parsed_any = True
                kb, fpath = int(parts[0]), parts[1].strip()
                pkg_cand = fpath.rsplit("/", 1)[-1]
                if ".." not in fpath and _SAFE_CLEAN_CORPSE_RE.match(fpath) and pkg_cand not in installed:
                    corpses.append({"path": fpath, "package_id": pkg_cand, "size_kb": kb, "size_mb": round(kb / 1024.0, 2)})
            if res_c.returncode != 0:
                limitations.append(
                    f"Partially enumerated {base} (some subfolders restricted by Scoped Storage)."
                    if parsed_any
                    else f"Could not enumerate {base} (empty or Android 11+ Scoped Storage restricted)."
                )
        corpses.sort(key=lambda x: -x["size_kb"])

        # 3. Orphan APK installers in /sdcard/Download (split(None, 7) preserves consecutive spaces; regular files only!)
        orphan_apks: list[dict[str, Any]] = []
        try:
            dl_res = self.adb._run_device_result(
                clean_serial, ["shell", "ls", "-la", "/sdcard/Download"], operation="android.deep_clean_scan", allow_nonzero=True
            )
            for line in dl_res.stdout.splitlines():
                parts = line.split(None, 7)
                if len(parts) >= 8 and parts[0].startswith("-"):
                    fname = parts[7].rstrip("\r\n")
                    fpath = f"/sdcard/Download/{fname}"
                    if ".." not in fpath and _SAFE_CLEAN_APK_RE.match(fpath):
                        sz = int(parts[4]) if parts[4].isdigit() else 0
                        orphan_apks.append({"path": fpath, "size_bytes": sz, "size_mb": round(sz / (1024 * 1024), 2)})
            if dl_res.returncode != 0:
                limitations.append("Partial or restricted /sdcard/Download listing.")
        except SuperPhreakError as exc:
            limitations.append(f"Could not inspect /sdcard/Download for orphan APKs: {exc.message}")

        # 4. Huge files (> 50 MB) in /sdcard/Download, /sdcard/Movies, and /sdcard/DCIM (allow_nonzero keeps findings if one subfolder is restricted!)
        huge_files: list[dict[str, Any]] = []
        for hf_dir in ("/sdcard/Download", "/sdcard/Movies", "/sdcard/DCIM"):
            try:
                hf_res = self.adb._run_device_result(
                    clean_serial,
                    ["shell", "find", hf_dir, "-type", "f", "-size", "+50M"],
                    operation="android.deep_clean_scan",
                    allow_nonzero=True,
                )
                found_here = 0
                for line in hf_res.stdout.splitlines():
                    p = line.rstrip("\r\n")
                    if p.startswith("/sdcard/"):
                        huge_files.append({"path": p, "name": p.rsplit("/", 1)[-1], "size_mb": None})
                        found_here += 1
                if hf_res.returncode != 0:
                    limitations.append(
                        f"Partial huge-file scan in {hf_dir} (some subfolders restricted)."
                        if found_here
                        else f"Could not scan huge files in {hf_dir} (missing or restricted)."
                    )
            except SuperPhreakError:
                limitations.append(f"Could not scan huge files in {hf_dir} (missing or restricted).")

        # Enrich discovered huge files with real megabyte sizes (bounded to 30 files for snappy UI).
        for hf in huge_files[:30]:
            try:
                quoted = android_shell_quote(hf["path"], "android.deep_clean_scan")
                sz_out = self.adb._run_device(
                    clean_serial,
                    ["shell", "du", "-ks", quoted],
                    operation="android.deep_clean_scan",
                    timeout_s=10.0,
                    allow_nonzero=True,
                )
                first_tok = sz_out.strip().split(None, 1)[0] if sz_out.strip() else ""
                if first_tok.isdigit():
                    hf["size_mb"] = round(int(first_tok) / 1024.0, 1)
            except SuperPhreakError:
                pass
        huge_files.sort(key=lambda x: (x.get("size_mb") is None, -(x.get("size_mb") or 0.0), x["path"]))

        reclaimable_kb = sum(c["size_kb"] for c in corpses) + sum(a["size_bytes"] // 1024 for a in orphan_apks)
        rec = make_evidence(
            operation="android_deep_clean_scan",
            subject={"kind": "android_device", "serial": clean_serial},
            normalized_result={
                "serial": clean_serial,
                "folder_sizes": folder_sizes,
                "corpse_count": len(corpses),
                "corpses": corpses,
                "orphan_apk_count": len(orphan_apks),
                "orphan_apks": orphan_apks,
                "huge_files": huge_files[:50],
                "estimated_reclaimable_mb": round(reclaimable_kb / 1024.0, 2),
                "anti_snake_oil_note": "Targets real uninstalled-app corpses, orphan APKs, thumbnail caches, and OS-native cache trim; never kills Android RAM.",
            },
            provider="superphreak-android-muscle",
            claim_basis=ClaimBasis.OBSERVED,
            coverage=CoverageStatus.COMPLETE if not limitations else CoverageStatus.PARTIAL,
            mutates_target=False,
            limitations=limitations,
        )
        self.ledger.save_evidence(rec)
        return rec

    def execute_clean(
        self,
        serial: str,
        *,
        clean_corpses: bool = True,
        clean_orphan_apks: bool = True,
        clean_thumbnails: bool = True,
        trim_caches: bool = True,
        dry_run: bool = True,
    ) -> EvidenceRecord:
        """Safely execute verified storage cleanup (ONLY allowlisted corpse/orphan-APK/thumbnail paths + pm trim-caches)."""
        clean_serial = validate_android_serial(serial, "android.execute_clean")
        scan = self.deep_clean_scan(clean_serial).normalized_result
        installed, _, _ = self._get_live_pkg_sets(clean_serial)

        planned_deletes: list[str] = []
        if clean_corpses:
            for c in scan["corpses"]:
                p = str(c["path"])
                pkg_cand = p.rsplit("/", 1)[-1]
                if _SAFE_CLEAN_CORPSE_RE.match(p) and pkg_cand not in installed:
                    planned_deletes.append(p)
        if clean_orphan_apks:
            for a in scan["orphan_apks"]:
                p = str(a["path"])
                if _SAFE_CLEAN_APK_RE.match(p):
                    planned_deletes.append(p)
        if clean_thumbnails:
            planned_deletes.append("/sdcard/DCIM/.thumbnails")

        if dry_run:
            rec = make_evidence(
                operation="android_execute_clean",
                subject={"kind": "android_device", "serial": clean_serial},
                normalized_result={
                    "serial": clean_serial,
                    "dry_run": True,
                    "planned_deletes": planned_deletes,
                    "will_trim_caches": trim_caches,
                    "estimated_reclaimable_mb": scan["estimated_reclaimable_mb"],
                },
                provider="superphreak-android-muscle",
                claim_basis=ClaimBasis.DERIVED,
                coverage=CoverageStatus.COMPLETE,
                mutates_target=False,
            )
            self.ledger.save_evidence(rec)
            return rec

        deleted: list[str] = []
        errors: list[dict[str, str]] = []
        for path in planned_deletes:
            if ".." in path or not (
                _SAFE_CLEAN_CORPSE_RE.match(path)
                or _SAFE_CLEAN_APK_RE.match(path)
                or path == "/sdcard/DCIM/.thumbnails"
            ):
                raise SuperPhreakError(
                    category=ErrorCategory.PATH_SAFETY_VIOLATION,
                    operation="android.execute_clean",
                    message=f"Refusing deletion outside strict clean allowlist: '{path}'.",
                )
            try:
                quoted_path = android_shell_quote(path, "android.execute_clean")
                self.adb._run_device(
                    clean_serial,
                    ["shell", "rm", "-rf", quoted_path],
                    operation="android.execute_clean",
                    check_cli_error=True,
                )
                deleted.append(path)
            except SuperPhreakError as exc:
                errors.append({"path": path, "error": exc.message})

        cache_res = self.adb.trim_caches(clean_serial, "10G") if trim_caches else None
        rec = make_evidence(
            operation="android_execute_clean",
            subject={"kind": "android_device", "serial": clean_serial},
            normalized_result={
                "serial": clean_serial,
                "dry_run": False,
                "deleted_count": len(deleted),
                "deleted_paths": deleted,
                "cache_trim": cache_res,
                "errors": errors,
            },
            provider="superphreak-android-muscle",
            claim_basis=ClaimBasis.OBSERVED,
            coverage=CoverageStatus.COMPLETE if not errors else CoverageStatus.PARTIAL,
            mutates_target=True,
        )
        self.ledger.save_evidence(rec)
        return rec

    def find_dormant_apps(self, serial: str, *, inactive_days: int = 90) -> EvidenceRecord:
        """Parse `dumpsys usagestats` (both Android 14/15 quoted local timestamps and epoch ms) to find dormant apps."""
        clean_serial = validate_android_serial(serial, "android.find_dormant_apps")
        third_party = {p.package_id for p in self.adb.list_packages(clean_serial, scope="third_party", feeds=self.feeds)}
        out = self.adb._run_device(clean_serial, ["shell", "dumpsys", "usagestats"], operation="android.find_dormant_apps")

        last_used_ms: dict[str, int] = {}
        launch_counts: dict[str, int] = {}
        # Support BOTH epoch timestamps (`lastTimeUsed=1735000000000`) AND Android 14/15 quoted local timestamps
        # (`lastTimeUsed="2026-12-24 19:16:20"`, skipping epoch-zero sentinels like `"1969-12-31 18:00:00"`).
        for line in out.splitlines():
            pm = re.search(r"package=([A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+)", line)
            if not pm:
                continue
            pkg = pm.group(1)
            if pkg not in third_party:
                continue
            lc_m = re.search(r"appLaunchCount=(\d+)", line)
            if lc_m:
                lc = int(lc_m.group(1))
                if lc > launch_counts.get(pkg, 0):
                    launch_counts[pkg] = lc

            best_line_ms: int | None = None
            tm_num = re.search(r"lastTimeUsed=(\d{10,13})\b", line)
            if tm_num:
                val = int(tm_num.group(1))
                if val < 10_000_000_000:
                    val *= 1000
                best_line_ms = val
            else:
                for field in ("lastTimeUsed", "lastTimeVisible"):
                    tm_iso = re.search(rf'{field}="(\d{{4}}-\d{{2}}-\d{{2}} \d{{2}}:\d{{2}}:\d{{2}})"', line)
                    if not tm_iso:
                        continue
                    try:
                        dt = datetime.strptime(tm_iso.group(1), "%Y-%m-%d %H:%M:%S")
                    except ValueError:
                        continue
                    # Ignore epoch-0 sentinel dates (e.g. 1969-12-31 / 1970-01-01) indicating never used
                    if dt.year < 2000:
                        continue
                    ms = int(dt.timestamp() * 1000)
                    if best_line_ms is None or ms > best_line_ms:
                        best_line_ms = ms
            if best_line_ms is not None and best_line_ms > last_used_ms.get(pkg, 0):
                last_used_ms[pkg] = best_line_ms

        now_ms = int(time.time() * 1000)
        cutoff_ms = now_ms - (max(1, int(inactive_days)) * 86_400 * 1000)
        dormant: list[dict[str, Any]] = []
        active: list[dict[str, Any]] = []
        for pkg in sorted(third_party):
            lu = last_used_ms.get(pkg)
            if lu is None:
                dormant.append(
                    {
                        "package_id": pkg,
                        "last_used_days_ago": None,
                        "last_used_iso": None,
                        "launch_count": launch_counts.get(pkg, 0),
                        "status": "never_observed_in_usagestats",
                    }
                )
            else:
                days_ago = max(0, int((now_ms - lu) / (86_400 * 1000)))
                iso_str = datetime.fromtimestamp(lu / 1000.0).strftime("%Y-%m-%d %H:%M:%S")
                entry = {
                    "package_id": pkg,
                    "last_used_days_ago": days_ago,
                    "last_used_iso": iso_str,
                    "launch_count": launch_counts.get(pkg, 0),
                }
                if lu < cutoff_ms:
                    dormant.append({**entry, "status": "dormant"})
                else:
                    active.append({**entry, "status": "active"})

        dormant.sort(key=lambda x: (x["last_used_days_ago"] is not None, -(x["last_used_days_ago"] or 0), x["package_id"]))
        active.sort(key=lambda x: (x["last_used_days_ago"], -x["launch_count"], x["package_id"]))
        rec = make_evidence(
            operation="android_find_dormant_apps",
            subject={"kind": "android_device", "serial": clean_serial},
            normalized_result={
                "serial": clean_serial,
                "inactive_days_threshold": inactive_days,
                "third_party_total": len(third_party),
                "observed_active_count": len(active),
                "dormant_count": len(dormant),
                "recently_active_sample": active[:20],
                "dormant_apps": dormant,
            },
            provider="superphreak-android-muscle",
            claim_basis=ClaimBasis.OBSERVED,
            coverage=CoverageStatus.COMPLETE,
            mutates_target=False,
        )
        self.ledger.save_evidence(rec)
        return rec

    def audit_battery_hogs(self, serial: str) -> EvidenceRecord:
        """Parse Doze whitelist exemptions and top wakelock/power consumers from dumpsys."""
        clean_serial = validate_android_serial(serial, "android.audit_battery_hogs")
        wl_out = self.adb._run_device(clean_serial, ["shell", "dumpsys", "deviceidle", "whitelist"], operation="android.audit_battery_hogs")
        user_whitelisted: list[str] = []
        system_whitelisted: list[str] = []
        for line in wl_out.splitlines():
            parts = [p.strip() for p in line.split(",")]
            if len(parts) >= 2:
                kind, pkg = parts[0], parts[1]
                if kind == "user":
                    user_whitelisted.append(pkg)
                elif kind.startswith("system"):
                    system_whitelisted.append(pkg)

        bs_out = self.adb._run_device(clean_serial, ["shell", "dumpsys", "batterystats", "--charged"], operation="android.audit_battery_hogs")
        wakelocks: list[dict[str, Any]] = []
        for line in bs_out.splitlines():
            m = re.search(r"Wake lock\s+([^\s:]+).*?([0-9]+h\s*)?([0-9]+m\s*)?([0-9]+s)?\s+realtime", line)
            if m:
                wakelocks.append({"wakelock": m.group(1), "raw_line": line.strip()[:180]})
                if len(wakelocks) >= 30:
                    break

        battery = self.adb.read_battery(clean_serial).to_dict()
        rec = make_evidence(
            operation="android_audit_battery_hogs",
            subject={"kind": "android_device", "serial": clean_serial},
            normalized_result={
                "serial": clean_serial,
                "battery": battery,
                "user_doze_whitelist_count": len(user_whitelisted),
                "user_doze_whitelist": sorted(set(user_whitelisted)),
                "system_doze_whitelist_count": len(system_whitelisted),
                "top_wakelocks": wakelocks,
            },
            provider="superphreak-android-muscle",
            claim_basis=ClaimBasis.OBSERVED,
            coverage=CoverageStatus.COMPLETE,
            mutates_target=False,
        )
        self.ledger.save_evidence(rec)
        return rec

    # =========================================================================
    # 4. FULL ANDROID UI/UX, NOTIFICATIONS, DEFAULT ROLES & SCREEN SWITCHBOARD
    # =========================================================================

    def apply_ui_tweaks(
        self,
        serial: str,
        *,
        animation_scale: float | None = None,
        density_dpi: str | int | None = None,
        font_scale: float | None = None,
        refresh_rate_hz: int | None = None,
        dark_mode: str | None = None,
        grayscale: bool | None = None,
        night_light: bool | None = None,
        screen_timeout_sec: int | None = None,
        haptics: bool | None = None,
        touch_sounds: bool | None = None,
        show_clock_seconds: bool | None = None,
        show_battery_percent: bool | None = None,
        hide_status_icons: list[str] | None = None,
        nav_mode: str | None = None,
        lockscreen_private_notifications: bool | None = None,
        private_dns: str | None = None,
    ) -> EvidenceRecord:
        """Apply any combination of real Android UI/UX, display, sound, status-bar, and DNS tweaks with Undo custody."""
        clean_serial = validate_android_serial(serial, "android.apply_ui_tweaks")
        _validate_ui_tweak_types(
            {
                "animation_scale": animation_scale,
                "density_dpi": density_dpi,
                "font_scale": font_scale,
                "refresh_rate_hz": refresh_rate_hz,
                "dark_mode": dark_mode,
                "grayscale": grayscale,
                "night_light": night_light,
                "screen_timeout_sec": screen_timeout_sec,
                "haptics": haptics,
                "touch_sounds": touch_sounds,
                "show_clock_seconds": show_clock_seconds,
                "show_battery_percent": show_battery_percent,
                "hide_status_icons": hide_status_icons,
                "nav_mode": nav_mode,
                "lockscreen_private_notifications": lockscreen_private_notifications,
                "private_dns": private_dns,
            },
            "android.apply_ui_tweaks",
        )
        actions: list[PlannedAction] = []

        def _add_setting(ns: str, key: str, val: str, reason: str) -> None:
            actions.append(
                PlannedAction(
                    action_id=f"ui#{len(actions)+1}",
                    os=DeviceOS.ANDROID,
                    kind="set_setting",
                    target=key,
                    parameters={"namespace": ns, "key": key, "value": val},
                    revert_kind="delete_or_restore_setting",
                    revert_parameters={"namespace": ns, "key": key},
                    reason=reason,
                )
            )

        if animation_scale is not None:
            if isinstance(animation_scale, bool):
                raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "android.apply_ui_tweaks", "animation_scale must be numeric.")
            try:
                ascale = float(animation_scale)
            except (TypeError, ValueError) as exc:
                raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "android.apply_ui_tweaks", f"Invalid animation_scale: {animation_scale!r}") from exc
            if not (0.0 <= ascale <= 10.0):
                raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "android.apply_ui_tweaks", "animation_scale must be between 0.0 and 10.0.")
            s = str(ascale)
            _add_setting("global", "window_animation_scale", s, f"Set window animation scale to {s}x")
            _add_setting("global", "transition_animation_scale", s, f"Set transition animation scale to {s}x")
            _add_setting("global", "animator_duration_scale", s, f"Set animator duration scale to {s}x")

        if density_dpi is not None:
            if isinstance(density_dpi, bool):
                raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "android.apply_ui_tweaks", "density_dpi must be 'reset' or an integer 160..720.")
            d_raw = str(density_dpi).strip()
            if d_raw != "reset":
                try:
                    d_int = int(d_raw)
                except ValueError as exc:
                    raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "android.apply_ui_tweaks", f"Invalid density_dpi '{density_dpi!r}'.") from exc
                if not (160 <= d_int <= 720):
                    raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "android.apply_ui_tweaks", "density_dpi must be between 160 and 720 (or 'reset').")
                d_val: str | int = d_int
            else:
                d_val = "reset"
            prior_density: str | int = "reset"
            try:
                disp = self.adb.read_display(clean_serial)
                m_ov = re.search(r"override density:\s*(\d+)", str(disp.get("density_raw") or "").lower())
                if m_ov and 160 <= int(m_ov.group(1)) <= 720:
                    prior_density = int(m_ov.group(1))
            except SuperPhreakError:
                pass
            actions.append(
                PlannedAction(
                    action_id=f"ui#{len(actions)+1}",
                    os=DeviceOS.ANDROID,
                    kind="set_display_density",
                    target="display",
                    parameters={"density": d_val},
                    revert_kind="set_display_density",
                    revert_parameters={"density": prior_density},
                    reason=f"Set display density to {d_val}",
                )
            )

        if font_scale is not None:
            if isinstance(font_scale, bool):
                raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "android.apply_ui_tweaks", "font_scale must be numeric.")
            try:
                fscale = float(font_scale)
            except (TypeError, ValueError) as exc:
                raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "android.apply_ui_tweaks", f"Invalid font_scale: {font_scale!r}") from exc
            if not (0.75 <= fscale <= 1.5):
                raise SuperPhreakError(
                    category=ErrorCategory.INVALID_REQUEST,
                    operation="android.apply_ui_tweaks",
                    message="font_scale must be between 0.75 and 1.50.",
                )
            _add_setting("system", "font_scale", f"{fscale:.2f}", f"Set font scale to {fscale}")

        if refresh_rate_hz is not None:
            if isinstance(refresh_rate_hz, bool):
                raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "android.apply_ui_tweaks", "refresh_rate_hz must be an integer.")
            try:
                hz = int(refresh_rate_hz)
            except (TypeError, ValueError) as exc:
                raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "android.apply_ui_tweaks", f"Invalid refresh_rate_hz: {refresh_rate_hz!r}") from exc
            if hz not in {60, 90, 120, 144}:
                raise SuperPhreakError(
                    category=ErrorCategory.INVALID_REQUEST,
                    operation="android.apply_ui_tweaks",
                    message="refresh_rate_hz must be one of 60, 90, 120, 144.",
                )
            _add_setting("system", "peak_refresh_rate", f"{hz}.0", f"Set peak refresh rate to {hz}Hz")
            _add_setting("system", "min_refresh_rate", f"{hz}.0", f"Set min refresh rate to {hz}Hz")

        if grayscale is not None:
            _add_setting("secure", "accessibility_display_daltonizer_enabled", "1" if grayscale else "0", "Toggle monochrome grayscale")
            if grayscale:
                _add_setting("secure", "accessibility_display_daltonizer", "0", "Select monochromacy filter")

        if night_light is not None:
            _add_setting("secure", "night_display_activated", "1" if night_light else "0", "Toggle Night Light filter")

        if screen_timeout_sec is not None:
            if isinstance(screen_timeout_sec, bool):
                raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "android.apply_ui_tweaks", "screen_timeout_sec must be an integer.")
            try:
                sec = int(screen_timeout_sec)
            except (TypeError, ValueError) as exc:
                raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "android.apply_ui_tweaks", f"Invalid screen_timeout_sec: {screen_timeout_sec!r}") from exc
            if not (15 <= sec <= 1800):
                raise SuperPhreakError(
                    category=ErrorCategory.INVALID_REQUEST,
                    operation="android.apply_ui_tweaks",
                    message="screen_timeout_sec must be between 15 and 1800 seconds.",
                )
            _add_setting("system", "screen_off_timeout", str(sec * 1000), f"Set screen timeout to {sec}s")

        if haptics is not None:
            _add_setting("system", "haptic_feedback_enabled", "1" if haptics else "0", "Toggle haptic feedback")
        if touch_sounds is not None:
            _add_setting("system", "sound_effects_enabled", "1" if touch_sounds else "0", "Toggle touch sounds")
        if show_clock_seconds is not None:
            _add_setting("secure", "clock_seconds", "1" if show_clock_seconds else "0", "Toggle seconds in status-bar clock")
        if show_battery_percent is not None:
            _add_setting("system", "status_bar_show_battery_percent", "1" if show_battery_percent else "0", "Toggle status-bar battery percentage")
        if lockscreen_private_notifications is not None:
            _add_setting(
                "secure",
                "lock_screen_allow_private_notifications",
                "1" if lockscreen_private_notifications else "0",
                "Toggle sensitive notification content on lock screen",
            )

        if hide_status_icons is not None:
            if not isinstance(hide_status_icons, list):
                raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "android.apply_ui_tweaks", "hide_status_icons must be a list.")
            invalid = [ic for ic in hide_status_icons if ic not in STATUS_BAR_ICONS]
            if invalid:
                raise SuperPhreakError(
                    category=ErrorCategory.INVALID_REQUEST,
                    operation="android.apply_ui_tweaks",
                    message=f"Unsupported status-bar icon(s): {invalid}. Allowed: {', '.join(STATUS_BAR_ICONS)}",
                )
            existing_bl = self.adb.read_setting(clean_serial, "secure", "icon_blacklist") or ""
            merged = sorted({x.strip() for x in existing_bl.split(",") if x.strip()} | set(hide_status_icons))
            _add_setting("secure", "icon_blacklist", ",".join(merged), f"Hide status-bar icons: {','.join(merged)}")

        if private_dns is not None:
            pd = str(private_dns).strip().lower()
            if pd == "off":
                _add_setting("global", "private_dns_mode", "off", "Disable Private DNS")
            elif pd == "auto":
                _add_setting("global", "private_dns_mode", "opportunistic", "Set Private DNS to automatic")
            else:
                host = PRIVATE_DNS_HOSTS.get(pd, pd)
                if not _DNS_HOST_RE.match(host):
                    raise SuperPhreakError(
                        category=ErrorCategory.INVALID_REQUEST,
                        operation="android.apply_ui_tweaks",
                        message=f"Invalid Private DNS hostname '{host!r}'.",
                    )
                _add_setting("global", "private_dns_mode", "hostname", f"Enable strict Private DNS ({host})")
                _add_setting("global", "private_dns_specifier", host, f"Set Private DNS resolver to {host}")

        if dark_mode is not None:
            if not isinstance(dark_mode, str) or dark_mode not in {"yes", "no", "auto"}:
                raise SuperPhreakError(
                    category=ErrorCategory.INVALID_REQUEST,
                    operation="android.apply_ui_tweaks",
                    message="dark_mode must be 'yes', 'no', or 'auto'.",
                )
            prior_dark = "auto"
            try:
                cur_ui = self.adb._run_device(clean_serial, ["shell", "cmd", "uimode", "night"], operation="android.apply_ui_tweaks").lower()
                for cand in ("yes", "no", "auto"):
                    if f": {cand}" in cur_ui:
                        prior_dark = cand
                        break
            except SuperPhreakError:
                pass
            actions.append(
                PlannedAction(
                    action_id=f"ui#{len(actions)+1}",
                    os=DeviceOS.ANDROID,
                    kind="set_dark_mode",
                    target="uimode.night",
                    parameters={"mode": dark_mode},
                    revert_kind="set_dark_mode",
                    revert_parameters={"mode": prior_dark},
                    reason=f"Set dark mode to {dark_mode}",
                )
            )

        if nav_mode is not None:
            if not isinstance(nav_mode, str) or nav_mode not in _NAV_OVERLAYS:
                raise SuperPhreakError(
                    category=ErrorCategory.INVALID_REQUEST,
                    operation="android.apply_ui_tweaks",
                    message="nav_mode must be 'gestural' or 'threebutton'.",
                )
            ov = _NAV_OVERLAYS[nav_mode]
            revert_ov = _NAV_OVERLAYS["threebutton" if nav_mode == "gestural" else "gestural"]
            try:
                ov_list = self.adb._run_device(clean_serial, ["shell", "cmd", "overlay", "list"], operation="android.apply_ui_tweaks")
                for cand_ov in _NAV_OVERLAYS.values():
                    if f"[x] {cand_ov}" in ov_list:
                        revert_ov = cand_ov
                        break
            except SuperPhreakError:
                pass
            actions.append(
                PlannedAction(
                    action_id=f"ui#{len(actions)+1}",
                    os=DeviceOS.ANDROID,
                    kind="set_nav_overlay",
                    target="nav.overlay",
                    parameters={"overlay": ov},
                    revert_kind="set_nav_overlay",
                    revert_parameters={"overlay": revert_ov},
                    reason=f"Switch navigation bar to {nav_mode}",
                )
            )

        if not actions:
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="android.apply_ui_tweaks",
                message="Specify at least one UI tweak parameter to apply.",
            )

        # Run Brick Guard on every setting & density tweak BEFORE touching the phone.
        verdict = evaluate_actions(actions)
        if not verdict.passed:
            raise SuperPhreakError(
                category=ErrorCategory.BRICK_GUARD_BLOCKED,
                operation="android.apply_ui_tweaks",
                message=f"Brick Guard blocked UI tweak(s): {verdict.findings[0].message}",
                details={"brick_guard": verdict.to_dict()},
            )

        prior_settings: dict[str, str | None] = {}
        for act in actions:
            if act.kind == "set_setting":
                ns = str(act.parameters["namespace"])
                key = str(act.parameters["key"])
                prior_settings[f"{ns}/{key}"] = self.adb.read_setting(clean_serial, ns, key)

        tx_id = f"tx-{uuid.uuid4().hex[:12]}"
        tx_art = prepare_transaction_artifacts(
            tx_id=tx_id,
            device_id=clean_serial,
            os_kind=DeviceOS.ANDROID,
            actions=actions,
            transactions_root=self.ledger.transactions_dir,
            prior_settings=prior_settings,
        )

        results: list[dict[str, Any]] = []
        executed_actions: list[PlannedAction] = []
        failed_count = 0
        unverified_count = 0
        for act in actions:
            try:
                if act.kind == "set_setting":
                    res = self.adb.write_setting(clean_serial, str(act.parameters["namespace"]), str(act.parameters["key"]), str(act.parameters["value"]))
                    ok = bool(res.get("verified"))
                    if not ok:
                        unverified_count += 1
                    results.append({"action_id": act.action_id, "target": act.target, "status": "applied" if ok else "unverified", "result": res})
                    executed_actions.append(act)
                elif act.kind == "set_display_density":
                    res = self.adb.set_display_density(clean_serial, str(act.parameters["density"]))
                    ok = bool(res.get("verified"))
                    if not ok:
                        unverified_count += 1
                    results.append({"action_id": act.action_id, "target": act.target, "status": "applied" if ok else "unverified", "result": res})
                    executed_actions.append(act)
                elif act.kind == "set_dark_mode":
                    out = self.adb.run_shell_argv(
                        clean_serial,
                        ["cmd", "uimode", "night", str(act.parameters["mode"])],
                        operation="android.apply_ui_tweaks",
                        check_cli_error=True,
                    )
                    results.append({"action_id": act.action_id, "target": act.target, "status": "applied", "output": out.strip()})
                    executed_actions.append(act)
                elif act.kind == "set_nav_overlay":
                    out = self.adb.run_shell_argv(
                        clean_serial,
                        ["cmd", "overlay", "enable", str(act.parameters["overlay"])],
                        operation="android.apply_ui_tweaks",
                        check_cli_error=True,
                    )
                    results.append({"action_id": act.action_id, "target": act.target, "status": "applied", "output": out.strip()})
                    executed_actions.append(act)
            except SuperPhreakError as exc:
                failed_count += 1
                results.append({"action_id": act.action_id, "target": act.target, "status": "failed", "error": exc.message})

        if failed_count > 0:
            tx_art = prepare_transaction_artifacts(
                tx_id=tx_id,
                device_id=clean_serial,
                os_kind=DeviceOS.ANDROID,
                actions=executed_actions,
                transactions_root=self.ledger.transactions_dir,
                prior_settings=prior_settings,
            )

        if failed_count == 0 and unverified_count == 0:
            status = "completed"
        elif executed_actions:
            status = "partial_failure"
        else:
            status = "failed"

        self.ledger.save_transaction(
            tx_id=tx_id,
            device_id=clean_serial,
            os_name="android",
            status=status,
            undo_dir=Path(tx_art["tx_dir"]),
            plan=tx_art["manifest"],
            results=results,
        )
        rec = make_evidence(
            operation="android_apply_ui_tweaks",
            subject={"kind": "android_device", "serial": clean_serial, "tx_id": tx_id},
            normalized_result={
                "serial": clean_serial,
                "tx_id": tx_id,
                "status": status,
                "applied_count": sum(1 for r in results if r["status"] == "applied"),
                "unverified_count": unverified_count,
                "failed_count": failed_count,
                "undo_artifacts": {"undo_sh": tx_art["undo_sh"], "undo_ps1": tx_art["undo_ps1"]},
                "results": results,
            },
            provider="superphreak-android-muscle",
            claim_basis=ClaimBasis.OBSERVED,
            coverage=CoverageStatus.COMPLETE if status == "completed" else CoverageStatus.PARTIAL,
            mutates_target=bool(executed_actions),
        )
        self.ledger.save_evidence(rec)
        return rec

    def audit_notifications(self, serial: str) -> EvidenceRecord:
        """Parse `dumpsys notification` to identify the noisiest apps flooding the notification shade."""
        clean_serial = validate_android_serial(serial, "android.audit_notifications")
        out = self.adb._run_device(clean_serial, ["shell", "dumpsys", "notification", "--noredact"], operation="android.audit_notifications")
        counts: dict[str, int] = {}
        for m in re.finditer(r"NotificationRecord\([^)]*pkg=([A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+)", out):
            pkg = m.group(1)
            counts[pkg] = counts.get(pkg, 0) + 1
        ranked = [{"package_id": k, "active_notifications": v} for k, v in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))]
        rec = make_evidence(
            operation="android_audit_notifications",
            subject={"kind": "android_device", "serial": clean_serial},
            normalized_result={"serial": clean_serial, "noisy_app_count": len(ranked), "apps": ranked},
            provider="superphreak-android-muscle",
            claim_basis=ClaimBasis.OBSERVED,
            coverage=CoverageStatus.COMPLETE,
            mutates_target=False,
        )
        self.ledger.save_evidence(rec)
        return rec

    def set_default_role(self, serial: str, role: str, package_id: str) -> EvidenceRecord:
        """Switch Android default browser, launcher, SMS, dialer, or assistant via `cmd role`."""
        clean_serial = validate_android_serial(serial, "android.set_default_role")
        pkg = _validate_pkg(package_id, "android.set_default_role")
        role_id = ANDROID_ROLE_MAP.get(role.lower())
        if not role_id:
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="android.set_default_role",
                message=f"Unknown role '{role}'. Choose from: {', '.join(sorted(ANDROID_ROLE_MAP))}",
            )
        out = self.adb.run_shell_argv(
            clean_serial,
            ["cmd", "role", "add-role-holder", "--user", "0", role_id, pkg],
            operation="android.set_default_role",
            check_cli_error=True,
        )
        rec = make_evidence(
            operation="android_set_default_role",
            subject={"kind": "android_device", "serial": clean_serial},
            normalized_result={"serial": clean_serial, "role": role, "role_id": role_id, "package_id": pkg, "output": out.strip()},
            provider="superphreak-android-muscle",
            claim_basis=ClaimBasis.OBSERVED,
            coverage=CoverageStatus.COMPLETE,
            mutates_target=True,
        )
        self.ledger.save_evidence(rec)
        return rec

    def audit_app_supply_chain(
        self,
        serial: str,
        *,
        limit: int = 40,
        inspect_trusted_permissions: bool = False,
    ) -> EvidenceRecord:
        """Audit installed third-party apps via fast `pm list packages -3 -i` plus deep permission checks on sideloads."""
        clean_serial = validate_android_serial(serial, "android.audit_supply_chain")
        bounded_limit = max(1, min(200, int(limit)))
        trusted_stores = {
            "com.android.vending",
            "com.sec.android.app.samsungapps",
            "org.fdroid.fdroid",
            "com.looker.droidify",
            "dev.imranr.obtainium",
            "com.android.chrome",
            "com.amazon.venezia",
        }

        fast_installers: dict[str, str | None] = {}
        try:
            fast_installers = self.adb.list_package_installers(clean_serial, scope="third_party")
        except SuperPhreakError:
            fast_installers = {}

        installer_summary: dict[str, int] = {}
        findings: list[dict[str, Any]] = []
        limitations: list[str] = []
        skipped_trusted_perm_checks = 0
        if fast_installers:
            all_pkgs = sorted(fast_installers.keys())
            sideload_pkgs: list[str] = []
            trusted_pkgs: list[str] = []
            for pkg in all_pkgs:
                inst = fast_installers[pkg]
                bucket = _INSTALLER_BUCKETS.get(inst or "", "sideloaded_unknown" if not inst else f"other:{inst}")
                installer_summary[bucket] = installer_summary.get(bucket, 0) + 1
                if inst not in trusted_stores:
                    sideload_pkgs.append(pkg)
                else:
                    trusted_pkgs.append(pkg)
            # Prioritize every sideloaded/untrusted app first; inspect trusted-store apps too when explicitly requested.
            if inspect_trusted_permissions:
                ordered_targets = sideload_pkgs + trusted_pkgs
                deep_targets = ordered_targets[:bounded_limit]
                skipped_trusted_perm_checks = max(0, len(ordered_targets) - len(deep_targets))
            else:
                deep_targets = sideload_pkgs[:bounded_limit]
                skipped_trusted_perm_checks = len(trusted_pkgs) + max(0, len(sideload_pkgs) - len(deep_targets))
            for pkg in deep_targets:
                info = self.adb.inspect_package(clean_serial, pkg)
                inst = fast_installers.get(pkg) or info.get("installer")
                sideloaded = inst not in trusted_stores
                high_risk_granted = [
                    r for r in info["risky_permissions"] if r["state"] == "granted" and r["risk_level"] == "high"
                ]
                if sideloaded or high_risk_granted:
                    findings.append(
                        {
                            "package_id": pkg,
                            "version_name": info.get("version_name"),
                            "installer": inst or "unknown/sideloaded",
                            "sideloaded": sideloaded,
                            "high_risk_granted_permissions": high_risk_granted,
                        }
                    )
            inspected_total = len(all_pkgs)
            deep_inspected = len(deep_targets)
            if skipped_trusted_perm_checks > 0:
                limitations.append(
                    f"{skipped_trusted_perm_checks} app(s) were verified by installer source via fast 'pm list packages -3 -i' "
                    "without per-app dumpsys permission inspection; pass inspect_trusted_permissions=True or inspect individual packages for full granted-permission coverage."
                )
        else:
            # Fallback for mocks/older ROMs without `pm list packages -3 -i` installer output
            third_party = self.adb.list_packages(clean_serial, scope="third_party", feeds=self.feeds)
            for p in third_party[:bounded_limit]:
                info = self.adb.inspect_package(clean_serial, p.package_id)
                installer = info.get("installer")
                bucket = _INSTALLER_BUCKETS.get(installer or "", "sideloaded_unknown" if not installer else f"other:{installer}")
                installer_summary[bucket] = installer_summary.get(bucket, 0) + 1
                sideloaded = installer not in trusted_stores
                high_risk_granted = [
                    r for r in info["risky_permissions"] if r["state"] == "granted" and r["risk_level"] == "high"
                ]
                if sideloaded or high_risk_granted:
                    findings.append(
                        {
                            "package_id": p.package_id,
                            "version_name": info.get("version_name"),
                            "installer": installer or "unknown/sideloaded",
                            "sideloaded": sideloaded,
                            "high_risk_granted_permissions": high_risk_granted,
                        }
                    )
            inspected_total = min(len(third_party), bounded_limit)
            deep_inspected = inspected_total
            if len(third_party) > bounded_limit:
                skipped_trusted_perm_checks = len(third_party) - bounded_limit
                limitations.append(f"Limited inspection to {bounded_limit} of {len(third_party)} third-party packages.")

        rec = make_evidence(
            operation="android_audit_supply_chain",
            subject={"kind": "android_device", "serial": clean_serial},
            normalized_result={
                "serial": clean_serial,
                "inspected_count": inspected_total,
                "deep_inspected_count": deep_inspected,
                "skipped_permission_check_count": skipped_trusted_perm_checks,
                "installer_summary": installer_summary,
                "flagged_count": len(findings),
                "flagged_apps": findings,
            },
            provider="superphreak-android-muscle",
            claim_basis=ClaimBasis.OBSERVED,
            coverage=CoverageStatus.PARTIAL if limitations else CoverageStatus.COMPLETE,
            mutates_target=False,
            limitations=limitations,
        )
        self.ledger.save_evidence(rec)
        return rec

    def fix_common_glitch(
        self,
        serial: str,
        glitch_id: str,
        *,
        dry_run: bool = True,
    ) -> EvidenceRecord:
        """One-click safe recovery for common everyday Android glitches (stuck downloads, Play Store pending, notification storm, DNS rescue, media rescan)."""
        clean_serial = validate_android_serial(serial, "android.fix_glitch")
        gid = str(glitch_id or "").strip().lower()
        if gid not in COMMON_ANDROID_GLITCHES:
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="android.fix_glitch",
                message=f"Unknown glitch_id '{glitch_id}'. Choose from: {', '.join(sorted(COMMON_ANDROID_GLITCHES))}",
            )

        spec = COMMON_ANDROID_GLITCHES[gid]
        planned_steps: list[dict[str, Any]] = []
        if gid == "stuck_downloads":
            planned_steps = [
                {"step": "force_stop", "target": "com.android.providers.downloads", "description": "Restart stalled Android Download Manager"},
                {"step": "force_stop", "target": "com.android.providers.downloads.ui", "description": "Restart Downloads UI queue"},
                {"step": "force_stop", "target": "com.android.vending", "description": "Restart Google Play Store queue"},
                {"step": "trim_caches", "target": "2G", "description": "Trim OS transient staging caches (keeps accounts & downloaded files)"},
            ]
        elif gid == "play_store_pending":
            planned_steps = [
                {"step": "force_stop", "target": "com.android.vending", "description": "Force-stop hung Google Play Store"},
                {"step": "force_stop", "target": "com.android.providers.downloads", "description": "Reset background download queue"},
                {"step": "trim_caches", "target": "2G", "description": "Trim Play Store & system staging caches"},
            ]
        elif gid == "notification_storm":
            third_party = {p.package_id for p in self.adb.list_packages(clean_serial, scope="third_party", feeds=self.feeds)}
            notif = self.audit_notifications(clean_serial).normalized_result
            offenders = [a["package_id"] for a in notif["apps"] if a["package_id"] in third_party and a["active_notifications"] >= 3]
            planned_steps = [
                {"step": "force_stop", "target": pkg, "description": f"Quiet runaway notifications from {pkg}"}
                for pkg in offenders
            ]
        elif gid == "private_dns_rescue":
            cur_mode = self.adb.read_setting(clean_serial, "global", "private_dns_mode")
            cur_host = self.adb.read_setting(clean_serial, "global", "private_dns_specifier")
            planned_steps = [
                {
                    "step": "reset_private_dns",
                    "target": "global/private_dns_mode",
                    "prior_mode": cur_mode,
                    "prior_host": cur_host,
                    "description": f"Switch Private DNS from '{cur_mode or 'unset'}' ({cur_host or 'none'}) back to Automatic ('opportunistic') with Undo",
                }
            ]
        elif gid == "media_rescan":
            planned_steps = [
                {"step": "broadcast_media_scan", "target": "file:///sdcard/DCIM", "description": "Poke MediaStore to index Camera photos/videos"},
                {"step": "broadcast_media_scan", "target": "file:///sdcard/Download", "description": "Poke MediaStore to index Downloads folder"},
            ]

        if dry_run:
            rec = make_evidence(
                operation="android_fix_glitch",
                subject={"kind": "android_device", "serial": clean_serial, "glitch_id": gid},
                normalized_result={
                    "serial": clean_serial,
                    "glitch_id": gid,
                    "title": spec["title"],
                    "plain_summary": spec["plain_summary"],
                    "dry_run": True,
                    "planned_steps": planned_steps,
                },
                provider="superphreak-android-muscle",
                claim_basis=ClaimBasis.DERIVED,
                coverage=CoverageStatus.COMPLETE,
                mutates_target=False,
            )
            self.ledger.save_evidence(rec)
            return rec

        if gid == "private_dns_rescue":
            ui_rec = self.apply_ui_tweaks(clean_serial, private_dns="auto")
            rec = make_evidence(
                operation="android_fix_glitch",
                subject={"kind": "android_device", "serial": clean_serial, "glitch_id": gid},
                normalized_result={
                    "serial": clean_serial,
                    "glitch_id": gid,
                    "title": spec["title"],
                    "dry_run": False,
                    "status": ui_rec.normalized_result.get("status", "completed"),
                    "tx_id": ui_rec.normalized_result.get("tx_id"),
                    "undo_artifacts": ui_rec.normalized_result.get("undo_artifacts"),
                    "steps_executed": planned_steps,
                },
                provider="superphreak-android-muscle",
                claim_basis=ClaimBasis.OBSERVED,
                coverage=ui_rec.coverage,
                mutates_target=ui_rec.mutates_target,
            )
            self.ledger.save_evidence(rec)
            return rec

        executed_steps: list[dict[str, Any]] = []
        errors: list[dict[str, str]] = []
        for st in planned_steps:
            kind = st["step"]
            tgt = str(st["target"])
            try:
                if kind == "force_stop":
                    pkg = _validate_pkg(tgt, "android.fix_glitch")
                    self.adb.run_shell_argv(
                        clean_serial, ["am", "force-stop", pkg], operation="android.fix_glitch", check_cli_error=True
                    )
                elif kind == "trim_caches":
                    self.adb.trim_caches(clean_serial, tgt)
                elif kind == "broadcast_media_scan":
                    if tgt not in {"file:///sdcard/DCIM", "file:///sdcard/Download"}:
                        raise SuperPhreakError(ErrorCategory.PATH_SAFETY_VIOLATION, "android.fix_glitch", f"Refusing media scan URI '{tgt}'.")
                    self.adb.run_shell_argv(
                        clean_serial,
                        ["am", "broadcast", "-a", "android.intent.action.MEDIA_SCANNER_SCAN_FILE", "-d", tgt],
                        operation="android.fix_glitch",
                        check_cli_error=True,
                    )
                executed_steps.append({**st, "status": "applied"})
            except SuperPhreakError as exc:
                errors.append({"target": tgt, "error": exc.message})

        status = "completed" if not errors else ("partial_failure" if executed_steps else "failed")
        rec = make_evidence(
            operation="android_fix_glitch",
            subject={"kind": "android_device", "serial": clean_serial, "glitch_id": gid},
            normalized_result={
                "serial": clean_serial,
                "glitch_id": gid,
                "title": spec["title"],
                "dry_run": False,
                "status": status,
                "executed_count": len(executed_steps),
                "steps_executed": executed_steps,
                "errors": errors,
            },
            provider="superphreak-android-muscle",
            claim_basis=ClaimBasis.OBSERVED,
            coverage=CoverageStatus.COMPLETE if not errors else CoverageStatus.PARTIAL,
            mutates_target=bool(executed_steps),
        )
        self.ledger.save_evidence(rec)
        return rec

    def dump_ui_tree(self, serial: str) -> EvidenceRecord:
        """Dump current Android screen accessibility/UI tree via `uiautomator dump` for OEM toggle automation."""
        clean_serial = validate_android_serial(serial, "android.dump_ui_tree")
        out = self.adb._run_device(clean_serial, ["shell", "uiautomator", "dump", "/dev/tty"], operation="android.dump_ui_tree")
        xml_start = out.find("<?xml")
        if xml_start == -1:
            xml_start = out.find("<hierarchy")
        elements: list[dict[str, Any]] = []
        if xml_start != -1:
            xml_end = out.rfind("</hierarchy>")
            xml_text = out[xml_start : xml_end + len("</hierarchy>")] if xml_end != -1 else out[xml_start:]
            try:
                root = ET.fromstring(xml_text)
                for node in root.iter("node"):
                    txt = node.attrib.get("text") or ""
                    desc = node.attrib.get("content-desc") or ""
                    if txt or desc or node.attrib.get("clickable") == "true":
                        elements.append(
                            {
                                "text": txt,
                                "content_desc": desc,
                                "resource_id": node.attrib.get("resource-id", ""),
                                "bounds": node.attrib.get("bounds", ""),
                                "clickable": node.attrib.get("clickable") == "true",
                                "checked": node.attrib.get("checked") == "true",
                            }
                        )
            except ET.ParseError:
                pass
        rec = make_evidence(
            operation="android_dump_ui_tree",
            subject={"kind": "android_device", "serial": clean_serial},
            normalized_result={"serial": clean_serial, "element_count": len(elements), "elements": elements[:150]},
            provider="superphreak-android-muscle",
            claim_basis=ClaimBasis.OBSERVED,
            coverage=CoverageStatus.COMPLETE if elements else CoverageStatus.PARTIAL,
            mutates_target=False,
        )
        self.ledger.save_evidence(rec)
        return rec

    # ---------------- v0.6.0: INSPECTABLE CORE VAULT, PHOTOS & MEDIA, TEXTS & SMS ----------------

    def _backup_manifest_path(self, clean_serial: str) -> Path:
        return self.ledger.state_dir / "backups" / _safe_serial_dir_segment(clean_serial) / "backup_manifest.json"

    def _load_backup_manifest(self, clean_serial: str) -> dict[str, dict[str, Any]]:
        mpath = self._backup_manifest_path(clean_serial)
        if not mpath.exists():
            return {}
        try:
            raw = json.loads(mpath.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                return {str(k): v for k, v in raw.items() if isinstance(v, dict)}
        except (OSError, json.JSONDecodeError):
            pass
        return {}

    def _record_backup_manifest(self, clean_serial: str, entries: list[dict[str, Any]]) -> Path:
        mpath = self._backup_manifest_path(clean_serial)
        mpath.parent.mkdir(parents=True, exist_ok=True)
        cur = self._load_backup_manifest(clean_serial)
        now_iso = datetime.now(timezone.utc).isoformat()
        for item in entries:
            dpath = str(item.get("device_path") or "").strip()
            if not dpath:
                continue
            cur[dpath] = {
                "device_path": dpath,
                "local_path": str(item.get("local_path") or ""),
                "sha256": str(item.get("sha256") or ""),
                "size_bytes": int(item.get("size_bytes") or 0),
                "backed_up_at": now_iso,
            }
        tmp = mpath.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(cur, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        tmp.replace(mpath)
        return mpath

    def _hash_phone_files(self, clean_serial: str, paths: list[str], operation: str) -> dict[str, str]:
        """Compute on-device SHA-256 digests for allowlisted /sdcard files in safe quoted chunks (partial-exit tolerant)."""
        out_hashes: dict[str, str] = {}
        chunk_size = 20
        for i in range(0, len(paths), chunk_size):
            chunk = [_validate_sdcard_media_path(p, operation) for p in paths[i : i + chunk_size]]
            if not chunk:
                continue
            quoted = " ".join(android_shell_quote(p, operation) for p in chunk)
            try:
                raw = self.adb._run_device(
                    clean_serial,
                    ["shell", f"sha256sum -- {quoted} 2>/dev/null"],
                    operation=operation,
                    timeout_s=60.0,
                    allow_nonzero=True,
                )
            except SuperPhreakError:
                continue
            for ln in raw.splitlines():
                m = _SHA256_LINE_RE.match(ln.rstrip("\r\n"))
                if m:
                    out_hashes[m.group(2)] = m.group(1).lower()
        return out_hashes

    def inspect_core_vault(
        self,
        serial: str,
        *,
        declared_capabilities: list[str] | None = None,
    ) -> EvidenceRecord:
        """Inspect every Brick Guard hard-locked package, toggleable capability shield, and installed launcher."""
        clean_serial = validate_android_serial(serial, "android.inspect_core_vault")
        installed_set, enabled_set, _ = self._get_live_pkg_sets(clean_serial)
        active_caps = set(declared_capabilities) if declared_capabilities is not None else set(_DEFAULT_ANDROID_CAPABILITIES)

        hard_locked: list[dict[str, Any]] = []
        for pkg, reason in sorted(HARD_PROTECTED_PACKAGES.items()):
            if pkg in installed_set:
                hard_locked.append(
                    {
                        "package_id": pkg,
                        "reason": reason,
                        "enabled": pkg in enabled_set,
                        "category": "hard_boot_core",
                    }
                )

        capability_shields: list[dict[str, Any]] = []
        cap_protected_unique: set[str] = set()
        for cap_id, spec in sorted(CAPABILITY_DEPENDENCY_GRAPH.items()):
            if spec.get("os") != "android":
                continue
            defined = list(spec.get("protected_packages") or [])
            installed_pkgs: list[dict[str, Any]] = []
            for pkg in defined:
                if pkg in installed_set:
                    installed_pkgs.append(
                        {
                            "package_id": pkg,
                            "enabled": pkg in enabled_set,
                            "hard_locked": pkg in HARD_PROTECTED_PACKAGES,
                        }
                    )
                    if cap_id in active_caps:
                        cap_protected_unique.add(pkg)
            capability_shields.append(
                {
                    "capability_id": cap_id,
                    "description": str(spec.get("description") or ""),
                    "active": cap_id in active_caps,
                    "installed_count": len(installed_pkgs),
                    "total_defined_count": len(defined),
                    "installed_packages": installed_pkgs,
                }
            )

        installed_launchers = sorted(pkg for pkg in ALL_KNOWN_LAUNCHERS if pkg in installed_set)
        enabled_launchers = [pkg for pkg in installed_launchers if pkg in enabled_set]
        launchers = [
            {
                "package_id": pkg,
                "enabled": pkg in enabled_set,
                "is_sole_enabled_launcher": pkg in enabled_launchers and len(enabled_launchers) == 1,
            }
            for pkg in installed_launchers
        ]

        all_protected_unique = {x["package_id"] for x in hard_locked} | cap_protected_unique | set(enabled_launchers)
        rec = make_evidence(
            operation="android_inspect_core_vault",
            subject={"kind": "android_device", "serial": clean_serial},
            normalized_result={
                "serial": clean_serial,
                "active_capabilities": sorted(active_caps),
                "hard_locked_installed_count": len(hard_locked),
                "total_catalog_hard_locked": len(HARD_PROTECTED_PACKAGES),
                "capability_protected_installed_count": len(cap_protected_unique),
                "launcher_installed_count": len(launchers),
                "total_protected_unique_count": len(all_protected_unique),
                "hard_locked": hard_locked,
                "capability_shields": capability_shields,
                "launchers": launchers,
            },
            provider="superphreak-android-muscle",
            claim_basis=ClaimBasis.OBSERVED,
            coverage=CoverageStatus.COMPLETE,
            mutates_target=False,
        )
        self.ledger.save_evidence(rec)
        return rec

    def inspect_protected_package(
        self,
        serial: str,
        package_id: str,
        *,
        declared_capabilities: list[str] | None = None,
    ) -> EvidenceRecord:
        """Deep read-only inspection of any Android package (including Brick Guard protected core packages)."""
        clean_serial = validate_android_serial(serial, "android.inspect_protected_package")
        pkg = _validate_inspect_pkg(package_id, "android.inspect_protected_package")
        active_caps = set(declared_capabilities) if declared_capabilities is not None else set(_DEFAULT_ANDROID_CAPABILITIES)

        pkg_info = self.adb.inspect_package(clean_serial, pkg)
        hard_locked = pkg in HARD_PROTECTED_PACKAGES
        cap_locks: list[dict[str, Any]] = []
        for cap_id, spec in sorted(CAPABILITY_DEPENDENCY_GRAPH.items()):
            if spec.get("os") != "android":
                continue
            if pkg in (spec.get("protected_packages") or []):
                cap_locks.append(
                    {
                        "capability_id": cap_id,
                        "description": str(spec.get("description") or ""),
                        "active": cap_id in active_caps,
                    }
                )
        is_launcher = pkg in ALL_KNOWN_LAUNCHERS
        blocked_by_active_cap = any(c["active"] for c in cap_locks)
        bloat_info = self.feeds.classify_bloat(pkg)

        rec = make_evidence(
            operation="android_inspect_protected_package",
            subject={"kind": "android_package", "serial": clean_serial, "package_id": pkg},
            normalized_result={
                "serial": clean_serial,
                **pkg_info,
                "hard_locked": hard_locked,
                "hard_lock_reason": HARD_PROTECTED_PACKAGES.get(pkg),
                "capability_locks": cap_locks,
                "is_launcher": is_launcher,
                "protected_active": bool(hard_locked or blocked_by_active_cap or is_launcher),
                "bloat_classification": bloat_info,
                "granted_count": len(pkg_info.get("granted_permissions") or []),
                "requested_count": len(pkg_info.get("requested_permissions") or []),
                "risky_count": len(pkg_info.get("risky_permissions") or []),
            },
            provider="superphreak-android-muscle",
            claim_basis=ClaimBasis.OBSERVED,
            coverage=CoverageStatus.COMPLETE,
            mutates_target=False,
        )
        self.ledger.save_evidence(rec)
        return rec

    def _query_phone_media_items(self, clean_serial: str) -> tuple[list[dict[str, Any]], list[str]]:
        """Query live Android MediaStore for user images & videos using Android-15-safe columns."""
        items: list[dict[str, Any]] = []
        limitations: list[str] = []
        outside_allowlist_count = 0

        def _parse_rows(uri: str, projection: str, rx: re.Pattern[str], media_kind: str) -> None:
            nonlocal outside_allowlist_count
            try:
                raw = self.adb.run_shell_argv(
                    clean_serial,
                    ["content", "query", "--uri", uri, "--projection", projection],
                    operation="android.audit_media",
                    timeout_s=45.0,
                    check_cli_error=True,
                )
            except SuperPhreakError as exc:
                limitations.append(f"MediaStore {media_kind} query unavailable: {exc.message}")
                return
            for line in raw.splitlines():
                m = rx.match(line.strip())
                if not m:
                    continue
                groups = m.groups()
                row_id = groups[0].strip()
                name = groups[1].strip()
                size_raw = groups[2].strip()
                bucket = groups[3].strip()
                date_raw = groups[4].strip()
                rel = groups[5].strip().strip("/")
                if media_kind == "video":
                    dur_raw = groups[6].strip()
                    mime = groups[7].strip()
                    duration_ms = int(dur_raw) if dur_raw.isdigit() else 0
                else:
                    mime = groups[6].strip()
                    duration_ms = 0
                if not name or name == "NULL" or not rel or rel == "NULL":
                    continue
                size_bytes = int(size_raw) if size_raw.isdigit() else 0
                date_mod = int(date_raw) if date_raw.isdigit() else 0
                device_path = f"/sdcard/{rel}/{name}"
                try:
                    device_path = _validate_sdcard_media_path(device_path, "android.audit_media")
                except SuperPhreakError:
                    outside_allowlist_count += 1
                    continue
                bucket_clean = bucket if bucket and bucket != "NULL" else rel.split("/")[-1]
                items.append(
                    {
                        "media_id": row_id,
                        "kind": media_kind,
                        "name": name,
                        "bucket": bucket_clean,
                        "relative_path": f"{rel}/",
                        "device_path": device_path,
                        "size_bytes": size_bytes,
                        "size_mb": round(size_bytes / (1024 * 1024), 2),
                        "date_modified": date_mod,
                        "month": _epoch_sec_to_month(date_mod),
                        "duration_ms": duration_ms,
                        "mime_type": mime if mime != "NULL" else "",
                    }
                )

        _parse_rows(
            "content://media/external/images/media",
            "_id:_display_name:_size:bucket_display_name:date_modified:relative_path:mime_type",
            _IMG_ROW_RE,
            "image",
        )
        _parse_rows(
            "content://media/external/video/media",
            "_id:_display_name:_size:bucket_display_name:date_modified:relative_path:duration:mime_type",
            _VID_ROW_RE,
            "video",
        )
        if outside_allowlist_count > 0:
            limitations.append(
                f"{outside_allowlist_count} MediaStore item(s) outside standard /sdcard media folders were excluded by path-safety policy."
            )
        return items, limitations

    def audit_phone_media(
        self,
        serial: str,
        *,
        include_duplicates: bool = True,
        max_hash_candidates: int = 80,
    ) -> EvidenceRecord:
        """Audit Android photos & videos by album, cross-check local SHA-256 backups, and find byte-identical duplicates."""
        clean_serial = validate_android_serial(serial, "android.audit_media")
        items, limitations = self._query_phone_media_items(clean_serial)
        manifest = self._load_backup_manifest(clean_serial)

        albums_map: dict[str, dict[str, Any]] = {}
        image_count = 0
        video_count = 0
        screenshot_count = 0
        camera_count = 0
        total_bytes = 0
        backed_up_count = 0
        backed_up_bytes = 0

        for it in items:
            sz = it["size_bytes"]
            total_bytes += sz
            if it["kind"] == "image":
                image_count += 1
            else:
                video_count += 1
            b_low = it["bucket"].lower()
            r_low = it["relative_path"].lower()
            if "screenshot" in b_low or "screenshot" in r_low:
                screenshot_count += 1
            if b_low == "camera" or r_low.startswith("dcim/camera"):
                camera_count += 1

            m_entry = manifest.get(it["device_path"])
            is_backed = bool(
                m_entry
                and m_entry.get("local_path")
                and Path(str(m_entry["local_path"])).exists()
                and int(m_entry.get("size_bytes") or 0) == sz
            )
            if is_backed:
                backed_up_count += 1
                backed_up_bytes += sz

            bkey = it["bucket"]
            alb = albums_map.get(bkey)
            if alb is None:
                alb = {
                    "bucket": bkey,
                    "relative_path": it["relative_path"],
                    "image_count": 0,
                    "video_count": 0,
                    "total_count": 0,
                    "total_bytes": 0,
                    "backed_up_count": 0,
                    "backed_up_paths": [],
                    "sample_paths": [],
                }
                albums_map[bkey] = alb
            alb["total_count"] += 1
            alb["total_bytes"] += sz
            if it["kind"] == "image":
                alb["image_count"] += 1
            else:
                alb["video_count"] += 1
            if is_backed:
                alb["backed_up_count"] += 1
                if len(alb["backed_up_paths"]) < 50:
                    alb["backed_up_paths"].append(it["device_path"])
            if len(alb["sample_paths"]) < 40:
                alb["sample_paths"].append(it["device_path"])

        albums = sorted(albums_map.values(), key=lambda a: (-a["total_bytes"], -a["total_count"], a["bucket"].lower()))
        for alb in albums:
            alb["total_mb"] = round(alb["total_bytes"] / (1024 * 1024), 2)

        duplicate_groups: list[dict[str, Any]] = []
        duplicate_reclaim_bytes = 0
        duplicate_extra_files = 0
        if include_duplicates and items:
            by_size: dict[int, list[dict[str, Any]]] = {}
            for it in items:
                if it["size_bytes"] >= 1024:
                    by_size.setdefault(it["size_bytes"], []).append(it)
            cand_groups = [grp for grp in by_size.values() if len(grp) >= 2]
            cand_groups.sort(key=lambda g: -((len(g) - 1) * g[0]["size_bytes"]))
            to_hash: list[str] = []
            seen_h: set[str] = set()
            cap = max(2, min(200, int(max_hash_candidates)))
            for grp in cand_groups:
                if len(to_hash) >= cap:
                    break
                for it in grp:
                    if it["device_path"] not in seen_h and len(to_hash) < cap:
                        seen_h.add(it["device_path"])
                        to_hash.append(it["device_path"])
            hashes = self._hash_phone_files(clean_serial, to_hash, "android.audit_media") if to_hash else {}
            by_hash: dict[tuple[int, str], list[dict[str, Any]]] = {}
            for grp in cand_groups:
                for it in grp:
                    h = hashes.get(it["device_path"])
                    if h:
                        by_hash.setdefault((it["size_bytes"], h), []).append(it)
            for (sz, digest), dgrp in by_hash.items():
                if len(dgrp) < 2:
                    continue
                # Prefer keeping Camera/DCIM copy, then earliest modified, then shortest path.
                dgrp.sort(
                    key=lambda x: (
                        0 if x["relative_path"].lower().startswith("dcim/") else 1,
                        x["date_modified"] or 10**18,
                        len(x["device_path"]),
                        x["device_path"],
                    )
                )
                keep = dgrp[0]
                dupes = dgrp[1:]
                reclaim = sz * len(dupes)
                duplicate_reclaim_bytes += reclaim
                duplicate_extra_files += len(dupes)
                duplicate_groups.append(
                    {
                        "sha256": digest,
                        "size_bytes": sz,
                        "size_mb": round(sz / (1024 * 1024), 2),
                        "count": len(dgrp),
                        "reclaimable_bytes": reclaim,
                        "reclaimable_mb": round(reclaim / (1024 * 1024), 2),
                        "keep_path": keep["device_path"],
                        "keep_bucket": keep["bucket"],
                        "duplicate_paths": [d["device_path"] for d in dupes],
                    }
                )
            duplicate_groups.sort(key=lambda g: (-g["reclaimable_bytes"], g["keep_path"]))

        rec = make_evidence(
            operation="android_audit_phone_media",
            subject={"kind": "android_device", "serial": clean_serial},
            normalized_result={
                "serial": clean_serial,
                "total_files": len(items),
                "image_count": image_count,
                "video_count": video_count,
                "screenshot_count": screenshot_count,
                "camera_count": camera_count,
                "total_bytes": total_bytes,
                "total_mb": round(total_bytes / (1024 * 1024), 2),
                "total_gb": round(total_bytes / (1024 * 1024 * 1024), 2),
                "backed_up_files_count": backed_up_count,
                "backed_up_mb": round(backed_up_bytes / (1024 * 1024), 2),
                "album_count": len(albums),
                "albums": albums[:30],
                "duplicate_group_count": len(duplicate_groups),
                "duplicate_extra_files": duplicate_extra_files,
                "duplicate_reclaimable_mb": round(duplicate_reclaim_bytes / (1024 * 1024), 2),
                "duplicate_groups": duplicate_groups[:25],
            },
            provider="superphreak-android-muscle",
            claim_basis=ClaimBasis.OBSERVED,
            coverage=CoverageStatus.COMPLETE if not limitations else CoverageStatus.PARTIAL,
            mutates_target=False,
            limitations=limitations,
        )
        self.ledger.save_evidence(rec)
        return rec

    def sync_media_album(
        self,
        serial: str,
        *,
        bucket: str | None = None,
        paths: list[str] | None = None,
        organize_by_month: bool = True,
        strip_exif_copies: bool = False,
        limit: int = 50,
        progress_cb: Callable[[int, int, str, str], None] | None = None,
    ) -> EvidenceRecord:
        """Incrementally back up a phone photo/video album or path list to PC with SHA-256 verification and optional EXIF-free share copies."""
        clean_serial = validate_android_serial(serial, "android.sync_media_album")
        cap = max(1, min(200, int(limit)))
        target_items: list[dict[str, Any]] = []
        if paths is not None:
            if not isinstance(paths, list) or not paths or not all(isinstance(p, str) and p.strip() for p in paths):
                raise SuperPhreakError(
                    category=ErrorCategory.INVALID_REQUEST,
                    operation="android.sync_media_album",
                    message="paths must be a non-empty list of /sdcard media file paths.",
                )
            for p in paths[:cap]:
                vp = _validate_sdcard_media_path(p, "android.sync_media_album")
                target_items.append({"device_path": vp, "bucket": vp.split("/")[2], "month": "selected", "size_bytes": 0})
        elif bucket and bucket.strip():
            all_items, _ = self._query_phone_media_items(clean_serial)
            wanted = bucket.strip().lower()
            matching = [it for it in all_items if it["bucket"].lower() == wanted]
            if not matching:
                raise SuperPhreakError(
                    category=ErrorCategory.INVALID_REQUEST,
                    operation="android.sync_media_album",
                    message=f"No media files found in album '{bucket}'.",
                )
            matching.sort(key=lambda x: -int(x.get("date_modified") or 0))
            target_items = matching[:cap]
        else:
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="android.sync_media_album",
                message="Provide either a non-empty 'bucket' album name or 'paths' list.",
            )

        manifest = self._load_backup_manifest(clean_serial)
        base_backup_dir = self.ledger.state_dir / "backups" / _safe_serial_dir_segment(clean_serial)
        pulled: list[dict[str, Any]] = []
        skipped: list[dict[str, Any]] = []
        scrubbed_copies: list[dict[str, Any]] = []
        errors: list[dict[str, str]] = []

        total_items = len(target_items)
        for idx, item in enumerate(target_items, start=1):
            dpath = item["device_path"]
            fname = dpath.rsplit("/", 1)[-1]
            if progress_cb is not None:
                progress_cb(idx - 1, total_items, fname, "running")
            existing = manifest.get(dpath)
            exp_sz = int(item.get("size_bytes") or 0)
            if (
                existing
                and existing.get("local_path")
                and Path(str(existing["local_path"])).exists()
                and (exp_sz == 0 or int(existing.get("size_bytes") or 0) == exp_sz)
            ):
                skipped.append({"device_path": dpath, "local_path": existing["local_path"], "sha256": existing.get("sha256")})
                if progress_cb is not None:
                    progress_cb(idx, total_items, fname, "skipped")
                continue

            sub_folder = (
                re.sub(r"[^A-Za-z0-9._-]", "_", item.get("month") or "undated")
                if organize_by_month and item.get("month") and item["month"] != "selected"
                else re.sub(r"[^A-Za-z0-9._-]", "_", item.get("bucket") or "media")
            )
            dest_dir = base_backup_dir / sub_folder
            try:
                pinfo = self.adb.pull_sdcard_file(clean_serial, dpath, dest_dir)
                pulled.append(pinfo)
                if strip_exif_copies and pinfo["local_path"].lower().endswith((".jpg", ".jpeg")):
                    src_file = Path(pinfo["local_path"])
                    raw_jpg = src_file.read_bytes()
                    info = inspect_jpeg_exif(raw_jpg)
                    if info["is_jpeg"] and (info["has_exif"] or info["has_gps"] or info["has_xmp"] or info["has_iptc"] or info["has_comments"]):
                        cleaned_bytes, scrub_sum = strip_jpeg_metadata(raw_jpg)
                        safe_dir = dest_dir / "share_safe"
                        safe_dir.mkdir(parents=True, exist_ok=True)
                        safe_out = safe_dir / f"{src_file.stem}_noexif{src_file.suffix}"
                        safe_out.write_bytes(cleaned_bytes)
                        scrubbed_copies.append(
                            {
                                "source_path": str(src_file),
                                "share_safe_path": str(safe_out),
                                "gps_removed": scrub_sum["gps_removed"],
                                "bytes_removed": scrub_sum["bytes_removed"],
                            }
                        )
                if progress_cb is not None:
                    progress_cb(idx, total_items, fname, "pulled")
            except SuperPhreakError as exc:
                if exc.category == ErrorCategory.PATH_SAFETY_VIOLATION:
                    raise
                errors.append({"path": dpath, "error": exc.message})
                if progress_cb is not None:
                    progress_cb(idx, total_items, fname, "failed")

        manifest_path: str | None = None
        if pulled:
            manifest_path = str(self._record_backup_manifest(clean_serial, pulled))

        rec = make_evidence(
            operation="android_sync_media_album",
            subject={"kind": "android_device", "serial": clean_serial},
            normalized_result={
                "serial": clean_serial,
                "bucket": bucket,
                "backup_root": str(base_backup_dir.resolve()),
                "manifest_path": manifest_path,
                "pulled_count": len(pulled),
                "skipped_already_backed_up": len(skipped),
                "scrubbed_copy_count": len(scrubbed_copies),
                "total_pulled_mb": round(sum(float(x["size_mb"]) for x in pulled), 2),
                "files": pulled,
                "scrubbed_copies": scrubbed_copies,
                "errors": errors,
            },
            provider="superphreak-android-muscle",
            claim_basis=ClaimBasis.OBSERVED,
            coverage=CoverageStatus.COMPLETE if not errors else CoverageStatus.PARTIAL,
            mutates_target=False,
        )
        self.ledger.save_evidence(rec)
        return rec

    def delete_verified_phone_media(
        self,
        serial: str,
        paths: list[str],
        *,
        verified_keep_map: dict[str, str] | None = None,
    ) -> EvidenceRecord:
        """Fail-closed deletion of /sdcard media files: refuses unless EVERY file has a SHA-256-verified PC backup OR surviving duplicate."""
        clean_serial = validate_android_serial(serial, "android.delete_verified_media")
        if not isinstance(paths, list) or not paths or not all(isinstance(p, str) and p.strip() for p in paths):
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="android.delete_verified_media",
                message="paths must be a non-empty list of /sdcard media file paths.",
            )
        clean_paths = [_validate_sdcard_media_path(p, "android.delete_verified_media") for p in paths[:50]]
        delete_set = set(clean_paths)
        keep_map_clean: dict[str, str] = {}
        if verified_keep_map is not None:
            if not isinstance(verified_keep_map, dict):
                raise SuperPhreakError(
                    category=ErrorCategory.INVALID_REQUEST,
                    operation="android.delete_verified_media",
                    message="verified_keep_map must be an object mapping delete_path -> keep_path.",
                )
            for dk, kv in verified_keep_map.items():
                if isinstance(dk, str) and isinstance(kv, str):
                    keep_map_clean[_validate_sdcard_media_path(dk, "android.delete_verified_media")] = _validate_sdcard_media_path(
                        kv, "android.delete_verified_media"
                    )

        # Compute live on-device SHA-256 for every deletion candidate + any claimed surviving duplicate keep copies.
        all_to_hash = list(dict.fromkeys(clean_paths + list(keep_map_clean.values())))
        phone_hashes = self._hash_phone_files(clean_serial, all_to_hash, "android.delete_verified_media")
        manifest = self._load_backup_manifest(clean_serial)

        # Index manifest by sha256 as well so a moved/renamed backed-up copy still proves custody if file exists on PC.
        manifest_by_sha: dict[str, list[dict[str, Any]]] = {}
        for entry in manifest.values():
            sha = str(entry.get("sha256") or "").lower()
            if sha:
                manifest_by_sha.setdefault(sha, []).append(entry)

        verified_proofs: list[dict[str, Any]] = []
        for p in clean_paths:
            live_sha = phone_hashes.get(p)
            if not live_sha:
                raise SuperPhreakError(
                    category=ErrorCategory.BRICK_GUARD_BLOCKED,
                    operation="android.delete_verified_media",
                    message=f"Refusing deletion of '{p}': could not verify live on-device SHA-256 digest.",
                )
            proof: dict[str, Any] | None = None

            # Proof A: SHA-256-verified local PC backup file still exists and matches exact bytes.
            candidates = []
            if p in manifest:
                candidates.append(manifest[p])
            candidates.extend(manifest_by_sha.get(live_sha, []))
            for cand in candidates:
                lpath_str = str(cand.get("local_path") or "")
                if not lpath_str:
                    continue
                lpath = Path(lpath_str)
                if lpath.exists() and lpath.is_file():
                    if compute_sha256_bytes(lpath.read_bytes()) == live_sha:
                        proof = {"path": p, "proof": "pc_backup_sha256", "local_path": str(lpath), "sha256": live_sha}
                        break

            # Proof B: Distinct surviving byte-identical duplicate on phone outside the delete batch.
            if proof is None and p in keep_map_clean:
                keep_p = keep_map_clean[p]
                if keep_p != p and keep_p not in delete_set and phone_hashes.get(keep_p) == live_sha:
                    proof = {"path": p, "proof": "surviving_duplicate_sha256", "keep_path": keep_p, "sha256": live_sha}

            if proof is None:
                raise SuperPhreakError(
                    category=ErrorCategory.BRICK_GUARD_BLOCKED,
                    operation="android.delete_verified_media",
                    message=f"Safety Lock refused deleting '{p}': no SHA-256-verified PC backup or surviving identical copy exists. Back it up first.",
                )
            verified_proofs.append(proof)

        # Every file in the batch passed cryptographic custody proof — now delete and verify absence.
        deleted: list[dict[str, Any]] = []
        errors: list[dict[str, str]] = []
        for pr in verified_proofs:
            p = pr["path"]
            qp = android_shell_quote(p, "android.delete_verified_media")
            try:
                chk = self.adb._run_device(
                    clean_serial,
                    ["shell", f"rm -f -- {qp} && test ! -e {qp} && echo DELETED_OK"],
                    operation="android.delete_verified_media",
                )
                if "DELETED_OK" in chk:
                    deleted.append(pr)
                else:
                    errors.append({"path": p, "error": "File still present after rm."})
            except SuperPhreakError as exc:
                errors.append({"path": p, "error": exc.message})

        # Poke Android MediaStore on DCIM/Pictures so Gallery drops deleted thumbnails cleanly.
        if deleted:
            try:
                self.adb._run_device(
                    clean_serial,
                    ["shell", "am", "broadcast", "-a", "android.intent.action.MEDIA_SCANNER_SCAN_FILE", "-d", "file:///sdcard/DCIM"],
                    operation="android.delete_verified_media",
                )
            except SuperPhreakError:
                pass

        rec = make_evidence(
            operation="android_delete_verified_media",
            subject={"kind": "android_device", "serial": clean_serial},
            normalized_result={
                "serial": clean_serial,
                "deleted_count": len(deleted),
                "deleted": deleted,
                "errors": errors,
                "status": "completed" if not errors else ("partial_failure" if deleted else "failed"),
            },
            provider="superphreak-android-muscle",
            claim_basis=ClaimBasis.OBSERVED,
            coverage=CoverageStatus.COMPLETE if not errors else CoverageStatus.PARTIAL,
            mutates_target=bool(deleted),
        )
        self.ledger.save_evidence(rec)
        return rec

    def _query_sms_messages(
        self,
        clean_serial: str,
        *,
        limit: int = 1500,
    ) -> tuple[list[dict[str, Any]], int, int, list[str]]:
        """Read Android SMS & MMS metadata/messages via read-only `content query` (supports multi-line bodies)."""
        limitations: list[str] = []
        messages: list[dict[str, Any]] = []
        cap = max(1, min(10000, int(limit)))

        try:
            raw_sms = self.adb.run_shell_argv(
                clean_serial,
                [
                    "content",
                    "query",
                    "--uri",
                    "content://sms",
                    "--projection",
                    "_id:thread_id:address:date:type:read:body",
                    "--sort",
                    "date DESC",
                ],
                operation="android.query_sms",
                timeout_s=45.0,
                check_cli_error=True,
            )
            chunks = re.split(r"(?m)(?=^Row:\s+\d+\s+_id=)", raw_sms)
            for chunk in chunks:
                st = chunk.strip()
                if not st.startswith("Row:"):
                    continue
                row_body = re.sub(r"^Row:\s+\d+\s+", "", st, count=1)
                m = _SMS_ROW_RE.match(row_body)
                if not m:
                    continue
                mid, tid, addr, dt_raw, typ, rd_raw, body_txt = m.groups()
                dt_ms = int(dt_raw.strip()) if dt_raw.strip().isdigit() else 0
                messages.append(
                    {
                        "id": mid.strip(),
                        "thread_id": tid.strip(),
                        "address": addr.strip() or "Unknown",
                        "date_ms": dt_ms,
                        "date_iso": _epoch_ms_to_iso(dt_ms),
                        "direction": "out" if typ.strip() == "2" else "in",
                        "read": rd_raw.strip() == "1" or typ.strip() == "2",
                        "body": body_txt.rstrip("\r\n"),
                    }
                )
                if len(messages) >= cap:
                    break
        except SuperPhreakError as exc:
            limitations.append(f"SMS query unavailable: {exc.message}")

        mms_count = 0
        mms_bytes = 0
        try:
            raw_mms = self.adb.run_shell_argv(
                clean_serial,
                ["content", "query", "--uri", "content://mms", "--projection", "_id:thread_id:date:m_size"],
                operation="android.query_sms",
                timeout_s=30.0,
                check_cli_error=True,
            )
            for line in raw_mms.splitlines():
                mm = _MMS_ROW_RE.match(line.strip())
                if not mm:
                    continue
                mms_count += 1
                msz = mm.group(4).strip()
                if msz.isdigit():
                    mms_bytes += int(msz)
        except SuperPhreakError as exc:
            limitations.append(f"MMS query unavailable: {exc.message}")

        return messages, mms_count, mms_bytes, limitations

    def audit_sms_inbox(self, serial: str, *, limit: int = 1500) -> EvidenceRecord:
        """Audit Android SMS/MMS volume, 2FA/OTP clutter, and short-code threads — storing ZERO raw message bodies or unmasked numbers."""
        clean_serial = validate_android_serial(serial, "android.audit_sms")
        messages, mms_count, mms_bytes, limitations = self._query_sms_messages(clean_serial, limit=limit)
        summary = summarize_messages(
            messages,
            mms_count=mms_count,
            mms_bytes=mms_bytes,
            source_label=f"android:{clean_serial}",
        )
        summary["serial"] = clean_serial
        summary["android_write_note"] = (
            "Android restricts SMS deletion to your default Messaging app (ROLE_SMS). "
            "SuperPhreak gives you instant local search, 2FA/OTP clutter triage, and portable HTML/JSON/CSV/Markdown archive export without touching your inbox."
        )
        rec = make_evidence(
            operation="android_audit_sms_inbox",
            subject={"kind": "android_device", "serial": clean_serial},
            normalized_result=summary,
            provider="superphreak-android-muscle",
            claim_basis=ClaimBasis.OBSERVED,
            coverage=CoverageStatus.COMPLETE if not limitations else CoverageStatus.PARTIAL,
            mutates_target=False,
            limitations=limitations,
        )
        self.ledger.save_evidence(rec)
        return rec

    def search_sms_messages(
        self,
        serial: str,
        *,
        query: str = "",
        thread_id: str | None = None,
        otp_only: bool = False,
        reveal_addresses: bool = False,
        limit: int = 80,
    ) -> dict[str, Any]:
        """Ephemeral local-only SMS full-text search — NEVER written to EvidenceLedger or SSE traces."""
        clean_serial = validate_android_serial(serial, "android.search_sms")
        q_low = str(query or "").strip().lower()
        tid_filter = str(thread_id).strip() if thread_id is not None and str(thread_id).strip() else None
        cap = max(1, min(500, int(limit)))

        messages, _, _, limitations = self._query_sms_messages(clean_serial, limit=3000)
        matched: list[dict[str, Any]] = []
        for m in messages:
            if tid_filter is not None and str(m.get("thread_id") or "") != tid_filter:
                continue
            otp_flag = is_otp_message(str(m.get("address") or ""), str(m.get("body") or ""))
            if otp_only and not otp_flag:
                continue
            if q_low:
                hay = f"{m.get('address', '')} {m.get('body', '')}".lower()
                if q_low not in hay:
                    continue
            matched.append(
                {
                    "id": m["id"],
                    "thread_id": m["thread_id"],
                    "address": m["address"] if reveal_addresses else mask_address(m["address"]),
                    "date_ms": m["date_ms"],
                    "date_iso": m["date_iso"],
                    "direction": m["direction"],
                    "read": m["read"],
                    "is_otp": otp_flag,
                    "body": m["body"],
                }
            )

        return {
            "serial": clean_serial,
            "query": query,
            "thread_id": tid_filter,
            "otp_only": otp_only,
            "addresses_masked": not reveal_addresses,
            "match_count": len(matched),
            "returned_count": min(len(matched), cap),
            "messages": matched[:cap],
            "limitations": limitations,
        }

    def export_sms_archive(
        self,
        serial: str,
        *,
        fmt: str = "html",
        thread_id: str | None = None,
        query: str = "",
        reveal_addresses: bool = True,
        limit: int = 5000,
    ) -> EvidenceRecord:
        """Export local SMS conversations into a portable HTML/JSON/CSV/Markdown file (saving ONLY file metadata to ledger)."""
        clean_serial = validate_android_serial(serial, "android.export_sms")
        q_low = str(query or "").strip().lower()
        tid_filter = str(thread_id).strip() if thread_id is not None and str(thread_id).strip() else None

        messages, _, _, limitations = self._query_sms_messages(clean_serial, limit=max(1, min(10000, int(limit))))
        sms_errors = [lim for lim in limitations if lim.startswith("SMS query unavailable")]
        if sms_errors:
            raise SuperPhreakError(
                category=ErrorCategory.UNREADABLE_OUTPUT,
                operation="android.export_sms",
                message=sms_errors[0],
            )
        selected: list[dict[str, Any]] = []
        for m in messages:
            if tid_filter is not None and str(m.get("thread_id") or "") != tid_filter:
                continue
            if q_low and q_low not in f"{m.get('address', '')} {m.get('body', '')}".lower():
                continue
            row = dict(m)
            if not reveal_addresses:
                row["address"] = mask_address(str(row.get("address") or ""))
            selected.append(row)

        raw_bytes, ext = render_sms_export(
            selected,
            fmt=fmt,
            title=f"SuperPhreak Text Archive ({clean_serial})",
        )
        out_dir = self.ledger.state_dir / "exports" / "sms"
        out_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        out_path = (out_dir / f"sms-{_safe_serial_dir_segment(clean_serial)}-{stamp}.{ext}").resolve()
        out_path.write_bytes(raw_bytes)

        rec = make_evidence(
            operation="android_export_sms_archive",
            subject={"kind": "android_device", "serial": clean_serial},
            normalized_result={
                "serial": clean_serial,
                "format": ext,
                "export_path": str(out_path),
                "message_count": len(selected),
                "size_bytes": len(raw_bytes),
                "sha256": compute_sha256_bytes(raw_bytes),
                "addresses_masked": not reveal_addresses,
            },
            provider="superphreak-android-muscle",
            claim_basis=ClaimBasis.OBSERVED,
            coverage=CoverageStatus.COMPLETE if not limitations else CoverageStatus.PARTIAL,
            mutates_target=False,
            limitations=limitations,
        )
        self.ledger.save_evidence(rec)
        return rec
