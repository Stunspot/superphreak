"""Localhost-only 127.0.0.1 HTTP server for the live SuperPhreak Control Deck (CSRF & DNS-rebinding hardened)."""

from __future__ import annotations

import base64
import json
import queue
import re
import tempfile
import threading
import webbrowser
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from superphreak.application.audit import audit_android_device, audit_ios_device, list_connected_devices
from superphreak.application.doctor import run_doctor
from superphreak.application.remediate import plan_remediation, undo_transaction
from superphreak.deck.qr_svg import OneShotProfileDropServer
from superphreak.deck.signal_graph import (
    SignalEventBroker,
    build_android_signal_graph,
    build_artifact_signal_graph,
    build_sample_signal_graph,
    humanize_package,
)
from superphreak.domain.brick_guard import list_capabilities
from superphreak.domain.errors import ErrorCategory, SuperPhreakError
from superphreak.domain.evidence import compute_sha256_bytes
from superphreak.domain.profiles import DeviceManifest, get_preset_manifest, list_presets
from superphreak.domain.recipes import list_recipes
from superphreak.engines.android_muscle import (
    COMMON_ANDROID_GLITCHES,
    STATUS_BAR_ICONS,
    AndroidMuscle,
    extract_ui_tweak_kwargs,
)
from superphreak.engines.ios_jb_muscle import IosJailbreakMuscle
from superphreak.engines.ios_muscle import IosMuscle
from superphreak.engines.tools_manager import ANDROID_FOSS_KIT, CLEAN_FOSS_SWAPS, HOST_TOOL_SPECS, ToolsManager
from superphreak.ledger.store import EvidenceLedger
from superphreak.parsers.apk_static import inspect_apk_static
from superphreak.parsers.feeds import KNOWN_COMMUNITY_FEEDS, default_feed_registry
from superphreak.parsers.ios_backup import inspect_ios_backup
from superphreak.parsers.ios_ips import inspect_ios_ips
from superphreak.parsers.ios_mobileconfig import DNS_PRESETS, build_dns_mobileconfig, inspect_mobileconfig
from superphreak.parsers.ios_privacy_report import audit_ios_privacy_report
from superphreak.parsers.ios_sms import inspect_ios_backup_sms, mask_address, render_sms_export
from superphreak.parsers.pcap_dns import inspect_pcap_trackers
from superphreak.parsers.photo_exif import inspect_photo_file, strip_jpeg_metadata
from superphreak.providers.adb_provider import AdbProvider

_UI_HTML_PATH = Path(__file__).resolve().parent / "ui.html"
_ALLOWED_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "[::1]", "::1"}
_LOOPBACK_HOST_RE = re.compile(r"^(?:127\.0\.0\.1|localhost|\[::1\])(?::[0-9]{1,5})?\Z")
_UPLOAD_EXTENSIONS = {
    "apk": "apk",
    "ios_privacy_report": "ndjson",
    "pcap": "pcap",
    "ips": "ips",
    "mobileconfig": "mobileconfig",
    "photo": "jpg",
}
_CAGE_ACTION_KINDS = {
    "set_appop",
    "set_standby_bucket",
    "remove_doze_whitelist",
    "add_netpolicy_bg_blacklist",
}
_WINDOWS_RESERVED_STEMS = {
    "con", "prn", "aux", "nul",
    *(f"com{i}" for i in range(1, 10)),
    *(f"lpt{i}" for i in range(1, 10)),
}


def _sanitize_upload_display_name(raw_name: str, kind: str) -> str:
    """Produce a safe, human-readable display name without ever touching path traversal or Windows device names."""
    ext = _UPLOAD_EXTENSIONS.get(kind, "bin")
    fallback = f"dropped.{ext}"
    # Normalize slashes so Windows and POSIX paths strip cleanly to the final segment.
    leaf = raw_name.strip().replace("\\", "/").rsplit("/", 1)[-1]
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", leaf).strip(". ")
    if not cleaned or cleaned in {".", ".."}:
        return fallback
    stem = cleaned.split(".", 1)[0].lower()
    if stem in _WINDOWS_RESERVED_STEMS:
        return fallback
    return cleaned[:120]


def _is_valid_loopback_host(host_header: str | None) -> bool:
    if not host_header:
        return False
    return bool(_LOOPBACK_HOST_RE.match(host_header.strip().lower()))


def _is_valid_loopback_origin(origin_header: str | None) -> bool:
    if not origin_header:
        return True
    parsed = urlparse(origin_header.strip())
    if parsed.scheme != "http":
        return False
    return (parsed.hostname or "").lower() in _ALLOWED_LOOPBACK_HOSTS


def create_deck_server(
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    ledger: EvidenceLedger | None = None,
    adb: AdbProvider | None = None,
) -> ThreadingHTTPServer:
    """Create a localhost-only ThreadingHTTPServer serving the full live SuperPhreak Control Deck."""
    if host not in {"127.0.0.1", "localhost", "::1"}:
        raise SuperPhreakError(
            category=ErrorCategory.INVALID_REQUEST,
            operation="deck.serve",
            message=f"Refusing non-loopback Deck bind host '{host}'; SuperPhreak Deck is strictly local-only.",
        )
    store = ledger or EvidenceLedger()
    broker = SignalEventBroker()
    ui_bytes = _UI_HTML_PATH.read_bytes()
    _MAX_JSON_BODY = 2 * 1024 * 1024
    _MAX_UPLOAD_JSON_BODY = 22 * 1024 * 1024  # Allows ~16 MiB base64-encoded dropped APK / NDJSON / PCAP
    _MAX_UPLOAD_RAW_BYTES = 16 * 1024 * 1024
    session_lock = threading.Lock()
    session_caged: dict[str, set[str]] = {}
    session_trackers: dict[str, dict[str, Any]] = {}
    session_permissions: dict[str, dict[str, Any]] = {}
    session_core_vault: dict[str, dict[str, Any]] = {}
    session_media: dict[str, dict[str, Any]] = {}
    session_sms: dict[str, dict[str, Any]] = {}
    session_clean: dict[str, dict[str, Any]] = {}
    session_battery: dict[str, dict[str, Any]] = {}
    session_dormant: dict[str, dict[str, Any]] = {}
    session_supply: dict[str, dict[str, Any]] = {}
    session_baselines: dict[str, dict[str, Any]] = {}
    device_busy: dict[str, dict[str, Any]] = {}
    qr_lock = threading.Lock()
    active_qr_drop: dict[str, OneShotProfileDropServer | None] = {"server": None}

    class _DeviceBusyConflict(Exception):
        def __init__(self, active: dict[str, Any]) -> None:
            self.active = active
            super().__init__(f"Device is busy running '{active.get('label', 'an operation')}'.")

    def _begin_device_op(serial: str, op_name: str, label: str, *, total: int = 0) -> dict[str, Any]:
        info = {
            "serial": serial,
            "op": op_name,
            "label": label,
            "done": 0,
            "total": total,
            "detail": "Starting…",
            "started_at": datetime.now(timezone.utc).isoformat(),
        }
        with session_lock:
            existing = device_busy.get(serial)
            if existing is not None:
                raise _DeviceBusyConflict(dict(existing))
            device_busy[serial] = info
        broker.publish("op_progress", {"phase": "start", **info})
        return info

    def _update_device_op(serial: str, *, done: int = 0, total: int = 0, detail: str = "") -> None:
        with session_lock:
            cur = device_busy.get(serial)
            if cur is None:
                return
            cur["done"] = done
            cur["total"] = total
            if detail:
                cur["detail"] = detail
            snap = dict(cur)
        broker.publish("op_progress", {"phase": "step", **snap})

    def _end_device_op(serial: str, *, ok: bool = True, detail: str = "") -> None:
        with session_lock:
            cur = device_busy.pop(serial, None)
        if cur is not None:
            snap = dict(cur)
            if detail:
                snap["detail"] = detail
            broker.publish("op_progress", {"phase": "done" if ok else "error", **snap})

    def _stop_qr_drop() -> None:
        with qr_lock:
            srv = active_qr_drop["server"]
            active_qr_drop["server"] = None
        if srv is not None:
            srv.stop()

    def _run_live_xray_graph(
        *,
        serial: str,
        android: AndroidMuscle,
        feeds: Any,
        tracker_limit: int,
        reuse_cached_trackers: bool,
        use_apk_cache: bool = True,
    ) -> dict[str, Any]:
        _update_device_op(serial, done=1, total=5, detail="Reading phone identity, settings & installed apps…")
        broker.publish("stage", {"stage": "link", "status": "running", "detail": f"Handshaking {serial}"})
        broker.publish("trace", {"stage": "link", "msg": f"adb.audit {serial}"})
        aud = audit_android_device(serial, adb=adb, ledger=store, feeds=feeds).normalized_result

        _update_device_op(serial, done=2, total=5, detail="Checking pre-installed bloat & Brick Guard…")
        broker.publish("stage", {"stage": "sweep", "status": "running", "detail": "Checking OEM bloat, corpses & dormant apps"})
        broker.publish("trace", {"stage": "sweep", "msg": f"oem.sweep {aud.get('package_count', 0)} pkgs"})
        deb = android.debloat_batch(serial, tier="recommended", dry_run=True).normalized_result

        cln: dict[str, Any] | None = None
        bat: dict[str, Any] | None = None
        drm: dict[str, Any] | None = None
        sup: dict[str, Any] | None = None
        if reuse_cached_trackers:
            with session_lock:
                cln = session_clean.get(serial)
                bat = session_battery.get(serial)
                drm = session_dormant.get(serial)
                sup = session_supply.get(serial)
        if cln is None or bat is None or drm is None or sup is None:
            _update_device_op(serial, done=3, total=5, detail="Auditing storage, battery & dormant apps…")
            if cln is None:
                cln = android.deep_clean_scan(serial).normalized_result
            if bat is None:
                bat = android.audit_battery_hogs(serial).normalized_result
            if drm is None:
                drm = android.find_dormant_apps(serial, inactive_days=90).normalized_result
            if sup is None:
                sup = android.audit_app_supply_chain(serial, limit=60).normalized_result
            with session_lock:
                session_clean[serial] = cln
                session_battery[serial] = bat
                session_dormant[serial] = drm
                session_supply[serial] = sup

        perms: dict[str, Any] | None = None
        if reuse_cached_trackers:
            with session_lock:
                perms = session_permissions.get(serial)
        if perms is None:
            _update_device_op(serial, done=3, total=5, detail="Auditing live runtime sensor permissions…")
            broker.publish("trace", {"stage": "bloodhound", "msg": f"permissions.audit {serial}"})
            try:
                perms = android.audit_runtime_permissions(serial).normalized_result
            except SuperPhreakError:
                perms = None
            if perms is not None:
                with session_lock:
                    session_permissions[serial] = perms

        trk: dict[str, Any] | None = None
        if reuse_cached_trackers:
            with session_lock:
                trk = session_trackers.get(serial)
        if trk is None and tracker_limit > 0:
            _update_device_op(serial, done=4, total=5, detail=f"Scanning up to {tracker_limit} APKs for tracking SDKs…")
            broker.publish("stage", {"stage": "bloodhound", "status": "running", "detail": f"Scanning up to {tracker_limit} APKs (cached where unchanged)"})
            broker.publish("trace", {"stage": "bloodhound", "msg": f"bloodhound.dex limit={tracker_limit}"})

            def _on_prog(done: int, total: int, pkg: str, from_cache: bool) -> None:
                _update_device_op(
                    serial,
                    done=done,
                    total=total,
                    detail=f"APK scan {done}/{total}: {pkg}{' (cached)' if from_cache else ''}",
                )
                broker.publish(
                    "scan_progress",
                    {"done": done, "total": total, "package_id": pkg, "cached": from_cache},
                )
                if done == total or done % 5 == 0:
                    broker.publish("trace", {"stage": "bloodhound", "msg": f"dex.scan {done}/{total} ({pkg}{', cached' if from_cache else ''})"})

            trk = android.scan_device_trackers(
                serial, limit=tracker_limit, use_cache=use_apk_cache, progress_cb=_on_prog
            ).normalized_result
            with session_lock:
                session_trackers[serial] = trk

        core_vault: dict[str, Any] | None = None
        media_audit: dict[str, Any] | None = None
        sms_audit: dict[str, Any] | None = None
        if reuse_cached_trackers:
            with session_lock:
                core_vault = session_core_vault.get(serial)
                media_audit = session_media.get(serial)
                sms_audit = session_sms.get(serial)
        if core_vault is None:
            _update_device_op(serial, done=4, total=5, detail="Indexing Protected Core Vault…")
            try:
                core_vault = android.inspect_core_vault(serial).normalized_result
                with session_lock:
                    session_core_vault[serial] = core_vault
            except SuperPhreakError:
                core_vault = None
        if media_audit is None:
            _update_device_op(serial, done=4, total=5, detail="Indexing Photos & exact duplicates…")
            try:
                media_audit = android.audit_phone_media(serial, include_duplicates=True).normalized_result
                with session_lock:
                    session_media[serial] = media_audit
            except SuperPhreakError:
                media_audit = None
        if sms_audit is None:
            _update_device_op(serial, done=5, total=5, detail="Auditing SMS / 2FA clutter counts (local-only)…")
            try:
                sms_audit = android.audit_sms_inbox(serial).normalized_result
                with session_lock:
                    session_sms[serial] = sms_audit
            except SuperPhreakError:
                sms_audit = None

        _update_device_op(serial, done=5, total=5, detail="Building Signal Desk view…")

        broker.publish("stage", {"stage": "guard", "status": "done", "detail": "Brick Guard armed · 0 protected features at risk"})
        tx_total, latest_tx = _latest_tx_summary()
        caged_now = _active_caged_targets(serial)
        with session_lock:
            base_snap = session_baselines.get(serial)
        graph = build_android_signal_graph(
            serial=serial,
            audit=aud,
            debloat_dry=deb,
            clean_scan=cln,
            battery_audit=bat,
            dormant=drm,
            supply_chain=sup,
            trackers=trk,
            permissions=perms,
            core_vault=core_vault,
            media_audit=media_audit,
            sms_audit=sms_audit,
            baseline=base_snap,
            feeds=feeds,
            tx_count=tx_total,
            latest_tx_id=latest_tx,
            caged_targets=caged_now,
            mode="live",
            banner_note=f"LIVE DEVICE X-RAY · {aud.get('identity', {}).get('model', serial)} (Android {aud.get('identity', {}).get('android_version', '?')}) — {len(caged_now)} caged · {tx_total} Undo tx(s).",
        )
        with session_lock:
            if serial not in session_baselines:
                session_baselines[serial] = dict(graph["scorecard"]["after"])
                graph["scorecard"]["before"] = dict(session_baselines[serial])
        broker.set_latest_graph(graph)
        broker.publish("trace", {"stage": "guard", "msg": f"xray.complete nodes={graph['stats']['node_count']} wires={graph['stats']['active_wires']}"})
        return graph

    def _latest_tx_summary() -> tuple[int, str | None]:
        txs = store.list_transactions(limit=50)
        latest_active = next((str(t["tx_id"]) for t in txs if t.get("status") != "rolled_back"), None)
        return store.count_transactions(), latest_active

    def _build_restore_vault() -> dict[str, Any]:
        """Build human-readable Checkpoints & individually restorable items across all saved transactions."""
        checkpoints: list[dict[str, Any]] = []
        restorable_items: list[dict[str, Any]] = []
        for row in store.list_transactions(limit=60):
            tx_id = str(row.get("tx_id") or "")
            if not tx_id:
                continue
            try:
                full = store.get_transaction(tx_id)
            except SuperPhreakError:
                continue
            plan = full.get("plan") or {}
            actions = list(plan.get("actions") or [])
            results = list(full.get("results") or [])
            has_results = len(results) > 0
            executed_ids = {
                str(r.get("action_id"))
                for r in results
                if r.get("status") in {"applied", "unverified"}
            }
            restored_ids = {str(x) for x in (plan.get("restored_action_ids") or [])}
            is_tx_rolled_back = str(full.get("status") or "") == "rolled_back"

            # Group multi-action cage transactions on one app into a single human item if applicable
            tx_items: list[dict[str, Any]] = []
            cage_groups: dict[str, list[dict[str, Any]]] = {}
            for act in actions:
                aid = str(act.get("action_id") or "")
                rk = act.get("revert_kind")
                if not rk or (has_results and aid not in executed_ids):
                    continue
                if aid.startswith("cage."):
                    pkg_tgt = str(act.get("target") or "").split("/", 1)[0]
                    cage_groups.setdefault(pkg_tgt, []).append(act)
                    continue
                tgt = str(act.get("target") or "")
                kind = str(act.get("kind") or "")
                params = act.get("parameters") or {}
                if kind in {"uninstall_user0", "disable_package"}:
                    cat = "Removed Pre-Installed App"
                    title = humanize_package(tgt)
                    sub = f"{tgt} · {act.get('reason') or 'Pre-installed stub'}"
                elif kind == "revoke_permission" or (kind == "set_appop" and params.get("op") == "SYSTEM_ALERT_WINDOW"):
                    cat = "Revoked Sensor Permission"
                    title = f"{humanize_package(tgt)} ({str(params.get('permission') or params.get('op') or '').split('.')[-1]})"
                    sub = tgt
                elif kind in {"set_setting", "set_dark_mode", "set_nav_overlay", "set_display_density"}:
                    cat = "Changed Phone Setting"
                    skey = str(params.get("key") or tgt)
                    sval = str(params.get("value") or params.get("mode") or params.get("density") or "")
                    title = f"{skey} = {sval}" if sval else skey
                    sub = str(act.get("reason") or "Reversible Android setting")
                else:
                    cat = "Phone Change"
                    title = humanize_package(tgt) if "." in tgt else tgt
                    sub = str(act.get("reason") or kind)
                is_rest = is_tx_rolled_back or (aid in restored_ids)
                entry = {
                    "tx_id": tx_id,
                    "action_ids": [aid],
                    "device_id": str(full.get("device_id") or ""),
                    "os": str(full.get("os") or "android"),
                    "created_at": str(full.get("created_at") or ""),
                    "category": cat,
                    "target": tgt,
                    "title": title,
                    "subtitle": sub,
                    "restored": is_rest,
                }
                tx_items.append(entry)
                if not is_rest:
                    restorable_items.append(entry)

            for pkg_tgt, c_acts in cage_groups.items():
                c_aids = [str(a.get("action_id") or "") for a in c_acts]
                is_rest = is_tx_rolled_back or all(a in restored_ids for a in c_aids)
                entry = {
                    "tx_id": tx_id,
                    "action_ids": c_aids,
                    "device_id": str(full.get("device_id") or ""),
                    "os": str(full.get("os") or "android"),
                    "created_at": str(full.get("created_at") or ""),
                    "category": "Quieted Background App",
                    "target": pkg_tgt,
                    "title": humanize_package(pkg_tgt),
                    "subtitle": f"{pkg_tgt} · {len(c_aids)} background restrictions",
                    "restored": is_rest,
                }
                tx_items.append(entry)
                if not is_rest:
                    restorable_items.append(entry)

            rem = sum(1 for it in tx_items if not it["restored"])
            if not tx_items:
                headline = f"Checkpoint {tx_id}"
            elif all(it["category"] == "Removed Pre-Installed App" for it in tx_items):
                headline = f"Removed {len(tx_items)} pre-installed stub{'s' if len(tx_items) != 1 else ''}"
            elif all(it["category"] == "Quieted Background App" for it in tx_items):
                headline = f"Quieted {', '.join(it['title'] for it in tx_items[:2])}"
            elif all(it["category"] == "Revoked Sensor Permission" for it in tx_items):
                headline = f"Revoked {tx_items[0]['title']}"
            elif all(it["category"] == "Changed Phone Setting" for it in tx_items):
                headline = f"Changed {len(tx_items)} phone setting{'s' if len(tx_items) != 1 else ''}"
            else:
                headline = f"{len(tx_items)} reversible change{'s' if len(tx_items) != 1 else ''}"

            checkpoints.append(
                {
                    "tx_id": tx_id,
                    "created_at": str(full.get("created_at") or ""),
                    "device_id": str(full.get("device_id") or ""),
                    "os": str(full.get("os") or "android"),
                    "status": str(full.get("status") or ""),
                    "undo_dir": str(full.get("undo_dir") or ""),
                    "headline": headline,
                    "total_items": len(tx_items),
                    "remaining_items": rem,
                    "restored_items": len(tx_items) - rem,
                    "items": tx_items,
                }
            )
        return {
            "active_item_count": len(restorable_items),
            "checkpoint_count": len(checkpoints),
            "active_checkpoint_count": sum(1 for c in checkpoints if c["remaining_items"] > 0),
            "restorable_items": restorable_items[:200],
            "checkpoints": checkpoints[:40],
        }

    def _active_caged_targets(serial: str) -> set[str]:
        """Reconstruct currently caged packages for `serial` from non-rolled-back ledger transactions + live session."""
        active: set[str] = set()
        for row in store.list_transactions(limit=200):
            if row.get("os") != "android" or row.get("device_id") != serial:
                continue
            if row.get("status") not in {"completed", "partial_failure", "partially_restored", "rollback_partial"}:
                continue
            try:
                full_tx = store.get_transaction(str(row["tx_id"]))
            except SuperPhreakError:
                continue
            tx_plan = full_tx.get("plan") or {}
            restored_aids = {str(x) for x in (tx_plan.get("restored_action_ids") or [])}
            for act in tx_plan.get("actions") or []:
                aid = str(act.get("action_id") or "")
                if aid and aid in restored_aids:
                    continue
                kind = act.get("kind")
                params = act.get("parameters") or {}
                is_cage_action = (
                    aid.startswith("cage.")
                    or (kind == "set_standby_bucket" and params.get("bucket") == "restricted")
                    or (kind == "set_appop" and params.get("op") in {"RUN_ANY_IN_BACKGROUND", "RUN_IN_BACKGROUND"})
                    or kind in {"remove_doze_whitelist", "add_netpolicy_bg_blacklist"}
                )
                if is_cage_action:
                    tgt = act.get("target")
                    if isinstance(tgt, str) and tgt:
                        active.add(tgt.split("/", 1)[0])
        with session_lock:
            active |= set(session_caged.get(serial, set()))
        return active

    class DeckHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(self, payload: dict[str, Any], status: int = 200) -> None:
            raw = json.dumps(payload, ensure_ascii=False, default=str).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(raw)

        def _parse_content_length(self, *, max_bytes: int = _MAX_JSON_BODY) -> int:
            raw_len = (self.headers.get("Content-Length") or "0").strip()
            try:
                length = int(raw_len)
            except ValueError as exc:
                raise SuperPhreakError(
                    category=ErrorCategory.INVALID_REQUEST,
                    operation="deck.json_body",
                    message=f"Invalid Content-Length header '{raw_len}'.",
                ) from exc
            if length < 0 or length > max_bytes:
                raise SuperPhreakError(
                    category=ErrorCategory.INVALID_REQUEST,
                    operation="deck.json_body",
                    message=f"Content-Length {length} out of allowed bounds (0..{max_bytes}).",
                )
            return length

        def _drain_body(self) -> None:
            raw_len = (self.headers.get("Content-Length") or "0").strip()
            if raw_len.isdigit():
                length = int(raw_len)
                if 0 < length <= _MAX_JSON_BODY:
                    self.rfile.read(length)

        def _read_json_body(self, *, max_bytes: int = _MAX_JSON_BODY) -> dict[str, Any]:
            length = self._parse_content_length(max_bytes=max_bytes)
            if length == 0:
                return {}
            raw = self.rfile.read(length)
            try:
                parsed = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise SuperPhreakError(
                    category=ErrorCategory.INVALID_REQUEST,
                    operation="deck.json_body",
                    message=f"Malformed JSON request body: {exc}",
                ) from exc
            if not isinstance(parsed, dict):
                raise SuperPhreakError(
                    category=ErrorCategory.INVALID_REQUEST,
                    operation="deck.json_body",
                    message="JSON request body must be an object.",
                )
            return parsed

        def do_GET(self) -> None:  # noqa: N802
            if not _is_valid_loopback_host(self.headers.get("Host")):
                self._send_json({"ok": False, "error": {"message": "Forbidden Host header (loopback only)."}}, status=403)
                return
            if not _is_valid_loopback_origin(self.headers.get("Origin")):
                self._send_json({"ok": False, "error": {"message": "Forbidden cross-origin request."}}, status=403)
                return
            path = urlparse(self.path).path
            try:
                if path in {"/", "/index.html"}:
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(ui_bytes)))
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("X-Content-Type-Options", "nosniff")
                    self.send_header(
                        "Content-Security-Policy",
                        "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data: blob:; base-uri 'none'; form-action 'none'; frame-ancestors 'none';",
                    )
                    self.end_headers()
                    self.wfile.write(ui_bytes)
                    return

                if path == "/api/events":
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                    self.send_header("Cache-Control", "no-cache")
                    self.send_header("Connection", "keep-alive")
                    self.send_header("X-Content-Type-Options", "nosniff")
                    self.end_headers()
                    sub = broker.subscribe()
                    try:
                        hello = json.dumps({"type": "connected", "ts": "", "data": {"traces": broker.recent_traces()[-25:]}})
                        self.wfile.write(f"data: {hello}\n\n".encode("utf-8"))
                        self.wfile.flush()
                        while not broker.is_closed:
                            try:
                                ev = sub.get(timeout=2.0)
                            except queue.Empty:
                                self.wfile.write(b": ping\n\n")
                                self.wfile.flush()
                                continue
                            if ev.get("type") == "shutdown":
                                break
                            wire = json.dumps(ev, ensure_ascii=False, default=str)
                            self.wfile.write(f"data: {wire}\n\n".encode("utf-8"))
                            self.wfile.flush()
                    except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
                        pass
                    finally:
                        broker.unsubscribe(sub)
                    return

                if path == "/api/signal-graph":
                    tx_total, latest_tx = _latest_tx_summary()
                    graph = broker.get_latest_graph() or build_sample_signal_graph(
                        tx_count=tx_total, latest_tx_id=latest_tx
                    )
                    self._send_json({"ok": True, "graph": graph, "traces": broker.recent_traces()[-30:]})
                    return

                if path == "/api/overview":
                    doc = run_doctor(adb=adb, ledger=store, persist=False).normalized_result
                    devs = list_connected_devices(adb=adb, ledger=store, persist=False).normalized_result
                    with qr_lock:
                        qr_srv = active_qr_drop["server"]
                        qr_info = qr_srv.info() if (qr_srv is not None and qr_srv.is_running) else None
                    with session_lock:
                        active_ops = [dict(v) for v in device_busy.values()]
                    self._send_json(
                        {
                            "ok": True,
                            "doctor": doc,
                            "devices": devs,
                            "adb_available": bool(((doc.get("providers") or {}).get("adb") or {}).get("available")),
                            "active_operations": active_ops,
                            "restore_vault": _build_restore_vault(),
                            "presets": list_presets(),
                            "capabilities": list_capabilities(),
                            "recipes": [r.to_dict() for r in list_recipes()],
                            "glitches": COMMON_ANDROID_GLITCHES,
                            "dns_presets": sorted(DNS_PRESETS.keys()),
                            "status_bar_icons": list(STATUS_BAR_ICONS),
                            "host_tools": sorted(HOST_TOOL_SPECS.keys()),
                            "foss_kit": sorted(ANDROID_FOSS_KIT.keys()),
                            "clean_swaps": list(CLEAN_FOSS_SWAPS.values()),
                            "syncable_feeds": sorted(KNOWN_COMMUNITY_FEEDS.keys()),
                            "qr_share": qr_info,
                            "evidence_total": store.count_evidence(),
                            "transaction_total": store.count_transactions(),
                            "evidence": store.list_evidence(limit=40),
                            "transactions": store.list_transactions(limit=30),
                        }
                    )
                    return

                if path.startswith("/api/evidence/"):
                    ev_id = path.split("/api/evidence/", 1)[1].strip("/")
                    self._send_json({"ok": True, "evidence": store.get_evidence(ev_id).to_dict()})
                    return

                if path.startswith("/api/transactions/"):
                    tx_id = path.split("/api/transactions/", 1)[1].strip("/")
                    self._send_json({"ok": True, "transaction": store.get_transaction(tx_id)})
                    return

                self._send_json({"ok": False, "error": {"message": f"Unknown route: {path}"}}, status=404)
            except SuperPhreakError as exc:
                self._send_json(exc.to_dict(), status=400)
            except Exception as exc:
                self._send_json({"ok": False, "error": {"message": str(exc)}}, status=500)

        def do_POST(self) -> None:  # noqa: N802
            if not _is_valid_loopback_host(self.headers.get("Host")):
                self._drain_body()
                self._send_json({"ok": False, "error": {"message": "Forbidden Host header (loopback only)."}}, status=403)
                return
            if not _is_valid_loopback_origin(self.headers.get("Origin")):
                self._drain_body()
                self._send_json({"ok": False, "error": {"message": "Forbidden cross-origin request."}}, status=403)
                return
            ct = (self.headers.get("Content-Type") or "").lower()
            if "application/json" not in ct:
                self._drain_body()
                self._send_json({"ok": False, "error": {"message": "POST endpoints require Content-Type: application/json."}}, status=415)
                return

            path = urlparse(self.path).path
            try:
                max_len = (
                    _MAX_UPLOAD_JSON_BODY
                    if path in {"/api/audit-artifact-upload", "/api/action/photo-scrub-upload"}
                    else _MAX_JSON_BODY
                )
                body = self._read_json_body(max_bytes=max_len)
                feeds = default_feed_registry(store.feeds_dir)
                android = AndroidMuscle(adb=adb, ledger=store, feeds=feeds)
                ios_m = IosMuscle(ledger=store, feeds=feeds)
                ios_jb = IosJailbreakMuscle(ledger=store, feeds=feeds)
                tools_m = ToolsManager(ledger=store)

                if path == "/api/plan":
                    raw_preset = body.get("preset", "android-everyday-clean")
                    if raw_preset is not None and not isinstance(raw_preset, str):
                        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "deck.plan", "preset must be a string.")
                    preset_name = raw_preset or "android-everyday-clean"
                    base = get_preset_manifest(preset_name)
                    if not base:
                        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "deck.plan", f"Unknown preset '{preset_name}'.")
                    caps = body.get("declared_capabilities")
                    if caps is not None and (not isinstance(caps, list) or not all(isinstance(c, str) for c in caps)):
                        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "deck.plan", "declared_capabilities must be a list of strings.")
                    raw_extra = body.get("extra_disable_packages")
                    if raw_extra is not None and (not isinstance(raw_extra, list) or not all(isinstance(x, str) for x in raw_extra)):
                        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "deck.plan", "extra_disable_packages must be a list of strings.")
                    extra_disable = [x.strip() for x in (raw_extra or []) if x.strip()]
                    manifest = DeviceManifest(
                        name=base.name,
                        os=base.os,
                        description=base.description,
                        declared_capabilities=list(caps) if isinstance(caps, list) else base.declared_capabilities,
                        protected_packages=list(base.protected_packages),
                        recipes=list(base.recipes),
                        disable_packages=list(base.disable_packages) + extra_disable,
                        uninstall_user0_packages=list(base.uninstall_user0_packages),
                        settings=dict(base.settings),
                        ios_profiles=list(base.ios_profiles),
                    )
                    self._send_json({"ok": True, "evidence": plan_remediation(manifest, ledger=store).to_dict()})
                    return

                if path == "/api/dns-profile":
                    xml_bytes, meta = build_dns_mobileconfig(
                        preset=body.get("preset") or None,
                        nextdns_id=body.get("nextdns_id") or None,
                        controld_id=body.get("controld_id") or None,
                        doh_url=body.get("doh_url") or None,
                        dot_hostname=body.get("dot_hostname") or None,
                        excluded_ssids=body.get("excluded_ssids") or None,
                    )
                    self._send_json({"ok": True, "metadata": meta, "xml": xml_bytes.decode("utf-8")})
                    return

                if path == "/api/audit-artifact":
                    raw_kind = body.get("kind")
                    raw_path = body.get("path")
                    if not isinstance(raw_kind, str) or not raw_kind.strip():
                        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "deck.audit_artifact", "kind must be a non-empty string.")
                    if not isinstance(raw_path, str) or not raw_path.strip() or "\x00" in raw_path or "\r" in raw_path or "\n" in raw_path:
                        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "deck.audit_artifact", "path must be a non-empty file or directory path.")
                    kind = raw_kind.strip()
                    target = Path(raw_path.strip())
                    if kind == "apk":
                        rec = inspect_apk_static(target, feeds=feeds)
                    elif kind == "ios_privacy_report":
                        rec = audit_ios_privacy_report(target, feeds=feeds)
                    elif kind == "pcap":
                        rec = inspect_pcap_trackers(target, feeds=feeds)
                    elif kind == "ips":
                        rec = inspect_ios_ips(target)
                    elif kind == "ios_backup":
                        rec = inspect_ios_backup(target)
                    elif kind == "ios_backup_tcc":
                        rec = ios_m.audit_backup_tcc_permissions(target)
                    elif kind == "ios_backup_sms":
                        rec, _ = inspect_ios_backup_sms(target)
                    elif kind == "photo":
                        rec = inspect_photo_file(target)
                    elif kind == "mobileconfig":
                        rec = inspect_mobileconfig(target)
                    else:
                        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "deck.audit_artifact", f"Unsupported artifact kind '{kind}'.")
                    store.save_evidence(rec)
                    ev_dict = rec.to_dict()
                    graph = build_artifact_signal_graph(kind, target.name, ev_dict)
                    broker.set_latest_graph(graph)
                    broker.publish("trace", {"stage": "bloodhound", "msg": f"artifact.{kind} {target.name} -> {rec.evidence_id}"})
                    self._send_json({"ok": True, "evidence": ev_dict, "graph": graph})
                    return

                if path == "/api/audit-artifact-upload":
                    raw_kind = body.get("kind")
                    raw_fname = body.get("filename")
                    raw_b64 = body.get("content_b64")
                    if not isinstance(raw_kind, str) or raw_kind.strip() not in {
                        "apk",
                        "ios_privacy_report",
                        "pcap",
                        "ips",
                        "mobileconfig",
                        "photo",
                    }:
                        raise SuperPhreakError(
                            ErrorCategory.INVALID_REQUEST,
                            "deck.audit_artifact_upload",
                            "kind must be one of: apk, ios_privacy_report, pcap, ips, mobileconfig, photo.",
                        )
                    if not isinstance(raw_fname, str) or not raw_fname.strip() or "\x00" in raw_fname:
                        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "deck.audit_artifact_upload", "filename must be a non-empty string.")
                    if not isinstance(raw_b64, str) or not raw_b64.strip():
                        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "deck.audit_artifact_upload", "content_b64 must be a non-empty base64 string.")
                    try:
                        raw_bytes = base64.b64decode(raw_b64.encode("ascii"), validate=True)
                    except Exception as exc:
                        raise SuperPhreakError(
                            ErrorCategory.INVALID_REQUEST, "deck.audit_artifact_upload", f"Invalid base64 payload: {exc}"
                        ) from exc
                    if len(raw_bytes) == 0 or len(raw_bytes) > _MAX_UPLOAD_RAW_BYTES:
                        raise SuperPhreakError(
                            ErrorCategory.RESOURCE_CONSTRAINT,
                            "deck.audit_artifact_upload",
                            f"Uploaded artifact size {len(raw_bytes)} bytes exceeds 1..{_MAX_UPLOAD_RAW_BYTES} limit.",
                        )
                    kind = raw_kind.strip()
                    ext = _UPLOAD_EXTENSIONS[kind]
                    display_name = _sanitize_upload_display_name(raw_fname, kind)
                    broker.publish("trace", {"stage": "link", "msg": f"dropzone.ingest {display_name} ({len(raw_bytes)} bytes)"})
                    with tempfile.TemporaryDirectory(prefix="superphreak_drop_") as td:
                        td_resolved = Path(td).resolve()
                        tmp_file = (td_resolved / f"dropped.{ext}").resolve()
                        if not tmp_file.is_relative_to(td_resolved):
                            raise SuperPhreakError(
                                ErrorCategory.PATH_SAFETY_VIOLATION,
                                "deck.audit_artifact_upload",
                                "Refusing temporary upload path outside isolated drop directory.",
                            )
                        tmp_file.write_bytes(raw_bytes)
                        if kind == "apk":
                            rec = inspect_apk_static(tmp_file, feeds=feeds)
                        elif kind == "ios_privacy_report":
                            rec = audit_ios_privacy_report(tmp_file, feeds=feeds)
                        elif kind == "pcap":
                            rec = inspect_pcap_trackers(tmp_file, feeds=feeds)
                        elif kind == "ips":
                            rec = inspect_ios_ips(tmp_file)
                        elif kind == "photo":
                            rec = inspect_photo_file(tmp_file)
                        else:
                            rec = inspect_mobileconfig(tmp_file)
                    store.save_evidence(rec)
                    ev_dict = rec.to_dict()
                    graph = build_artifact_signal_graph(kind, display_name, ev_dict)
                    broker.set_latest_graph(graph)
                    broker.publish("trace", {"stage": "bloodhound", "msg": f"dropzone.parsed {display_name} -> {rec.evidence_id}"})
                    self._send_json({"ok": True, "evidence": ev_dict, "graph": graph})
                    return

                # ---- LIVE ACTION ROUTES ----
                def _req_bool(key: str, default: bool, op: str = "deck.action") -> bool:
                    if key not in body or body[key] is None:
                        return default
                    if not isinstance(body[key], bool):
                        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, op, f"'{key}' must be a boolean.")
                    return body[key]

                def _req_str(key: str, op: str = "deck.action") -> str:
                    val = body.get(key)
                    if not isinstance(val, str) or not val.strip() or "\x00" in val:
                        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, op, f"'{key}' must be a non-empty string.")
                    return val.strip()

                if path == "/api/action/live-xray":
                    serial = _req_str("serial", "deck.live_xray")
                    raw_tlim = body.get("tracker_limit", 10)
                    if isinstance(raw_tlim, bool) or not isinstance(raw_tlim, int) or not (0 <= raw_tlim <= 300):
                        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "deck.live_xray", "tracker_limit must be an integer between 0 and 300.")
                    reuse_cached = _req_bool("reuse_cached_trackers", False, "deck.live_xray")
                    use_apk_cache = _req_bool("use_cache", True, "deck.live_xray")
                    _begin_device_op(serial, "live_xray", "Refreshing Phone X-Ray" if reuse_cached else "Scanning Phone X-Ray", total=5)
                    ok_done = False
                    try:
                        graph = _run_live_xray_graph(
                            serial=serial,
                            android=android,
                            feeds=feeds,
                            tracker_limit=raw_tlim,
                            reuse_cached_trackers=reuse_cached,
                            use_apk_cache=use_apk_cache,
                        )
                        ok_done = True
                    finally:
                        _end_device_op(serial, ok=ok_done, detail="X-Ray complete" if ok_done else "X-Ray interrupted")
                    self._send_json({"ok": True, "graph": graph})
                    return

                if path == "/api/action/android-scan-all":
                    serial = _req_str("serial", "deck.android_scan_all")
                    raw_lim = body.get("limit", 300)
                    if isinstance(raw_lim, bool) or not isinstance(raw_lim, int) or not (1 <= raw_lim <= 300):
                        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "deck.android_scan_all", "limit must be an integer between 1 and 300.")
                    use_apk_cache = _req_bool("use_cache", True, "deck.android_scan_all")
                    _begin_device_op(serial, "scan_all", f"Full APK Tracker Scan (up to {raw_lim} apps)", total=raw_lim)
                    ok_done = False
                    try:
                        graph = _run_live_xray_graph(
                            serial=serial,
                            android=android,
                            feeds=feeds,
                            tracker_limit=raw_lim,
                            reuse_cached_trackers=False,
                            use_apk_cache=use_apk_cache,
                        )
                        ok_done = True
                    finally:
                        _end_device_op(serial, ok=ok_done, detail="Full APK scan complete" if ok_done else "Scan failed")
                    self._send_json({"ok": True, "graph": graph})
                    return

                if path == "/api/action/android-pair":
                    hp = _req_str("host_port", "deck.android_pair")
                    code = _req_str("pairing_code", "deck.android_pair")
                    adb_prov = adb or AdbProvider()
                    res = adb_prov.pair_wireless(hp, code)
                    broker.publish("trace", {"stage": "link", "msg": f"adb.pair {res['host_port']} -> paired"})
                    self._send_json({"ok": True, "result": res})
                    return

                if path == "/api/action/android-connect":
                    hp = _req_str("host_port", "deck.android_connect")
                    adb_prov = adb or AdbProvider()
                    res = adb_prov.connect_wireless(hp)
                    broker.publish("trace", {"stage": "link", "msg": f"adb.connect {res['host_port']} -> connected"})
                    self._send_json({"ok": True, "result": res})
                    return

                if path == "/api/action/install-adb":
                    broker.publish("trace", {"stage": "link", "msg": "tools.install adb (official Google Platform Tools)"})
                    rec = tools_m.install_host_tool("adb")
                    broker.publish("trace", {"stage": "link", "msg": f"tools.install adb -> {rec.normalized_result.get('binary_path')}"})
                    self._send_json({"ok": True, "evidence": rec.to_dict()})
                    return

                if path == "/api/action/android-revoke-perm":
                    serial = _req_str("serial", "deck.android_revoke_perm")
                    pkg_id = _req_str("package_id", "deck.android_revoke_perm")
                    perm = _req_str("permission", "deck.android_revoke_perm")
                    caps = body.get("declared_capabilities")
                    if caps is not None and (not isinstance(caps, list) or not all(isinstance(c, str) for c in caps)):
                        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "deck.android_revoke_perm", "declared_capabilities must be a list of strings.")
                    _begin_device_op(serial, "revoke_perm", f"Revoking sensor on {pkg_id}", total=1)
                    ok_done = False
                    try:
                        rec = android.revoke_app_permission(
                            serial,
                            pkg_id,
                            perm,
                            declared_capabilities=list(caps) if isinstance(caps, list) else None,
                        )
                        ok_done = True
                    finally:
                        _end_device_op(serial, ok=ok_done, detail=f"Revoked {perm}" if ok_done else "Revoke failed")
                    with session_lock:
                        session_permissions.pop(serial, None)
                    broker.publish("trace", {"stage": "scalpel", "msg": f"perm.revoke {pkg_id} {perm} tx={rec.normalized_result.get('tx_id')}"})
                    self._send_json({"ok": True, "evidence": rec.to_dict()})
                    return

                if path == "/api/action/android-install-swap":
                    serial = _req_str("serial", "deck.android_install_swap")
                    swap_id = _req_str("swap_id", "deck.android_install_swap")
                    _begin_device_op(serial, "install_swap", f"Installing clean FOSS swap ({swap_id})", total=1)
                    ok_done = False
                    try:
                        broker.publish("trace", {"stage": "scalpel", "msg": f"swap.install {swap_id} -> {serial}"})
                        rec = tools_m.install_clean_swap(serial, swap_id, adb=adb)
                        ok_done = True
                    finally:
                        _end_device_op(serial, ok=ok_done, detail=f"Installed {swap_id}" if ok_done else "Install failed")
                    broker.publish("trace", {"stage": "scalpel", "msg": f"swap.installed {swap_id} ({rec.normalized_result.get('tag')})"})
                    self._send_json({"ok": True, "evidence": rec.to_dict()})
                    return

                if path == "/api/action/android-uninstall-app":
                    serial = _req_str("serial", "deck.android_uninstall_app")
                    raw_pkgs = body.get("packages")
                    raw_pkg = body.get("package_id")
                    targets: list[str] = []
                    if raw_pkgs is not None:
                        if not isinstance(raw_pkgs, list) or not raw_pkgs or not all(isinstance(p, str) and p.strip() for p in raw_pkgs):
                            raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "deck.android_uninstall_app", "packages must be a non-empty list of package IDs.")
                        targets = [p.strip() for p in raw_pkgs[:30]]
                    elif raw_pkg is not None:
                        targets = [_req_str("package_id", "deck.android_uninstall_app")]
                    else:
                        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "deck.android_uninstall_app", "Provide package_id or packages.")
                    caps = body.get("declared_capabilities")
                    if caps is not None and (not isinstance(caps, list) or not all(isinstance(c, str) for c in caps)):
                        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "deck.android_uninstall_app", "declared_capabilities must be a list of strings.")
                    _begin_device_op(serial, "uninstall_app", f"Uninstalling {len(targets)} app(s)", total=len(targets))
                    results: list[dict[str, Any]] = []
                    ok_done = False
                    try:
                        for idx, pkg in enumerate(targets, start=1):
                            _update_device_op(serial, done=idx - 1, total=len(targets), detail=f"Uninstalling {idx}/{len(targets)}: {pkg}")
                            rec = android.uninstall_third_party_app(
                                serial,
                                pkg,
                                declared_capabilities=list(caps) if isinstance(caps, list) else None,
                            )
                            results.append(rec.normalized_result)
                            _update_device_op(serial, done=idx, total=len(targets), detail=f"Uninstalled {idx}/{len(targets)}: {pkg}")
                        ok_done = True
                    finally:
                        _end_device_op(serial, ok=ok_done, detail=f"Uninstalled {len(results)} app(s)" if ok_done else "Uninstall stopped")
                    with session_lock:
                        session_trackers.pop(serial, None)
                        session_permissions.pop(serial, None)
                        session_dormant.pop(serial, None)
                    broker.publish("trace", {"stage": "scalpel", "msg": f"app.uninstall {len(results)} third-party app(s) on {serial}"})
                    self._send_json({"ok": True, "uninstalled_count": sum(1 for r in results if r.get("verified")), "results": results})
                    return

                if path == "/api/action/android-backup-media":
                    serial = _req_str("serial", "deck.android_backup_media")
                    raw_paths = body.get("paths")
                    if not isinstance(raw_paths, list) or not raw_paths or not all(isinstance(p, str) and p.strip() for p in raw_paths):
                        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "deck.android_backup_media", "paths must be a non-empty list of /sdcard file paths.")
                    clean_paths = [p.strip() for p in raw_paths]
                    _begin_device_op(serial, "backup_media", f"Backing up {len(clean_paths)} media file(s) to PC", total=len(clean_paths))
                    ok_done = False
                    try:
                        broker.publish("trace", {"stage": "sweep", "msg": f"media.backup {len(clean_paths)} file(s) from {serial}"})
                        rec = android.backup_media_files(
                            serial,
                            clean_paths,
                            progress_cb=lambda d, t, fn, st: _update_device_op(serial, done=d, total=t, detail=f"{d}/{t}: {fn} ({st})"),
                        )
                        ok_done = True
                    finally:
                        _end_device_op(serial, ok=ok_done, detail="Backup complete" if ok_done else "Backup failed")
                    with session_lock:
                        session_media.pop(serial, None)
                    broker.publish("trace", {"stage": "sweep", "msg": f"media.backed_up {rec.normalized_result.get('backed_up_count')} file(s) ({rec.normalized_result.get('total_mb')} MB)"})
                    self._send_json({"ok": True, "evidence": rec.to_dict()})
                    return

                if path == "/api/action/android-core-vault":
                    serial = _req_str("serial", "deck.android_core_vault")
                    caps = body.get("declared_capabilities")
                    if caps is not None and (not isinstance(caps, list) or not all(isinstance(c, str) for c in caps)):
                        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "deck.android_core_vault", "declared_capabilities must be a list of strings.")
                    rec = android.inspect_core_vault(
                        serial,
                        declared_capabilities=list(caps) if isinstance(caps, list) else None,
                    )
                    with session_lock:
                        session_core_vault[serial] = rec.normalized_result
                    broker.publish("trace", {"stage": "guard", "msg": f"vault.inspect {serial} ({rec.normalized_result.get('total_protected_unique_count')} protected)"})
                    self._send_json({"ok": True, "evidence": rec.to_dict()})
                    return

                if path == "/api/action/android-inspect-package":
                    serial = _req_str("serial", "deck.android_inspect_package")
                    pkg_id = _req_str("package_id", "deck.android_inspect_package")
                    caps = body.get("declared_capabilities")
                    if caps is not None and (not isinstance(caps, list) or not all(isinstance(c, str) for c in caps)):
                        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "deck.android_inspect_package", "declared_capabilities must be a list of strings.")
                    rec = android.inspect_protected_package(
                        serial,
                        pkg_id,
                        declared_capabilities=list(caps) if isinstance(caps, list) else None,
                    )
                    broker.publish("trace", {"stage": "guard", "msg": f"pkg.inspect {pkg_id} ({rec.normalized_result.get('granted_count')} granted perms)"})
                    self._send_json({"ok": True, "evidence": rec.to_dict()})
                    return

                if path == "/api/action/android-media-audit":
                    serial = _req_str("serial", "deck.android_media_audit")
                    inc_dupes = _req_bool("include_duplicates", True, "deck.android_media_audit")
                    raw_cap = body.get("max_hash_candidates", 80)
                    if isinstance(raw_cap, bool) or not isinstance(raw_cap, int) or not (2 <= raw_cap <= 200):
                        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "deck.android_media_audit", "max_hash_candidates must be an integer between 2 and 200.")
                    rec = android.audit_phone_media(serial, include_duplicates=inc_dupes, max_hash_candidates=raw_cap)
                    with session_lock:
                        session_media[serial] = rec.normalized_result
                    broker.publish("trace", {"stage": "sweep", "msg": f"media.audit {rec.normalized_result.get('total_files')} files ({rec.normalized_result.get('duplicate_extra_files')} dupes)"})
                    self._send_json({"ok": True, "evidence": rec.to_dict()})
                    return

                if path == "/api/action/android-media-sync":
                    serial = _req_str("serial", "deck.android_media_sync")
                    bucket = body.get("bucket")
                    if bucket is not None and not isinstance(bucket, str):
                        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "deck.android_media_sync", "bucket must be a string.")
                    raw_paths = body.get("paths")
                    if raw_paths is not None and (not isinstance(raw_paths, list) or not all(isinstance(p, str) for p in raw_paths)):
                        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "deck.android_media_sync", "paths must be a list of strings.")
                    raw_lim = body.get("limit", 50)
                    if isinstance(raw_lim, bool) or not isinstance(raw_lim, int) or not (1 <= raw_lim <= 200):
                        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "deck.android_media_sync", "limit must be an integer between 1 and 200.")
                    _begin_device_op(serial, "media_sync", f"Backing up '{bucket or 'selected media'}' to PC", total=raw_lim)
                    ok_done = False
                    try:
                        rec = android.sync_media_album(
                            serial,
                            bucket=bucket,
                            paths=raw_paths,
                            organize_by_month=_req_bool("organize_by_month", True, "deck.android_media_sync"),
                            strip_exif_copies=_req_bool("strip_exif_copies", False, "deck.android_media_sync"),
                            limit=raw_lim,
                            progress_cb=lambda d, t, fn, st: _update_device_op(serial, done=d, total=t, detail=f"{d}/{t}: {fn} ({st})"),
                        )
                        ok_done = True
                    finally:
                        _end_device_op(serial, ok=ok_done, detail="Album backup complete" if ok_done else "Sync failed")
                    with session_lock:
                        session_media.pop(serial, None)
                    broker.publish("trace", {"stage": "sweep", "msg": f"media.sync pulled={rec.normalized_result.get('pulled_count')} skipped={rec.normalized_result.get('skipped_already_backed_up')}"})
                    self._send_json({"ok": True, "evidence": rec.to_dict()})
                    return

                if path == "/api/action/android-media-delete":
                    serial = _req_str("serial", "deck.android_media_delete")
                    raw_paths = body.get("paths")
                    if not isinstance(raw_paths, list) or not raw_paths or not all(isinstance(p, str) and p.strip() for p in raw_paths):
                        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "deck.android_media_delete", "paths must be a non-empty list of /sdcard media file paths.")
                    keep_map = body.get("verified_keep_map")
                    if keep_map is not None and not isinstance(keep_map, dict):
                        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "deck.android_media_delete", "verified_keep_map must be an object.")
                    _begin_device_op(serial, "media_delete", f"Verifying SHA-256 & cleaning {len(raw_paths)} file(s)", total=len(raw_paths))
                    ok_done = False
                    try:
                        rec = android.delete_verified_phone_media(
                            serial,
                            [p.strip() for p in raw_paths],
                            verified_keep_map=keep_map,
                        )
                        ok_done = True
                    finally:
                        _end_device_op(serial, ok=ok_done, detail="Verified cleanup complete" if ok_done else "Cleanup blocked")
                    with session_lock:
                        session_media.pop(serial, None)
                    broker.publish("trace", {"stage": "scalpel", "msg": f"media.delete_verified deleted={rec.normalized_result.get('deleted_count')}"})
                    self._send_json({"ok": True, "evidence": rec.to_dict()})
                    return

                if path == "/api/action/photo-scrub-upload":
                    raw_fname = body.get("filename")
                    raw_b64 = body.get("content_b64")
                    if not isinstance(raw_fname, str) or not raw_fname.strip() or "\x00" in raw_fname:
                        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "deck.photo_scrub", "filename must be a non-empty string.")
                    if not isinstance(raw_b64, str) or not raw_b64.strip():
                        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "deck.photo_scrub", "content_b64 must be a non-empty base64 string.")
                    try:
                        raw_bytes = base64.b64decode(raw_b64.encode("ascii"), validate=True)
                    except Exception as exc:
                        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "deck.photo_scrub", f"Invalid base64 payload: {exc}") from exc
                    if len(raw_bytes) == 0 or len(raw_bytes) > _MAX_UPLOAD_RAW_BYTES:
                        raise SuperPhreakError(
                            ErrorCategory.RESOURCE_CONSTRAINT,
                            "deck.photo_scrub",
                            f"Photo size {len(raw_bytes)} bytes exceeds 1..{_MAX_UPLOAD_RAW_BYTES} limit.",
                        )
                    safe_name = _sanitize_upload_display_name(raw_fname, "photo")
                    stem = safe_name.rsplit(".", 1)[0] if "." in safe_name else safe_name
                    cleaned_bytes, summary = strip_jpeg_metadata(raw_bytes)
                    broker.publish("trace", {"stage": "scalpel", "msg": f"photo.exif_scrub {safe_name} (-{summary['bytes_removed']} B, gps_removed={summary['gps_removed']})"})
                    self._send_json(
                        {
                            "ok": True,
                            "filename": f"{stem}_noexif.jpg",
                            "summary": summary,
                            "cleaned_b64": base64.b64encode(cleaned_bytes).decode("ascii"),
                        }
                    )
                    return

                if path == "/api/action/android-sms-audit":
                    serial = _req_str("serial", "deck.android_sms_audit")
                    raw_lim = body.get("limit", 1500)
                    if isinstance(raw_lim, bool) or not isinstance(raw_lim, int) or not (1 <= raw_lim <= 10000):
                        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "deck.android_sms_audit", "limit must be an integer between 1 and 10000.")
                    rec = android.audit_sms_inbox(serial, limit=raw_lim)
                    with session_lock:
                        session_sms[serial] = rec.normalized_result
                    broker.publish("trace", {"stage": "sweep", "msg": f"sms.audit {rec.normalized_result.get('total_sms')} msgs ({rec.normalized_result.get('otp_clutter_count')} 2FA)"})
                    self._send_json({"ok": True, "evidence": rec.to_dict()})
                    return

                if path == "/api/action/android-sms-search":
                    serial = _req_str("serial", "deck.android_sms_search")
                    query_str = body.get("query", "")
                    if not isinstance(query_str, str) or "\x00" in query_str:
                        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "deck.android_sms_search", "query must be a string.")
                    tid = body.get("thread_id")
                    if tid is not None and not isinstance(tid, str):
                        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "deck.android_sms_search", "thread_id must be a string.")
                    raw_lim = body.get("limit", 80)
                    if isinstance(raw_lim, bool) or not isinstance(raw_lim, int) or not (1 <= raw_lim <= 500):
                        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "deck.android_sms_search", "limit must be an integer between 1 and 500.")
                    res = android.search_sms_messages(
                        serial,
                        query=query_str,
                        thread_id=tid,
                        otp_only=_req_bool("otp_only", False, "deck.android_sms_search"),
                        reveal_addresses=_req_bool("reveal_addresses", False, "deck.android_sms_search"),
                        limit=raw_lim,
                    )
                    # Ephemeral privacy redline: never log search terms or message bodies to SSE trace!
                    self._send_json({"ok": True, "result": res})
                    return

                if path == "/api/action/android-sms-export":
                    serial = _req_str("serial", "deck.android_sms_export")
                    fmt = body.get("format", "html")
                    if not isinstance(fmt, str):
                        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "deck.android_sms_export", "format must be a string.")
                    tid = body.get("thread_id")
                    if tid is not None and not isinstance(tid, str):
                        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "deck.android_sms_export", "thread_id must be a string.")
                    query_str = body.get("query", "")
                    if not isinstance(query_str, str) or "\x00" in query_str:
                        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "deck.android_sms_export", "query must be a string.")
                    raw_lim = body.get("limit", 5000)
                    if isinstance(raw_lim, bool) or not isinstance(raw_lim, int) or not (1 <= raw_lim <= 10000):
                        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "deck.android_sms_export", "limit must be an integer between 1 and 10000.")
                    rec = android.export_sms_archive(
                        serial,
                        fmt=fmt,
                        thread_id=tid,
                        query=query_str,
                        reveal_addresses=_req_bool("reveal_addresses", True, "deck.android_sms_export"),
                        limit=raw_lim,
                    )
                    broker.publish("trace", {"stage": "sweep", "msg": f"sms.export {rec.normalized_result.get('format')} ({rec.normalized_result.get('message_count')} msgs)"})
                    self._send_json({"ok": True, "evidence": rec.to_dict()})
                    return

                if path == "/api/action/ios-backup-sms-export":
                    bpath = _req_str("backup_path", "deck.ios_backup_sms_export")
                    fmt = body.get("format", "html")
                    if not isinstance(fmt, str):
                        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "deck.ios_backup_sms_export", "format must be a string.")
                    query_str = body.get("query", "")
                    if not isinstance(query_str, str) or "\x00" in query_str:
                        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "deck.ios_backup_sms_export", "query must be a string.")
                    raw_lim = body.get("limit", 5000)
                    if isinstance(raw_lim, bool) or not isinstance(raw_lim, int) or not (1 <= raw_lim <= 10000):
                        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "deck.ios_backup_sms_export", "limit must be an integer between 1 and 10000.")
                    reveal = _req_bool("reveal_addresses", True, "deck.ios_backup_sms_export")
                    rec, msgs = inspect_ios_backup_sms(Path(bpath), limit=raw_lim)
                    q_low = query_str.strip().lower()
                    selected = []
                    for m in msgs:
                        if q_low and q_low not in f"{m.get('address', '')} {m.get('body', '')}".lower():
                            continue
                        row = dict(m)
                        if not reveal:
                            row["address"] = mask_address(str(row.get("address") or ""))
                        selected.append(row)
                    raw_bytes, ext = render_sms_export(selected, fmt=fmt, title=f"iOS Text Archive ({Path(bpath).name})")
                    out_dir = store.state_dir / "exports" / "sms"
                    out_dir.mkdir(parents=True, exist_ok=True)
                    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
                    safe_bname = re.sub(r"[^A-Za-z0-9._-]", "_", Path(bpath).name)[:48] or "ios_backup"
                    out_path = (out_dir / f"ios-sms-{safe_bname}-{stamp}.{ext}").resolve()
                    out_path.write_bytes(raw_bytes)
                    store.save_evidence(rec)
                    self._send_json(
                        {
                            "ok": True,
                            "format": ext,
                            "export_path": str(out_path),
                            "message_count": len(selected),
                            "size_bytes": len(raw_bytes),
                            "sha256": compute_sha256_bytes(raw_bytes),
                            "summary": rec.normalized_result,
                        }
                    )
                    return

                if path == "/api/action/ios-qr-share":
                    preset = body.get("dns_preset") if "dns_preset" in body else None
                    if preset is not None and not isinstance(preset, str):
                        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "deck.ios_qr_share", "dns_preset must be a string.")
                    nextdns_id = body.get("nextdns_id") if "nextdns_id" in body else None
                    if nextdns_id is not None and not isinstance(nextdns_id, str):
                        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "deck.ios_qr_share", "nextdns_id must be a string.")
                    raw_ttl = body.get("ttl_seconds", 180)
                    if isinstance(raw_ttl, bool) or not isinstance(raw_ttl, int) or not (30 <= raw_ttl <= 300):
                        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "deck.ios_qr_share", "ttl_seconds must be an integer between 30 and 300.")
                    resolved_preset = None if nextdns_id else (preset or "mullvad-adblock")
                    xml_bytes, meta = build_dns_mobileconfig(
                        preset=resolved_preset,
                        nextdns_id=nextdns_id or None,
                    )
                    raw_label = f"nextdns-{nextdns_id}" if nextdns_id else str(resolved_preset or "dns")
                    label_slug = re.sub(r"[^A-Za-z0-9_-]", "-", raw_label).strip("-") or "dns"
                    _stop_qr_drop()
                    srv = OneShotProfileDropServer(
                        xml_bytes=xml_bytes,
                        filename=f"superphreak-{label_slug}.mobileconfig",
                        preset=f"nextdns:{nextdns_id}" if nextdns_id else str(resolved_preset or "dns"),
                        ttl_seconds=raw_ttl,
                    )
                    with qr_lock:
                        active_qr_drop["server"] = srv
                    info = srv.info()
                    broker.publish("trace", {"stage": "scalpel", "msg": f"ios.qr_drop started {info['url']} ({raw_ttl}s TTL)"})
                    self._send_json({"ok": True, "share": info, "metadata": meta, "xml": xml_bytes.decode("utf-8")})
                    return

                if path == "/api/action/ios-qr-stop":
                    _stop_qr_drop()
                    broker.publish("trace", {"stage": "scalpel", "msg": "ios.qr_drop stopped"})
                    self._send_json({"ok": True, "stopped": True})
                    return

                if path == "/api/action/audit-device":
                    raw_os = body.get("os")
                    raw_dev = body.get("device_id")
                    if not isinstance(raw_os, str) or raw_os.strip().lower() not in {"android", "ios"}:
                        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "deck.audit_device", "os must be 'android' or 'ios'.")
                    if not isinstance(raw_dev, str) or not raw_dev.strip() or "\x00" in raw_dev:
                        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "deck.audit_device", "device_id must be a non-empty string.")
                    os_name = raw_os.strip().lower()
                    dev_id = raw_dev.strip()
                    if os_name == "android":
                        rec = audit_android_device(dev_id, adb=adb, ledger=store, feeds=feeds)
                    else:
                        rec = audit_ios_device(dev_id, ledger=store)
                    broker.publish("trace", {"stage": "link", "msg": f"audit.{os_name} {dev_id} -> {rec.evidence_id}"})
                    self._send_json({"ok": True, "evidence": rec.to_dict()})
                    return

                if path == "/api/action/android-debloat":
                    serial = _req_str("serial", "deck.android_debloat")
                    caps = body.get("declared_capabilities")
                    if caps is not None and (not isinstance(caps, list) or not all(isinstance(c, str) for c in caps)):
                        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "deck.android_debloat", "declared_capabilities must be a list of strings.")
                    raw_pkgs = body.get("packages")
                    if raw_pkgs is not None and (not isinstance(raw_pkgs, list) or not all(isinstance(p, str) for p in raw_pkgs)):
                        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "deck.android_debloat", "packages must be a list of strings.")
                    tier = body.get("tier", "recommended")
                    if not isinstance(tier, str):
                        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "deck.android_debloat", "tier must be a string.")
                    mode = body.get("mode", "uninstall_user0")
                    if not isinstance(mode, str):
                        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "deck.android_debloat", "mode must be a string.")
                    oem_val = body.get("oem")
                    if oem_val is not None and not isinstance(oem_val, str):
                        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "deck.android_debloat", "oem must be a string.")
                    dry_flag = _req_bool("dry_run", True, "deck.android_debloat")
                    broker.publish("stage", {"stage": "guard" if dry_flag else "scalpel", "status": "running", "detail": f"Debloat ({'preview' if dry_flag else 'execute'})"})
                    if not dry_flag:
                        pkg_total = len(raw_pkgs) if isinstance(raw_pkgs, list) else 0
                        _begin_device_op(
                            serial,
                            "debloat",
                            f"Removing {pkg_total} junk stub(s)" if pkg_total else "Removing pre-installed junk",
                            total=pkg_total,
                        )
                    ok_done = False
                    try:
                        rec = android.debloat_batch(
                            serial,
                            tier=tier,
                            oem=oem_val or None,
                            packages=raw_pkgs,
                            mode=mode,
                            declared_capabilities=list(caps) if isinstance(caps, list) else None,
                            skip_blocked=_req_bool("skip_blocked", False, "deck.android_debloat"),
                            dry_run=dry_flag,
                            progress_cb=(
                                (lambda d, t, pkg, st: _update_device_op(serial, done=d, total=t, detail=f"{d}/{t}: {pkg} ({st})"))
                                if not dry_flag
                                else None
                            ),
                        )
                        ok_done = True
                    finally:
                        if not dry_flag:
                            _end_device_op(serial, ok=ok_done, detail="Debloat complete" if ok_done else "Debloat failed")
                    broker.publish("trace", {"stage": "scalpel", "msg": f"debloat {'dry' if dry_flag else 'live'} tx={rec.normalized_result.get('tx_id')}"})
                    self._send_json({"ok": True, "evidence": rec.to_dict()})
                    return

                if path == "/api/action/android-cage":
                    serial = _req_str("serial", "deck.android_cage")
                    pkg_id = _req_str("package_id", "deck.android_cage")
                    level = body.get("level", "balanced")
                    if not isinstance(level, str):
                        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "deck.android_cage", "level must be a string.")
                    caps = body.get("declared_capabilities")
                    if caps is not None and (not isinstance(caps, list) or not all(isinstance(c, str) for c in caps)):
                        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "deck.android_cage", "declared_capabilities must be a list of strings.")
                    _begin_device_op(serial, "cage", f"Quieting {pkg_id}", total=1)
                    ok_done = False
                    try:
                        broker.publish("stage", {"stage": "scalpel", "status": "running", "detail": f"Caging {pkg_id}"})
                        rec = android.cage_app(
                            serial,
                            pkg_id,
                            level=level,
                            declared_capabilities=list(caps) if isinstance(caps, list) else None,
                        )
                        ok_done = True
                    finally:
                        _end_device_op(serial, ok=ok_done, detail=f"Quieted {pkg_id}" if ok_done else "Quiet failed")
                    if rec.normalized_result.get("status") in {"completed", "partial_failure"}:
                        with session_lock:
                            session_caged.setdefault(serial, set()).add(pkg_id)
                    broker.publish("trace", {"stage": "scalpel", "msg": f"cage {pkg_id} ({level}) tx={rec.normalized_result.get('tx_id')}"})
                    self._send_json({"ok": True, "evidence": rec.to_dict()})
                    return

                if path == "/api/action/android-clean":
                    serial = _req_str("serial", "deck.android_clean")
                    dry_flag = _req_bool("dry_run", True, "deck.android_clean")
                    if not dry_flag:
                        _begin_device_op(serial, "clean", "Sweeping app leftovers & OS caches", total=1)
                    ok_done = False
                    try:
                        rec = android.execute_clean(serial, dry_run=dry_flag)
                        ok_done = True
                    finally:
                        if not dry_flag:
                            _end_device_op(serial, ok=ok_done, detail="Clean complete" if ok_done else "Clean failed")
                    if not dry_flag:
                        with session_lock:
                            session_clean.pop(serial, None)
                    broker.publish("trace", {"stage": "sweep", "msg": f"clean {'scan' if dry_flag else 'exec'} {serial}"})
                    self._send_json({"ok": True, "evidence": rec.to_dict()})
                    return

                if path == "/api/action/android-fix-glitch":
                    serial = _req_str("serial", "deck.android_fix_glitch")
                    glitch_id = _req_str("glitch_id", "deck.android_fix_glitch")
                    dry_flag = _req_bool("dry_run", True, "deck.android_fix_glitch")
                    if not dry_flag:
                        _begin_device_op(serial, "fix_glitch", f"Running repair ({glitch_id})", total=1)
                    ok_done = False
                    try:
                        rec = android.fix_common_glitch(serial, glitch_id, dry_run=dry_flag)
                        ok_done = True
                    finally:
                        if not dry_flag:
                            _end_device_op(serial, ok=ok_done, detail="Repair complete" if ok_done else "Repair failed")
                    broker.publish("trace", {"stage": "scalpel", "msg": f"glitch.{glitch_id} {'preview' if dry_flag else 'applied'}"})
                    self._send_json({"ok": True, "evidence": rec.to_dict()})
                    return

                if path == "/api/action/android-ui":
                    serial = _req_str("serial", "deck.android_ui")
                    rest = {k: v for k, v in body.items() if k != "serial"}
                    tweak_kwargs = extract_ui_tweak_kwargs(rest, "deck.android_ui")
                    _begin_device_op(serial, "ui_tweaks", "Applying Android settings", total=1)
                    ok_done = False
                    try:
                        rec = android.apply_ui_tweaks(serial, **tweak_kwargs)
                        ok_done = True
                    finally:
                        _end_device_op(serial, ok=ok_done, detail="Settings applied" if ok_done else "Settings failed")
                    broker.publish("trace", {"stage": "scalpel", "msg": f"ui.tweaks {serial} tx={rec.normalized_result.get('tx_id')}"})
                    self._send_json({"ok": True, "evidence": rec.to_dict()})
                    return

                if path == "/api/action/ios-profile":
                    udid_val = body.get("udid")
                    if udid_val is not None and not isinstance(udid_val, str):
                        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "deck.ios_profile", "udid must be a string.")
                    rec = ios_m.forge_and_install_profile(
                        udid_val or None,
                        dns_preset=body.get("dns_preset") if "dns_preset" in body else "mullvad-adblock",
                        nextdns_id=body.get("nextdns_id") if "nextdns_id" in body else None,
                        lockscreen_hardening=_req_bool("lockscreen_hardening", False, "deck.ios_profile"),
                        install_to_device=_req_bool("install_to_device", False, "deck.ios_profile"),
                    )
                    self._send_json({"ok": True, "evidence": rec.to_dict()})
                    return

                if path == "/api/action/undo":
                    raw_tx = body.get("tx_id")
                    if not isinstance(raw_tx, str) or not raw_tx.strip() or "\x00" in raw_tx:
                        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "deck.undo", "tx_id must be a non-empty string.")
                    raw_aids = body.get("action_ids")
                    if raw_aids is not None and (
                        not isinstance(raw_aids, list)
                        or not raw_aids
                        or not all(isinstance(a, str) and a.strip() for a in raw_aids)
                    ):
                        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "deck.undo", "action_ids must be a non-empty list of strings.")
                    tx_clean = raw_tx.strip()
                    tx_before = store.get_transaction(tx_clean)
                    dev_lock_id = str(tx_before.get("device_id") or "")
                    op_total = len(raw_aids) if isinstance(raw_aids, list) else (len((tx_before.get("plan") or {}).get("actions") or []) or 1)
                    op_label = (
                        f"Restoring {len(raw_aids)} item(s) from checkpoint"
                        if isinstance(raw_aids, list)
                        else f"Restoring checkpoint {tx_clean}"
                    )
                    if dev_lock_id:
                        _begin_device_op(dev_lock_id, "undo", op_label, total=op_total)
                    ok_done = False
                    try:
                        rec = undo_transaction(
                            tx_clean,
                            action_ids=[a.strip() for a in raw_aids] if isinstance(raw_aids, list) else None,
                            adb=adb,
                            ledger=store,
                            progress_cb=(
                                (lambda d, t, tgt, st: _update_device_op(dev_lock_id, done=d, total=t, detail=f"{d}/{t}: {tgt} ({st})"))
                                if dev_lock_id
                                else None
                            ),
                        )
                        ok_done = rec.normalized_result.get("status") in {"rolled_back", "partially_restored"}
                    finally:
                        if dev_lock_id:
                            _end_device_op(dev_lock_id, ok=ok_done, detail="Restore complete" if ok_done else "Restore partial/failed")
                    if rec.normalized_result.get("status") in {"rolled_back", "partially_restored"}:
                        dev_id = str(tx_before.get("device_id") or "")
                        tx_after = store.get_transaction(tx_clean)
                        plan_after = tx_after.get("plan") or {}
                        restored_after = {str(x) for x in (plan_after.get("restored_action_ids") or [])}
                        is_full_rb = str(tx_after.get("status") or "") == "rolled_back"
                        cage_actions_by_pkg: dict[str, set[str]] = {}
                        for a in (plan_after.get("actions") or []):
                            aid = str(a.get("action_id") or "")
                            kind = a.get("kind")
                            params = a.get("parameters") or {}
                            is_cage_act = (
                                aid.startswith("cage.")
                                or (kind == "set_standby_bucket" and params.get("bucket") == "restricted")
                                or (kind == "set_appop" and params.get("op") in {"RUN_ANY_IN_BACKGROUND", "RUN_IN_BACKGROUND"})
                                or kind in {"remove_doze_whitelist", "add_netpolicy_bg_blacklist"}
                            )
                            if is_cage_act and a.get("target") and a.get("revert_kind"):
                                pkg_k = str(a["target"]).split("/", 1)[0]
                                cage_actions_by_pkg.setdefault(pkg_k, set()).add(aid)
                        uncaged = {
                            pkg_k
                            for pkg_k, aids in cage_actions_by_pkg.items()
                            if is_full_rb or (aids and aids <= restored_after)
                        }
                        if dev_id and uncaged:
                            with session_lock:
                                session_caged.get(dev_id, set()).difference_update(uncaged)
                        if dev_id:
                            with session_lock:
                                session_permissions.pop(dev_id, None)
                                session_core_vault.pop(dev_id, None)
                    broker.publish("trace", {"stage": "undo", "msg": f"restore.applied {tx_clean} ({rec.normalized_result.get('status')})"})
                    self._send_json({"ok": True, "evidence": rec.to_dict()})
                    return

                if path == "/api/action/obtainium":
                    apps = body.get("apps")
                    if apps is not None and not isinstance(apps, list):
                        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "deck.obtainium", "apps must be a list.")
                    rec = tools_m.build_obtainium_import(apps=[str(a) for a in apps] if isinstance(apps, list) else None)
                    self._send_json({"ok": True, "evidence": rec.to_dict()})
                    return

                # ---- JAILBROKEN iOS (SSH) ACTION ROUTES ----
                if path in {
                    "/api/action/ios-jb-audit",
                    "/api/action/ios-jb-tweaks",
                    "/api/action/ios-jb-tweak-toggle",
                    "/api/action/ios-jb-crash-triage",
                    "/api/action/ios-jb-clean",
                    "/api/action/ios-jb-hosts",
                }:
                    raw_target = body.get("target")
                    if not isinstance(raw_target, str) or not raw_target.strip():
                        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "deck.ios_jb", "target must be an SSH target string like 'mobile@192.168.1.42'.")
                    raw_port = body.get("port")
                    if raw_port is not None and (isinstance(raw_port, bool) or not isinstance(raw_port, int)):
                        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "deck.ios_jb", "port must be an integer.")
                    raw_key = body.get("identity_file")
                    if raw_key is not None and not isinstance(raw_key, str):
                        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "deck.ios_jb", "identity_file must be a string path.")
                    jb_kw = {"port": raw_port, "identity_file": raw_key or None}

                    if path == "/api/action/ios-jb-audit":
                        rec = ios_jb.audit_jb_device(raw_target.strip(), **jb_kw)
                    elif path == "/api/action/ios-jb-tweaks":
                        rec = ios_jb.list_tweaks(raw_target.strip(), **jb_kw)
                    elif path == "/api/action/ios-jb-tweak-toggle":
                        raw_dy = body.get("dylib_name")
                        if not isinstance(raw_dy, str) or not raw_dy.strip():
                            raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "deck.ios_jb", "dylib_name must be a non-empty string.")
                        rec = ios_jb.toggle_tweak(
                            raw_target.strip(),
                            raw_dy.strip(),
                            enabled=_req_bool("enabled", False),
                            respring=_req_bool("respring", False),
                            **jb_kw,
                        )
                    elif path == "/api/action/ios-jb-crash-triage":
                        rec = ios_jb.triage_crashing_tweaks(raw_target.strip(), **jb_kw)
                    elif path == "/api/action/ios-jb-clean":
                        rec = ios_jb.deep_clean_jb(
                            raw_target.strip(),
                            include_apt=_req_bool("include_apt", True),
                            include_crashes=_req_bool("include_crashes", True),
                            include_app_caches=_req_bool("include_app_caches", False),
                            dry_run=_req_bool("dry_run", True),
                            **jb_kw,
                        )
                    else:
                        raw_act = body.get("action", "audit")
                        if not isinstance(raw_act, str):
                            raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "deck.ios_jb", "action must be a string.")
                        rec = ios_jb.manage_hosts_blocker(raw_target.strip(), action=raw_act, **jb_kw)
                    self._send_json({"ok": True, "evidence": rec.to_dict()})
                    return

                self._send_json({"ok": False, "error": {"message": f"Unknown route: {path}"}}, status=404)
            except _DeviceBusyConflict as exc:
                self._send_json(
                    {
                        "ok": False,
                        "busy": True,
                        "active_op": exc.active,
                        "error": {
                            "category": "device_busy",
                            "message": f"Busy: '{exc.active.get('label', 'an operation')}' is already running on this phone ({exc.active.get('detail', 'in progress')}). Wait for it to finish.",
                        },
                    },
                    status=409,
                )
            except SuperPhreakError as exc:
                self._send_json(exc.to_dict(), status=400)
            except Exception as exc:
                self._send_json({"ok": False, "error": {"message": str(exc)}}, status=500)

    class _SignalDeskServer(ThreadingHTTPServer):
        daemon_threads = True

        def shutdown(self) -> None:
            _stop_qr_drop()
            broker.close()
            super().shutdown()

        def server_close(self) -> None:
            _stop_qr_drop()
            broker.close()
            super().server_close()

    return _SignalDeskServer((host, port), DeckHandler)


def serve_deck(
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    open_browser: bool = True,
    ledger: EvidenceLedger | None = None,
) -> None:
    server = create_deck_server(host=host, port=port, ledger=ledger)
    actual_port = server.server_address[1]
    url = f"http://{host}:{actual_port}/"
    print(f"SuperPhreak Control Deck listening at {url} (127.0.0.1 local-only; Ctrl+C to stop)")
    if open_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
