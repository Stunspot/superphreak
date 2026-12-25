"""Deep iOS Execution Muscle: live PKTAP tracker sniffing, multi-payload profiles, storage/crash/TCC audits, and SpringBoard declutter."""

from __future__ import annotations

import copy
import json
import plistlib
import re
import sqlite3
import urllib.parse
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from superphreak.domain.brick_guard import evaluate_actions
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
from superphreak.parsers.feeds import FeedRegistry, default_feed_registry
from superphreak.parsers.ios_backup import inspect_ios_backup
from superphreak.parsers.ios_ips import inspect_ios_ips
from superphreak.parsers.ios_mobileconfig import build_dns_mobileconfig
from superphreak.parsers.pcap_dns import inspect_pcap_trackers
from superphreak.providers.ios_provider import IosProvider, _validate_ios_ident, validate_ios_udid

_PROFILE_NS = uuid.UUID("72a4f5c1-5e19-4a0e-a7cf-62d91f48e201")
_TCC_FILE_ID_RE = re.compile(r"^[A-Fa-f0-9]{8,128}\Z")

# Common high-distraction social/shopping apps moved into a Calm Quarantine folder during SpringBoard declutter.
DEFAULT_CALM_QUARANTINE_BUNDLES: set[str] = {
    "com.burbn.instagram",
    "com.zhiliaoapp.musically",  # TikTok
    "com.atebits.Tweetie2",  # X / Twitter
    "com.facebook.Facebook",
    "com.reddit.Reddit",
    "com.google.ios.youtube",
    "com.toyopagroup.picaboo",  # Snapchat
    "com.einnovation.temu",
    "com.amazon.Amazon",
}

_TCC_SERVICE_NAMES: dict[str, str] = {
    "kTCCServiceAddressBook": "Contacts",
    "kTCCServiceCamera": "Camera",
    "kTCCServiceMicrophone": "Microphone",
    "kTCCServicePhotos": "Photos",
    "kTCCServicePhotosAdd": "Photos (Add)",
    "kTCCServiceCalendar": "Calendar",
    "kTCCServiceReminders": "Reminders",
    "kTCCServiceBluetoothAlways": "Bluetooth",
    "kTCCServiceMediaLibrary": "Media Library",
    "kTCCServiceMotion": "Motion & Fitness",
    "kTCCServiceFaceID": "Face ID",
}


class IosMuscle:
    """Real deterministic non-jailbreak iOS execution and audit engine over pymobiledevice3 + Apple formats."""

    def __init__(
        self,
        *,
        ios: IosProvider | None = None,
        ledger: EvidenceLedger | None = None,
        feeds: FeedRegistry | None = None,
    ) -> None:
        self.ios = ios or IosProvider()
        self.ledger = ledger or EvidenceLedger()
        self.feeds = feeds or default_feed_registry(self.ledger.feeds_dir)

    # =========================================================================
    # 1. LIVE WIRE-LEVEL TRACKER SNIFFER (com.apple.pcapd + Apple PKTAP)
    # =========================================================================

    def sniff_live_trackers(
        self,
        udid: str,
        *,
        duration_s: int = 20,
        auto_install_dns_preset: str | None = None,
    ) -> EvidenceRecord:
        """Capture live iPhone network traffic via com.apple.pcapd, decode Apple PKTAP per-app trackers, and optionally block via DNS profile."""
        clean = validate_ios_udid(udid, "ios.sniff_trackers")
        cap_dir = self.ledger.state_dir / "captures"
        cap_dir.mkdir(parents=True, exist_ok=True)
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        cap_path = cap_dir / f"ios-{clean[:8]}-{ts}.pcap"

        cap_meta = self.ios.capture_pcap(clean, cap_path, duration_s=duration_s)
        pcap_ev = inspect_pcap_trackers(cap_path, feeds=self.feeds)

        dns_installed = None
        if auto_install_dns_preset:
            dns_ev = self.forge_and_install_profile(
                clean,
                dns_preset=auto_install_dns_preset,
                install_to_device=True,
            )
            dns_installed = dns_ev.normalized_result

        rec = make_evidence(
            operation="ios_sniff_live_trackers",
            subject={"kind": "ios_device", "udid": clean, "capture_path": str(cap_path)},
            normalized_result={
                "udid": clean,
                "capture": cap_meta,
                "tracker_analysis": pcap_ev.normalized_result,
                "auto_installed_dns": dns_installed,
            },
            provider="superphreak-ios-muscle",
            claim_basis=ClaimBasis.OBSERVED,
            coverage=pcap_ev.coverage,
            mutates_target=bool(auto_install_dns_preset),
            limitations=list(pcap_ev.limitations),
        )
        self.ledger.save_evidence(rec)
        return rec

    # =========================================================================
    # 2. MULTI-PAYLOAD SOVEREIGNTY .mobileconfig FORGE & DIRECT USB INSTALL
    # =========================================================================

    def forge_and_install_profile(
        self,
        udid: str | None = None,
        *,
        dns_preset: str | None = "mullvad-adblock",
        nextdns_id: str | None = None,
        controld_id: str | None = None,
        doh_url: str | None = None,
        dot_hostname: str | None = None,
        excluded_ssids: list[str] | None = None,
        block_diagnostics: bool = True,
        limit_ad_tracking: bool = True,
        lockscreen_hardening: bool = False,
        output_path: Path | None = None,
        install_to_device: bool = False,
    ) -> EvidenceRecord:
        """Build a multi-payload Apple .mobileconfig (Encrypted DNS + privacy/lockscreen restrictions) and optionally USB-install with Undo."""
        if install_to_device and not udid:
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="ios.forge_profile",
                message="install_to_device=True requires a valid iOS UDID.",
            )
        clean_udid = validate_ios_udid(udid, "ios.forge_profile") if udid else None

        dns_xml, dns_meta = build_dns_mobileconfig(
            preset=None if (nextdns_id or controld_id or doh_url or dot_hostname) else dns_preset,
            nextdns_id=nextdns_id,
            controld_id=controld_id,
            doh_url=doh_url,
            dot_hostname=dot_hostname,
            excluded_ssids=excluded_ssids,
        )
        root_plist = plistlib.loads(dns_xml)
        profile_id = f"{dns_meta['profile_id']}.sovereignty"
        root_plist["PayloadIdentifier"] = profile_id
        root_plist["PayloadDisplayName"] = f"{dns_meta['display_name']} + Privacy Hardening"
        root_plist["PayloadUUID"] = str(uuid.uuid5(_PROFILE_NS, f"{profile_id}:root")).upper()

        restrictions: dict[str, Any] = {}
        supervised_only_notes: list[str] = []
        if block_diagnostics:
            restrictions["allowDiagnosticSubmission"] = False
            supervised_only_notes.append("allowDiagnosticSubmission (enforced on Supervised devices; advisory otherwise)")
        if limit_ad_tracking:
            restrictions["forceLimitAdTracking"] = True
        if lockscreen_hardening:
            restrictions["allowLockScreenControlCenter"] = False
            restrictions["allowLockScreenTodayView"] = False
            restrictions["allowAssistantWhileLocked"] = False
            restrictions["allowUSBRestrictedMode"] = False  # Enforces USB Restricted Mode when locked
            supervised_only_notes.append("lockscreen & USB restricted mode keys (best enforced on Supervised devices)")

        if restrictions:
            restr_payload = {
                "PayloadType": "com.apple.applicationaccess",
                "PayloadVersion": 1,
                "PayloadIdentifier": f"{profile_id}.restrictions",
                "PayloadUUID": str(uuid.uuid5(_PROFILE_NS, f"{profile_id}:restrictions")).upper(),
                "PayloadDisplayName": "SuperPhreak Privacy & Lock-Screen Restrictions",
                **restrictions,
            }
            root_plist["PayloadContent"].append(restr_payload)

        xml_bytes = plistlib.dumps(root_plist, fmt=plistlib.FMT_XML, sort_keys=True)
        _validate_ios_ident(profile_id, "ios.forge_profile", "profile identifier")
        if output_path is not None:
            out_file = output_path
        else:
            profiles_root = self.ledger.profiles_dir.resolve()
            profiles_root.mkdir(parents=True, exist_ok=True)
            out_file = (profiles_root / f"{profile_id}.mobileconfig").resolve()
            if not out_file.is_relative_to(profiles_root):
                raise SuperPhreakError(
                    category=ErrorCategory.PATH_SAFETY_VIOLATION,
                    operation="ios.forge_profile",
                    message=f"Unsafe profile destination derived from '{profile_id}'.",
                )
        out_file.parent.mkdir(parents=True, exist_ok=True)
        out_file.write_bytes(xml_bytes)
        sha = compute_sha256_bytes(xml_bytes)

        install_res = None
        tx_art = None
        if install_to_device and clean_udid:
            act = PlannedAction(
                action_id="ios.profile#1",
                os=DeviceOS.IOS,
                kind="install_ios_profile",
                target=profile_id,
                parameters={"profile_path": str(out_file)},
                revert_kind="remove_ios_profile",
                revert_parameters={"profile_id": profile_id},
                reason="Install SuperPhreak Sovereignty .mobileconfig profile",
            )
            tx_id = f"tx-{uuid.uuid4().hex[:12]}"
            tx_art = prepare_transaction_artifacts(
                tx_id=tx_id,
                device_id=clean_udid,
                os_kind=DeviceOS.IOS,
                actions=[act],
                transactions_root=self.ledger.transactions_dir,
            )
            try:
                install_res = self.ios.install_profile(clean_udid, out_file)
            except SuperPhreakError as exc:
                tx_art = prepare_transaction_artifacts(
                    tx_id=tx_id,
                    device_id=clean_udid,
                    os_kind=DeviceOS.IOS,
                    actions=[],
                    transactions_root=self.ledger.transactions_dir,
                )
                self.ledger.save_transaction(
                    tx_id=tx_id,
                    device_id=clean_udid,
                    os_name="ios",
                    status="failed",
                    undo_dir=Path(tx_art["tx_dir"]),
                    plan=tx_art["manifest"],
                    results=[{"action_id": act.action_id, "status": "failed", "target": profile_id, "error": exc.message}],
                )
                raise
            self.ledger.save_transaction(
                tx_id=tx_id,
                device_id=clean_udid,
                os_name="ios",
                status="completed",
                undo_dir=Path(tx_art["tx_dir"]),
                plan=tx_art["manifest"],
                results=[{"action_id": act.action_id, "status": "applied", "target": profile_id, "result": install_res}],
            )

        rec = make_evidence(
            operation="ios_forge_sovereignty_profile",
            subject={"kind": "ios_profile", "profile_id": profile_id, "udid": clean_udid},
            normalized_result={
                "profile_id": profile_id,
                "output_path": str(out_file),
                "sha256": sha,
                "size_bytes": len(xml_bytes),
                "dns_settings": dns_meta["dns_settings"],
                "restrictions": restrictions,
                "installed_to_device": bool(install_res),
                "install_result": install_res,
                "tx_id": tx_art["tx_id"] if tx_art else None,
                "undo_artifacts": (
                    {"undo_sh": tx_art["undo_sh"], "undo_ps1": tx_art["undo_ps1"]} if tx_art else None
                ),
            },
            provider="superphreak-ios-muscle",
            claim_basis=ClaimBasis.OBSERVED,
            coverage=CoverageStatus.COMPLETE,
            mutates_target=bool(install_res),
            limitations=supervised_only_notes,
        )
        self.ledger.save_evidence(rec)
        return rec

    # =========================================================================
    # 3. REAL iOS STORAGE HOGS (APP SIZES), AFC MEDIA, CRASH CLEANER & TCC AUDIT
    # =========================================================================

    def audit_storage_and_crashes(
        self,
        udid: str,
        *,
        pull_crashes: bool = True,
        clear_crashes: bool = False,
    ) -> EvidenceRecord:
        """Rank installed iPhone apps by exact Dynamic (cache/docs) & Static disk usage, check AFC media, and audit/clean .ips crashes."""
        clean = validate_ios_udid(udid, "ios.audit_storage")
        apps = self.ios.list_apps(clean, app_type="User", calculate_sizes=True)
        apps_by_dynamic = sorted(apps, key=lambda a: (-a.get("dynamic_bytes", 0), -a.get("total_bytes", 0)))
        total_static = sum(a.get("static_bytes", 0) for a in apps)
        total_dynamic = sum(a.get("dynamic_bytes", 0) for a in apps)

        afc_summary: dict[str, Any] = {}
        for folder in ("/DCIM", "/Downloads", "/Recordings"):
            try:
                entries = self.ios.afc_ls(clean, folder)
                afc_summary[folder] = {"entry_count": len(entries), "sample": entries[:20]}
            except SuperPhreakError:
                afc_summary[folder] = {"entry_count": None, "sample": []}

        crash_summary: dict[str, Any] = {"pulled": False, "ips_count": 0, "top_crashing_apps": []}
        if pull_crashes:
            ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            crash_dir = self.ledger.state_dir / "ios_crashes" / f"{clean[:12]}-{ts}-{uuid.uuid4().hex[:6]}"
            pulled = self.ios.pull_crashes(clean, crash_dir)
            app_crash_counts: dict[str, int] = {}
            parsed_crashes: list[dict[str, Any]] = []
            for f in pulled["ips_files"][:60]:
                try:
                    ev = inspect_ios_ips(Path(f))
                    nr = ev.normalized_result
                    name = str(nr.get("app_name") or nr.get("bundle_id") or "unknown")
                    app_crash_counts[name] = app_crash_counts.get(name, 0) + 1
                    parsed_crashes.append(
                        {
                            "file": Path(f).name,
                            "app_name": name,
                            "bug_type": nr.get("bug_type"),
                            "signal": (nr.get("crash") or {}).get("exception_signal"),
                        }
                    )
                except SuperPhreakError:
                    continue
            cleared = self.ios.clear_crashes(clean) if clear_crashes else None
            crash_summary = {
                "pulled": True,
                "ips_count": pulled["ips_count"],
                "top_crashing_apps": [
                    {"app": k, "count": v}
                    for k, v in sorted(app_crash_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:15]
                ],
                "sample_crashes": parsed_crashes[:15],
                "cleared_from_device": bool(cleared),
            }

        rec = make_evidence(
            operation="ios_audit_storage_and_crashes",
            subject={"kind": "ios_device", "udid": clean},
            normalized_result={
                "udid": clean,
                "user_app_count": len(apps),
                "total_app_static_mb": round(total_static / (1024 * 1024), 2),
                "total_app_dynamic_cache_mb": round(total_dynamic / (1024 * 1024), 2),
                "top_cache_hogs": apps_by_dynamic[:25],
                "afc_media": afc_summary,
                "crashes": crash_summary,
            },
            provider="superphreak-ios-muscle",
            claim_basis=ClaimBasis.OBSERVED,
            coverage=CoverageStatus.COMPLETE,
            mutates_target=clear_crashes,
        )
        self.ledger.save_evidence(rec)
        return rec

    def audit_backup_tcc_permissions(self, backup_dir: Path) -> EvidenceRecord:
        """Read Apple's real SQLite `Library/TCC/TCC.db` from an unencrypted local iOS backup to expose every granted sensor permission."""
        bkp_ev = inspect_ios_backup(backup_dir)
        if bkp_ev.normalized_result.get("is_encrypted") is True:
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="ios.audit_backup_tcc",
                message="Backup is encrypted; decrypt it first before querying TCC.db.",
            )

        manifest_db = backup_dir / "Manifest.db"
        if not manifest_db.exists():
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="ios.audit_backup_tcc",
                message=f"Manifest.db not found in {backup_dir}.",
            )

        tcc_file_id: str | None = None
        manifest_uri = f"file:{urllib.parse.quote(manifest_db.resolve().as_posix(), safe='/:')}?mode=ro"
        try:
            mconn = sqlite3.connect(manifest_uri, uri=True)
            try:
                row = mconn.execute(
                    "SELECT fileID FROM Files WHERE domain='HomeDomain' AND relativePath='Library/TCC/TCC.db' LIMIT 1"
                ).fetchone()
                if row:
                    tcc_file_id = str(row[0])
            finally:
                mconn.close()
        except sqlite3.Error as exc:
            raise SuperPhreakError(
                category=ErrorCategory.UNREADABLE_OUTPUT,
                operation="ios.audit_backup_tcc",
                message=f"Could not read Manifest.db SQLite database: {exc}",
            ) from exc

        grants: list[dict[str, Any]] = []
        unknowns: list[str] = []
        if not tcc_file_id:
            unknowns.append("HomeDomain:Library/TCC/TCC.db not present in backup Manifest.db.")
        elif not _TCC_FILE_ID_RE.match(tcc_file_id):
            raise SuperPhreakError(
                category=ErrorCategory.PATH_SAFETY_VIOLATION,
                operation="ios.audit_backup_tcc",
                message=f"Refusing unsafe Manifest.db fileID for TCC.db: '{tcc_file_id!r}'.",
            )
        else:
            # iOS backups store files under <backup>/<first2>/<fileID> (or directly at <backup>/<fileID>)
            bkp_root = backup_dir.resolve()
            cand_nested = (bkp_root / tcc_file_id[:2] / tcc_file_id).resolve()
            cand_flat = (bkp_root / tcc_file_id).resolve()
            tcc_path = cand_nested if cand_nested.exists() else cand_flat
            if not tcc_path.is_relative_to(bkp_root):
                raise SuperPhreakError(
                    category=ErrorCategory.PATH_SAFETY_VIOLATION,
                    operation="ios.audit_backup_tcc",
                    message="Resolved TCC.db path escaped backup root.",
                )
            if not tcc_path.exists():
                unknowns.append(f"TCC.db fileID '{tcc_file_id}' missing on disk.")
            else:
                tcc_uri = f"file:{urllib.parse.quote(tcc_path.as_posix(), safe='/:')}?mode=ro"
                try:
                    tconn = sqlite3.connect(tcc_uri, uri=True)
                    try:
                        cols = {r[1] for r in tconn.execute("PRAGMA table_info(access)").fetchall()}
                        auth_col = "auth_value" if "auth_value" in cols else "allowed"
                        rows = tconn.execute(f"SELECT service, client, {auth_col} FROM access").fetchall()
                        for service, client, auth_val in rows:
                            allowed = int(auth_val or 0) > 0
                            grants.append(
                                {
                                    "bundle_id": str(client),
                                    "service": str(service),
                                    "sensor": _TCC_SERVICE_NAMES.get(str(service), str(service)),
                                    "granted": allowed,
                                    "raw_auth_value": auth_val,
                                }
                            )
                    finally:
                        tconn.close()
                except (sqlite3.Error, ValueError, TypeError) as exc:
                    raise SuperPhreakError(
                        category=ErrorCategory.UNREADABLE_OUTPUT,
                        operation="ios.audit_backup_tcc",
                        message=f"Could not read TCC.db SQLite table: {exc}",
                    ) from exc

        grants.sort(key=lambda g: (not g["granted"], g["sensor"], g["bundle_id"]))
        rec = make_evidence(
            operation="ios_audit_backup_tcc",
            subject={"kind": "ios_backup_tcc", "path": str(backup_dir)},
            normalized_result={
                "backup_device": bkp_ev.normalized_result.get("device"),
                "tcc_record_count": len(grants),
                "granted_count": sum(1 for g in grants if g["granted"]),
                "grants": grants,
            },
            provider="superphreak-ios-muscle",
            claim_basis=ClaimBasis.OBSERVED,
            coverage=CoverageStatus.COMPLETE if not unknowns else CoverageStatus.PARTIAL,
            mutates_target=False,
            unknowns=unknowns,
        )
        self.ledger.save_evidence(rec)
        return rec

    # =========================================================================
    # 4. REAL iOS SPRINGBOARD HOME SCREEN BACKUP, CALM DECLUTTER & RESTORE
    # =========================================================================

    def backup_springboard_layout(self, udid: str, *, output_path: Path | None = None) -> EvidenceRecord:
        """Snapshot an iPhone's exact Home Screen icon & folder layout to JSON for one-click restore."""
        clean = validate_ios_udid(udid, "ios.springboard_backup")
        state = self.ios.get_springboard_state(clean)
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        dest = output_path or (self.ledger.state_dir / "springboard" / f"springboard-{clean[:8]}-{ts}.json")
        dest.parent.mkdir(parents=True, exist_ok=True)
        raw = (json.dumps(state, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
        dest.write_bytes(raw)
        rec = make_evidence(
            operation="ios_backup_springboard",
            subject={"kind": "ios_device", "udid": clean},
            normalized_result={
                "udid": clean,
                "backup_path": str(dest),
                "sha256": compute_sha256_bytes(raw),
                "page_count": len(state) if isinstance(state, list) else None,
            },
            provider="superphreak-ios-muscle",
            claim_basis=ClaimBasis.OBSERVED,
            coverage=CoverageStatus.COMPLETE,
            mutates_target=False,
        )
        self.ledger.save_evidence(rec)
        return rec

    def declutter_springboard_calm(
        self,
        udid: str,
        *,
        quarantine_bundles: list[str] | None = None,
        folder_name: str = "Quarantine",
        dry_run: bool = True,
    ) -> EvidenceRecord:
        """Move distracting social/shopping apps off iOS Home Screen pages into a Quarantine folder (with automatic layout backup!)."""
        clean = validate_ios_udid(udid, "ios.springboard_declutter")
        clean_folder = str(folder_name or "").strip()
        if not clean_folder or len(clean_folder) > 64 or any(ord(c) < 32 for c in clean_folder):
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="ios.springboard_declutter",
                message="folder_name must be a non-empty printable string up to 64 characters.",
            )
        state = self.ios.get_springboard_state(clean)
        if not isinstance(state, list) or len(state) < 2:
            raise SuperPhreakError(
                category=ErrorCategory.UNREADABLE_OUTPUT,
                operation="ios.springboard_declutter",
                message="Unexpected SpringBoard state structure; expected list of [dock, page1, ...].",
            )

        backup_ev = self.backup_springboard_layout(clean)
        targets = set(quarantine_bundles) if quarantine_bundles else set(DEFAULT_CALM_QUARANTINE_BUNDLES)
        new_state = copy.deepcopy(state)
        moved_items: list[dict[str, Any]] = []

        # Keep dock (index 0) untouched; scan Home Screen pages (index 1..N)
        for page_idx in range(1, len(new_state)):
            page = new_state[page_idx]
            if not isinstance(page, list):
                continue
            kept = []
            for item in page:
                bid = item.get("bundleIdentifier") if isinstance(item, dict) else None
                if bid and bid in targets:
                    moved_items.append(item)
                else:
                    kept.append(item)
            new_state[page_idx] = kept

        if moved_items:
            quarantine_folder = {
                "displayName": clean_folder,
                "iconLists": [moved_items],
                "listType": "folder",
            }
            new_state.append([quarantine_folder])

        applied = False
        new_layout_path = None
        if not dry_run and moved_items:
            ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            out_path = self.ledger.state_dir / "springboard" / f"calm-{clean[:8]}-{ts}.json"
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(json.dumps(new_state, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            self.ios.set_springboard_state(clean, out_path)
            applied = True
            new_layout_path = str(out_path)

        rec = make_evidence(
            operation="ios_declutter_springboard",
            subject={"kind": "ios_device", "udid": clean},
            normalized_result={
                "udid": clean,
                "dry_run": dry_run,
                "applied": applied,
                "moved_count": len(moved_items),
                "moved_bundles": [m.get("bundleIdentifier") for m in moved_items],
                "folder_name": clean_folder,
                "original_backup_path": backup_ev.normalized_result["backup_path"],
                "applied_layout_path": new_layout_path,
            },
            provider="superphreak-ios-muscle",
            claim_basis=ClaimBasis.OBSERVED if applied else ClaimBasis.DERIVED,
            coverage=CoverageStatus.COMPLETE,
            mutates_target=applied,
        )
        self.ledger.save_evidence(rec)
        return rec

    def uninstall_apps_batch(
        self,
        udid: str,
        bundle_ids: list[str],
        *,
        declared_capabilities: list[str] | None = None,
        skip_blocked: bool = False,
        dry_run: bool = True,
    ) -> EvidenceRecord:
        """Brick-Guard-checked batch iOS user app removal over USB via pymobiledevice3."""
        clean = validate_ios_udid(udid, "ios.uninstall_batch")
        if not isinstance(bundle_ids, list) or not all(isinstance(b, str) and b.strip() for b in bundle_ids):
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="ios.uninstall_batch",
                message="bundle_ids must be a list of non-empty bundle identifier strings.",
            )
        actions = [
            PlannedAction(
                action_id=f"ios.rm#{i}",
                os=DeviceOS.IOS,
                kind="uninstall_ios_app",
                target=bid,
                revert_kind="manual_reinstall_appstore",
                reason="User-selected iOS app cleanup",
            )
            for i, bid in enumerate(bundle_ids, start=1)
        ]
        verdict = evaluate_actions(actions, declared_capabilities=declared_capabilities)
        if dry_run:
            rec = make_evidence(
                operation="ios_uninstall_batch",
                subject={"kind": "ios_device", "udid": clean},
                normalized_result={"udid": clean, "dry_run": True, "brick_guard": verdict.to_dict()},
                provider="superphreak-ios-muscle",
                claim_basis=ClaimBasis.DERIVED,
                coverage=CoverageStatus.COMPLETE,
                mutates_target=False,
            )
            self.ledger.save_evidence(rec)
            return rec

        if not verdict.passed and not skip_blocked:
            raise SuperPhreakError(
                category=ErrorCategory.BRICK_GUARD_BLOCKED,
                operation="ios.uninstall_batch",
                message=f"Brick Guard blocked {len(verdict.blocked_actions)} iOS app removal(s).",
                details={"brick_guard": verdict.to_dict()},
            )
        results: list[dict[str, Any]] = []
        failed_count = 0
        for act in verdict.safe_actions:
            try:
                res = self.ios.uninstall_app(clean, act.target)
                results.append({"bundle_id": act.target, "status": "applied", "result": res})
            except SuperPhreakError as exc:
                failed_count += 1
                results.append({"bundle_id": act.target, "status": "failed", "error": exc.message})
        removed_count = sum(1 for r in results if r["status"] == "applied")
        status = "completed" if failed_count == 0 else ("partial_failure" if removed_count > 0 else "failed")
        rec = make_evidence(
            operation="ios_uninstall_batch",
            subject={"kind": "ios_device", "udid": clean},
            normalized_result={
                "udid": clean,
                "dry_run": False,
                "status": status,
                "removed_count": removed_count,
                "failed_count": failed_count,
                "skipped_blocked_count": len(verdict.blocked_actions),
                "results": results,
            },
            provider="superphreak-ios-muscle",
            claim_basis=ClaimBasis.OBSERVED,
            coverage=CoverageStatus.COMPLETE if failed_count == 0 else CoverageStatus.PARTIAL,
            mutates_target=removed_count > 0,
        )
        self.ledger.save_evidence(rec)
        return rec
