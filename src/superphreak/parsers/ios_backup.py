"""Pure-stdlib local iOS backup analyzer (Info.plist, Manifest.plist, and SQLite Manifest.db)."""

from __future__ import annotations

import plistlib
import sqlite3
import urllib.parse
from collections import Counter
from pathlib import Path
from typing import Any

from superphreak.domain.errors import ErrorCategory, SuperPhreakError
from superphreak.domain.evidence import (
    ClaimBasis,
    CoverageStatus,
    EvidenceRecord,
    make_evidence,
)


def inspect_ios_backup(backup_dir: Path) -> EvidenceRecord:
    """Inspect a local iOS backup directory for device metadata, installed apps, encryption state, and domain bloat."""
    if not backup_dir.exists() or not backup_dir.is_dir():
        raise SuperPhreakError(
            category=ErrorCategory.INVALID_REQUEST,
            operation="inspect_ios_backup",
            message=f"iOS backup directory not found: {backup_dir}",
        )

    info_path = backup_dir / "Info.plist"
    manifest_plist_path = backup_dir / "Manifest.plist"
    manifest_db_path = backup_dir / "Manifest.db"

    limitations: list[str] = []
    unknowns: list[str] = []
    device_meta: dict[str, Any] = {}
    installed_apps: list[str] = []
    is_encrypted: bool | None = None

    if info_path.exists():
        try:
            info = plistlib.loads(info_path.read_bytes())
        except Exception as exc:
            raise SuperPhreakError(
                category=ErrorCategory.UNREADABLE_OUTPUT,
                operation="inspect_ios_backup",
                message=f"Corrupt Info.plist in iOS backup: {exc}",
            ) from exc
        if not isinstance(info, dict):
            raise SuperPhreakError(
                category=ErrorCategory.UNREADABLE_OUTPUT,
                operation="inspect_ios_backup",
                message="Info.plist root must be a dictionary.",
            )
        device_meta = {
            "device_name": info.get("Device Name"),
            "product_name": info.get("Product Name"),
            "product_type": info.get("Product Type"),
            "product_version": info.get("Product Version"),
            "build_version": info.get("Build Version"),
            "serial_number": info.get("Serial Number"),
            "last_backup_date": str(info.get("Last Backup Date")) if info.get("Last Backup Date") else None,
        }
        apps_raw = info.get("Installed Applications") or []
        installed_apps = sorted(str(a) for a in apps_raw)
    else:
        unknowns.append("Info.plist missing; device identity metadata unavailable.")

    if manifest_plist_path.exists():
        try:
            mplist = plistlib.loads(manifest_plist_path.read_bytes())
        except Exception as exc:
            raise SuperPhreakError(
                category=ErrorCategory.UNREADABLE_OUTPUT,
                operation="inspect_ios_backup",
                message=f"Corrupt Manifest.plist in iOS backup: {exc}",
            ) from exc
        if not isinstance(mplist, dict):
            raise SuperPhreakError(
                category=ErrorCategory.UNREADABLE_OUTPUT,
                operation="inspect_ios_backup",
                message="Manifest.plist root must be a dictionary.",
            )
        is_encrypted = bool(mplist.get("IsEncrypted", False))
        if not installed_apps and isinstance(mplist.get("Applications"), dict):
            installed_apps = sorted(str(k) for k in mplist["Applications"].keys())
    else:
        unknowns.append("Manifest.plist missing; backup encryption status unknown.")

    domain_counts: list[dict[str, Any]] = []
    total_files = 0
    forensic_artifacts_present: list[str] = []

    if is_encrypted is True:
        limitations.append(
            "Backup is encrypted (IsEncrypted=True). Manifest.db is not decrypted by Tier-0 static inspection; decrypt with user password or pymobiledevice3 before inspecting file domains."
        )
    elif manifest_db_path.exists():
        manifest_uri = f"file:{urllib.parse.quote(manifest_db_path.resolve().as_posix(), safe='/:')}?mode=ro"
        try:
            conn = sqlite3.connect(manifest_uri, uri=True)
        except sqlite3.Error as exc:
            limitations.append(f"Could not open Manifest.db: {exc}")
            conn = None
        if conn is not None:
            try:
                cur = conn.cursor()
                rows = cur.execute("SELECT domain, relativePath, flags FROM Files").fetchall()
                total_files = len(rows)
                counter: Counter[str] = Counter()
                interesting = {
                    "Library/TCC/TCC.db",
                    "Library/SMS/sms.db",
                    "Library/Safari/History.db",
                    "Library/ConfigurationProfiles/PublicInfo/EffectiveUserSettings.plist",
                    "Library/Preferences/com.apple.mobile.installation.plist",
                }
                for domain, rel_path, _flags in rows:
                    counter[str(domain)] += 1
                    if str(rel_path) in interesting:
                        forensic_artifacts_present.append(f"{domain}:{rel_path}")
                domain_counts = [
                    {"domain": dom, "file_count": cnt}
                    for dom, cnt in counter.most_common(50)
                ]
            except sqlite3.Error as exc:
                limitations.append(f"Could not read Manifest.db: {exc}")
            finally:
                conn.close()
    else:
        unknowns.append("Manifest.db absent from backup directory.")

    coverage = (
        CoverageStatus.COMPLETE
        if info_path.exists() and manifest_db_path.exists() and is_encrypted is False and not limitations
        else CoverageStatus.PARTIAL
    )

    normalized = {
        "device": device_meta,
        "is_encrypted": is_encrypted,
        "installed_app_count": len(installed_apps),
        "installed_apps": installed_apps,
        "manifest_file_count": total_files,
        "top_domains": domain_counts,
        "key_artifacts_present": sorted(set(forensic_artifacts_present)),
    }
    return make_evidence(
        operation="inspect_ios_backup",
        subject={"kind": "ios_backup_dir", "path": str(backup_dir)},
        normalized_result=normalized,
        provider="superphreak-ios-backup",
        claim_basis=ClaimBasis.OBSERVED,
        coverage=coverage,
        mutates_target=False,
        limitations=limitations,
        unknowns=unknowns,
    )
