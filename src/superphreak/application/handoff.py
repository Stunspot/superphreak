"""Structured handoff bundles to sibling specialist engines: REA, Amnesty MVT, and on-device Shizuku."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from superphreak.domain.errors import ErrorCategory, SuperPhreakError
from superphreak.domain.evidence import (
    ClaimBasis,
    CoverageStatus,
    EvidenceRecord,
    compute_sha256_bytes,
    make_evidence,
)
from superphreak.ledger.store import EvidenceLedger


def prepare_handoff(
    target_tool: str,
    *,
    artifact_path: Path | None = None,
    ledger: EvidenceLedger | None = None,
) -> EvidenceRecord:
    """Emit a concrete, provenance-preserving handoff recipe to REA, MVT, or Android Shizuku companions."""
    store = ledger or EvidenceLedger()
    tool = target_tool.strip().lower()
    if tool not in {"rea", "mvt", "shizuku"}:
        raise SuperPhreakError(
            category=ErrorCategory.INVALID_REQUEST,
            operation="prepare_handoff",
            message=f"Unsupported handoff target '{target_tool}'. Choose from: rea, mvt, shizuku.",
        )

    artifact_meta: dict[str, Any] | None = None
    if artifact_path is not None:
        if not artifact_path.exists():
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="prepare_handoff",
                message=f"Handoff artifact does not exist: {artifact_path}",
            )
        if artifact_path.is_file():
            raw = artifact_path.read_bytes()
            artifact_meta = {
                "path": str(artifact_path.resolve()),
                "size_bytes": len(raw),
                "sha256": compute_sha256_bytes(raw),
            }
        else:
            artifact_meta = {"path": str(artifact_path.resolve()), "kind": "directory"}

    if tool == "rea":
        target_str = artifact_meta["path"] if artifact_meta else "/absolute/path/to/suspicious.apk"
        payload: dict[str, Any] = {
            "target_tool": "rea",
            "purpose": "Deep static decompilation (JADX), APK signature chain verification, and native binary reverse engineering of a suspicious mobile app.",
            "artifact": artifact_meta,
            "recommended_commands": [
                f'rea inspect-apk-signature "{target_str}"',
                f'rea inspect-android-package "{target_str}"',
            ],
            "upstream": "https://github.com/morluto/rea",
        }
    elif tool == "mvt":
        target_str = artifact_meta["path"] if artifact_meta else "/absolute/path/to/ios_backup_or_android_dump"
        payload = {
            "target_tool": "mvt",
            "purpose": "Adversarial mercenary-spyware IOC forensic verification (Amnesty International Mobile Verification Toolkit).",
            "artifact": artifact_meta,
            "recommended_commands": [
                "mvt-ios download-iocs",
                f'mvt-ios check-backup --output ./mvt-report "{target_str}"',
                "mvt-android download-iocs",
                "mvt-android check-adb --output ./mvt-android-report",
            ],
            "upstream": "https://github.com/mvt-project/mvt",
        }
    else:  # shizuku
        payload = {
            "target_tool": "shizuku",
            "purpose": "Continue non-root Android sovereignty untethered on-device via Shizuku wireless ADB binder bridge.",
            "artifact": artifact_meta,
            "steps": [
                "Install Shizuku (F-Droid / GitHub RikkaApps/Shizuku) and start via Android Wireless Debugging.",
                "Install Canta (samolego/Canta) for on-device UAD-NG reversible debloating.",
                "Install App Manager (MuntashirAkon/AppManager) for per-component tracker blocking and AppOps.",
                "Install SD Maid SE (d4rken-org/sdmaid-se) for real uninstalled-app corpse and cache hygiene.",
                "Install RethinkDNS (celzero/rethink-app) for zero-root per-app firewalling & DNS logs.",
                "Install Obtainium (ImranR98/Obtainium) to update FOSS apps directly from GitHub releases.",
            ],
        }

    rec = make_evidence(
        operation="prepare_handoff",
        subject={"kind": "handoff", "target_tool": tool},
        normalized_result=payload,
        provider="superphreak-handoff",
        claim_basis=ClaimBasis.DERIVED,
        coverage=CoverageStatus.COMPLETE,
        mutates_target=False,
    )
    store.save_evidence(rec)
    return rec
