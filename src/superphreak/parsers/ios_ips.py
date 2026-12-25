"""Pure-stdlib Apple .ips crash report reader (distinguishes bug_type 309 crashes vs 288 stackshots)."""

from __future__ import annotations

import json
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


def inspect_ios_ips(ips_path: Path) -> EvidenceRecord:
    """Parse an Apple .ips crash log cleanly without Xcode or atos."""
    if not ips_path.exists() or not ips_path.is_file():
        raise SuperPhreakError(
            category=ErrorCategory.INVALID_REQUEST,
            operation="inspect_ios_ips",
            message=f"Apple .ips file not found: {ips_path}",
        )
    raw = ips_path.read_bytes()
    sha256 = compute_sha256_bytes(raw)
    text = raw.decode("utf-8", errors="replace")
    first_nl = text.find("\n")
    if first_nl == -1:
        raise SuperPhreakError(
            category=ErrorCategory.UNREADABLE_OUTPUT,
            operation="inspect_ios_ips",
            message="Expected two-part .ips file (JSON header line followed by body).",
        )
    try:
        header = json.loads(text[:first_nl])
    except json.JSONDecodeError as exc:
        raise SuperPhreakError(
            category=ErrorCategory.UNREADABLE_OUTPUT,
            operation="inspect_ios_ips",
            message=f"Malformed .ips header JSON: {exc}",
        ) from exc
    if not isinstance(header, dict):
        raise SuperPhreakError(
            category=ErrorCategory.UNREADABLE_OUTPUT,
            operation="inspect_ios_ips",
            message="Expected JSON object on first line of .ips file.",
        )

    bug_type = str(header.get("bug_type", ""))
    body_text = text[first_nl + 1 :].strip()
    crash_body: dict[str, Any] | None = None
    limitations: list[str] = []

    if bug_type == "309" and body_text:
        try:
            body = json.loads(body_text)
            if isinstance(body, dict):
                exc_info = body.get("exception") or {}
                term = body.get("termination") or {}
                crash_body = {
                    "process_name": body.get("procName"),
                    "pid": body.get("pid"),
                    "bundle_id": (body.get("coalitionName") or (body.get("bundleInfo") or {}).get("CFBundleIdentifier")),
                    "os_version": (body.get("osVersion") or {}).get("train"),
                    "model_code": body.get("modelCode"),
                    "exception_type": exc_info.get("type"),
                    "exception_signal": exc_info.get("signal"),
                    "exception_subtype": exc_info.get("subtype"),
                    "termination_reason": term.get("indicator") or term.get("reason"),
                    "faulting_thread": body.get("faultingThread"),
                    "used_image_count": len(body.get("usedImages") or []),
                }
        except json.JSONDecodeError:
            limitations.append("Crash body JSON could not be decoded cleanly.")
    else:
        limitations.append(
            f"bug_type='{bug_type}' is not a standard '309' userspace crash report; crash body left null."
        )

    normalized = {
        "app_name": header.get("app_name"),
        "app_version": header.get("app_version"),
        "bundle_id": header.get("bundleID"),
        "bug_type": bug_type,
        "timestamp": header.get("timestamp"),
        "os_version": header.get("os_version"),
        "crash": crash_body,
    }
    return make_evidence(
        operation="inspect_ios_ips",
        subject={"kind": "ios_ips_file", "path": str(ips_path), "sha256": sha256, "size_bytes": len(raw)},
        normalized_result=normalized,
        provider="superphreak-ios-ips",
        claim_basis=ClaimBasis.OBSERVED,
        coverage=CoverageStatus.COMPLETE if crash_body is not None else CoverageStatus.PARTIAL,
        mutates_target=False,
        limitations=limitations,
    )
