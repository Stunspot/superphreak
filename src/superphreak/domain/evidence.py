"""Canonical Evidence records with content addressing, epistemic tags, and summary-first paging."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from typing import Any

from superphreak import __version__


class CoverageStatus(StrEnum):
    COMPLETE = "complete"
    PARTIAL = "partial"
    UNKNOWN = "unknown"


class ClaimBasis(StrEnum):
    OBSERVED = "observed"
    DERIVED = "derived"
    INFERRED = "inferred"
    UNKNOWN = "unknown"


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def compute_sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def compute_sha256_json(value: Any) -> str:
    return hashlib.sha256(_canonical_json(value).encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class EvidenceRecord:
    """Immutable, content-addressed observation or workflow artifact."""

    evidence_id: str
    content_sha256: str
    captured_at: str
    operation: str
    subject: dict[str, Any]
    producer: dict[str, Any]
    claim_basis: ClaimBasis
    coverage: CoverageStatus
    mutates_target: bool
    normalized_result: dict[str, Any]
    limitations: list[str] = field(default_factory=list)
    unknowns: list[str] = field(default_factory=list)
    raw_result: Any = None

    def to_dict(self, *, include_raw: bool = False) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "evidence_id": self.evidence_id,
            "content_sha256": self.content_sha256,
            "captured_at": self.captured_at,
            "operation": self.operation,
            "subject": self.subject,
            "producer": self.producer,
            "claim_basis": self.claim_basis.value,
            "coverage": self.coverage.value,
            "mutates_target": self.mutates_target,
            "limitations": list(self.limitations),
            "unknowns": list(self.unknowns),
            "normalized_result": self.normalized_result,
        }
        if include_raw:
            payload["raw_result"] = self.raw_result
        return payload

    def to_summary(self, *, max_list_items: int = 12) -> dict[str, Any]:
        """Return a context-disciplined summary while preserving access to the retained record."""
        summarized: dict[str, Any] = {}
        pageable_collections: dict[str, int] = {}
        for key, value in self.normalized_result.items():
            if isinstance(value, list):
                total = len(value)
                pageable_collections[key] = total
                if total > max_list_items:
                    summarized[key] = value[:max_list_items]
                    summarized[f"{key}_truncated"] = True
                    summarized[f"{key}_total"] = total
                else:
                    summarized[key] = value
            elif isinstance(value, dict) and len(value) > max_list_items * 2:
                keys = list(value.keys())[: max_list_items * 2]
                summarized[key] = {k: value[k] for k in keys}
                summarized[f"{key}_truncated"] = True
                summarized[f"{key}_total"] = len(value)
                pageable_collections[key] = len(value)
            else:
                summarized[key] = value

        return {
            "detail": "summary",
            "parent_evidence_id": self.evidence_id,
            "content_sha256": self.content_sha256,
            "captured_at": self.captured_at,
            "operation": self.operation,
            "subject": self.subject,
            "producer": self.producer,
            "claim_basis": self.claim_basis.value,
            "coverage": self.coverage.value,
            "mutates_target": self.mutates_target,
            "limitations": list(self.limitations),
            "unknowns": list(self.unknowns),
            "pageable_collections": pageable_collections,
            "summary_result": summarized,
        }


def make_evidence(
    *,
    operation: str,
    subject: dict[str, Any],
    normalized_result: dict[str, Any],
    provider: str = "superphreak-core",
    provider_version: str | None = None,
    claim_basis: ClaimBasis = ClaimBasis.OBSERVED,
    coverage: CoverageStatus = CoverageStatus.COMPLETE,
    mutates_target: bool = False,
    limitations: list[str] | None = None,
    unknowns: list[str] | None = None,
    raw_result: Any = None,
    captured_at: str | None = None,
) -> EvidenceRecord:
    """Create a canonical, content-addressed EvidenceRecord."""
    ts = captured_at or datetime.now(timezone.utc).isoformat(timespec="seconds")
    producer: dict[str, Any] = {
        "tool": "superphreak",
        "version": __version__,
        "provider": provider,
    }
    if provider_version:
        producer["provider_version"] = provider_version

    lim = list(limitations or [])
    unk = list(unknowns or [])
    identity_material = {
        "operation": operation,
        "subject": subject,
        "producer": producer,
        "claim_basis": claim_basis.value,
        "coverage": coverage.value,
        "mutates_target": mutates_target,
        "limitations": lim,
        "unknowns": unk,
        "normalized_result": normalized_result,
    }
    digest = compute_sha256_json(identity_material)
    evidence_id = f"ev-{digest[:16]}"
    return EvidenceRecord(
        evidence_id=evidence_id,
        content_sha256=digest,
        captured_at=ts,
        operation=operation,
        subject=subject,
        producer=producer,
        claim_basis=claim_basis,
        coverage=coverage,
        mutates_target=mutates_target,
        normalized_result=normalized_result,
        limitations=lim,
        unknowns=unk,
        raw_result=raw_result,
    )
