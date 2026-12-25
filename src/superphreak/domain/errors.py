"""Tagged error algebra for deterministic CLI, MCP, and Deck error envelopes."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class ErrorCategory(StrEnum):
    CAPABILITY_UNAVAILABLE = "capability_unavailable"
    DEVICE_NOT_FOUND = "device_not_found"
    DEVICE_UNAUTHORIZED = "device_unauthorized"
    INVALID_REQUEST = "invalid_request"
    BRICK_GUARD_BLOCKED = "brick_guard_blocked"
    UNREADABLE_OUTPUT = "unreadable_output"
    PROVIDER_TIMEOUT = "provider_timeout"
    RESOURCE_CONSTRAINT = "resource_constraint"
    MUTATION_FAILED = "mutation_failed"
    ROLLBACK_FAILED = "rollback_failed"
    EVIDENCE_NOT_FOUND = "evidence_not_found"
    INTEGRITY_MISMATCH = "integrity_mismatch"
    PATH_SAFETY_VIOLATION = "path_safety_violation"
    EXTERNAL_FEED_ERROR = "external_feed_error"


@dataclass
class SuperPhreakError(Exception):
    """Structured error carrying category, operation, remediation, and partial observations."""

    category: ErrorCategory
    operation: str
    message: str
    retryable: bool = False
    remediation: str | None = None
    details: dict[str, Any] = field(default_factory=dict)
    partial_observation: dict[str, Any] | None = None

    def __str__(self) -> str:
        return f"[{self.category.value}] {self.operation}: {self.message}"

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "ok": False,
            "error": {
                "category": self.category.value,
                "operation": self.operation,
                "message": self.message,
                "retryable": self.retryable,
            },
        }
        if self.remediation:
            payload["error"]["remediation"] = self.remediation
        if self.details:
            payload["error"]["details"] = self.details
        if self.partial_observation is not None:
            payload["partial_observation"] = self.partial_observation
        return payload
