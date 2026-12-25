"""Adapter-agnostic application workflows shared across CLI, MCP server, and local Deck UI."""

from .audit import (
    audit_android_device,
    audit_ios_device,
    list_connected_devices,
)
from .doctor import run_doctor
from .drift import check_ota_drift
from .handoff import prepare_handoff
from .remediate import apply_remediation, plan_remediation, undo_transaction
from .setup import SUPPORTED_CLIENTS, run_setup

__all__ = [
    "SUPPORTED_CLIENTS",
    "apply_remediation",
    "audit_android_device",
    "audit_ios_device",
    "check_ota_drift",
    "list_connected_devices",
    "plan_remediation",
    "prepare_handoff",
    "run_doctor",
    "run_setup",
    "undo_transaction",
]
