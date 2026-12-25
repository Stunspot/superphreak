"""Pure domain layer: tagged errors, evidence records, models, Brick Guard, recipes, and profiles."""

from .brick_guard import (
    CAPABILITY_DEPENDENCY_GRAPH,
    HARD_PROTECTED_PACKAGES,
    BrickGuardFinding,
    BrickGuardVerdict,
    evaluate_actions,
    list_capabilities,
)
from .errors import ErrorCategory, SuperPhreakError
from .evidence import ClaimBasis, CoverageStatus, EvidenceRecord, make_evidence
from .models import (
    BatteryReport,
    DeviceIdentity,
    DeviceOS,
    DriftDelta,
    PackageRecord,
    PermissionFinding,
    PlannedAction,
    StorageEntry,
    TrackerFinding,
)
from .profiles import (
    DeviceManifest,
    compute_drift,
    get_preset_manifest,
    list_presets,
    load_manifest,
    render_manifest_toml,
)
from .recipes import Recipe, get_recipe, list_recipes

__all__ = [
    "BatteryReport",
    "BrickGuardFinding",
    "BrickGuardVerdict",
    "CAPABILITY_DEPENDENCY_GRAPH",
    "ClaimBasis",
    "CoverageStatus",
    "DeviceIdentity",
    "DeviceManifest",
    "DeviceOS",
    "DriftDelta",
    "ErrorCategory",
    "EvidenceRecord",
    "HARD_PROTECTED_PACKAGES",
    "PackageRecord",
    "PermissionFinding",
    "PlannedAction",
    "Recipe",
    "StorageEntry",
    "SuperPhreakError",
    "TrackerFinding",
    "compute_drift",
    "evaluate_actions",
    "get_preset_manifest",
    "get_recipe",
    "list_capabilities",
    "list_presets",
    "list_recipes",
    "load_manifest",
    "make_evidence",
    "render_manifest_toml",
]
