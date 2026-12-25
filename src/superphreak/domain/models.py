"""Core domain models shared across Android, iOS, artifact parsers, ledger, and adapters."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import StrEnum
from typing import Any


class DeviceOS(StrEnum):
    ANDROID = "android"
    IOS = "ios"
    IOS_JB = "ios_jb"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class DeviceIdentity:
    os: DeviceOS
    device_id: str
    connection_state: str
    model: str | None = None
    manufacturer: str | None = None
    os_version: str | None = None
    build_id: str | None = None
    transport: str | None = None
    is_emulator: bool | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["os"] = self.os.value
        return data


@dataclass(frozen=True)
class PackageRecord:
    package_id: str
    os: DeviceOS
    scope: str = "unknown"  # system | third_party | unknown
    enabled: bool | None = None
    apk_path: str | None = None
    version_name: str | None = None
    version_code: str | None = None
    installer: str | None = None
    bloat_tier: str | None = None  # safe | recommended | advanced | expert | unsafe | unknown
    bloat_source: str | None = None
    bloat_notes: str | None = None

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["os"] = self.os.value
        return data


@dataclass(frozen=True)
class TrackerFinding:
    tracker_name: str
    category: str
    evidence_kind: str  # static_dex_class | ios_privacy_report_domain | pcap_dns | pcap_tls_sni | apple_flagged
    matched_indicator: str
    app_id: str | None = None
    owner: str | None = None
    hits: int = 1
    source_feed: str = "superphreak-builtin"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class PermissionFinding:
    app_id: str
    permission: str
    risk_level: str  # high | medium | info
    reason: str
    state: str = "requested"  # granted | requested | accessed | ignored | denied

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class StorageEntry:
    path: str
    size_bytes: int
    category: str  # cache | corpse | orphan_apk | media | backup | app_data | unknown
    package_id: str | None = None
    notes: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class BatteryReport:
    os: DeviceOS
    level_percent: int | None = None
    cycle_count: int | None = None
    max_capacity_percent: int | None = None
    temperature_c: float | None = None
    voltage_mv: int | None = None
    charging_state: str | None = None
    top_consumers: list[dict[str, Any]] = field(default_factory=list)
    unknowns: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["os"] = self.os.value
        return data


@dataclass(frozen=True)
class PlannedAction:
    action_id: str
    os: DeviceOS
    kind: str  # disable_package | uninstall_user0 | enable_package | install_existing | set_setting | set_appop | trim_caches | install_ios_profile | remove_ios_profile | uninstall_ios_app | manual_guided
    target: str
    parameters: dict[str, Any] = field(default_factory=dict)
    revert_kind: str | None = None
    revert_parameters: dict[str, Any] = field(default_factory=dict)
    recipe_id: str | None = None
    risk_tier: str = "recommended"
    reason: str = ""
    mutates_target: bool = True

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["os"] = self.os.value
        return data


@dataclass(frozen=True)
class DriftDelta:
    kind: str  # re_enabled_bloat | setting_drifted | dns_changed | new_unreviewed_app | profile_missing | package_unexpectedly_absent
    target: str
    expected: Any
    observed: Any
    severity: str = "medium"  # high | medium | low
    remediation_hint: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
