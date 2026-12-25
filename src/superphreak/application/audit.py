"""Unified Android, iOS, and artifact audit workflows backed by the Evidence Ledger."""

from __future__ import annotations

from typing import Any

from superphreak.domain.errors import ErrorCategory, SuperPhreakError
from superphreak.domain.evidence import ClaimBasis, CoverageStatus, EvidenceRecord, make_evidence
from superphreak.ledger.store import EvidenceLedger
from superphreak.parsers.feeds import FeedRegistry, default_feed_registry
from superphreak.providers.adb_provider import AdbProvider
from superphreak.providers.ios_provider import IosProvider

_ANDROID_AUDIT_SETTINGS: list[tuple[str, str]] = [
    ("global", "private_dns_mode"),
    ("global", "private_dns_specifier"),
    ("global", "window_animation_scale"),
    ("global", "transition_animation_scale"),
    ("global", "animator_duration_scale"),
    ("global", "wifi_scan_always_enabled"),
    ("global", "ble_scan_always_enabled"),
    ("global", "multi_cb"),
    ("secure", "limit_ad_tracking"),
    ("secure", "send_action_app_error"),
]


def list_connected_devices(
    *,
    adb: AdbProvider | None = None,
    ios: IosProvider | None = None,
    ledger: EvidenceLedger | None = None,
    persist: bool = True,
) -> EvidenceRecord:
    """Discover attached Android and iOS devices without failing the whole call if one bridge is absent."""
    adb_prov = adb or AdbProvider()
    ios_prov = ios or IosProvider()
    store = ledger or EvidenceLedger()

    devices: list[dict[str, Any]] = []
    provider_status: dict[str, Any] = {}
    limitations: list[str] = []

    try:
        android_devs = adb_prov.list_devices()
        devices.extend(d.to_dict() for d in android_devs)
        provider_status["android_adb"] = {"checked": True, "count": len(android_devs)}
    except SuperPhreakError as exc:
        provider_status["android_adb"] = {"checked": False, "error": exc.message, "category": exc.category.value}
        limitations.append(f"Android discovery skipped: {exc.message}")

    try:
        ios_devs = ios_prov.list_devices()
        devices.extend(d.to_dict() for d in ios_devs)
        provider_status["ios_pymobiledevice3"] = {"checked": True, "count": len(ios_devs)}
    except SuperPhreakError as exc:
        provider_status["ios_pymobiledevice3"] = {"checked": False, "error": exc.message, "category": exc.category.value}
        limitations.append(f"iOS discovery skipped: {exc.message}")

    coverage = (
        CoverageStatus.COMPLETE
        if provider_status["android_adb"]["checked"] and provider_status["ios_pymobiledevice3"]["checked"]
        else CoverageStatus.PARTIAL
    )
    rec = make_evidence(
        operation="list_devices",
        subject={"kind": "usb_bus"},
        normalized_result={
            "device_count": len(devices),
            "devices": devices,
            "providers": provider_status,
        },
        provider="superphreak-discovery",
        claim_basis=ClaimBasis.OBSERVED,
        coverage=coverage,
        mutates_target=False,
        limitations=limitations,
    )
    if persist:
        store.save_evidence(rec)
    return rec


def audit_android_device(
    serial: str,
    *,
    adb: AdbProvider | None = None,
    ledger: EvidenceLedger | None = None,
    feeds: FeedRegistry | None = None,
    include_storage_corpses: bool = True,
) -> EvidenceRecord:
    """Run a comprehensive read-only sovereignty audit of an attached Android handset."""
    adb_prov = adb or AdbProvider()
    store = ledger or EvidenceLedger()
    registry = feeds or default_feed_registry(store.feeds_dir)
    limitations: list[str] = []
    unknowns: list[str] = []

    identity = adb_prov.inspect_device(serial)
    packages = adb_prov.list_packages(serial, scope="all", feeds=registry)
    pkg_dicts = [p.to_dict() for p in packages]
    bloat_candidates = [p for p in pkg_dicts if p.get("bloat_tier") in {"safe", "recommended", "advanced"}]
    enabled_bloat = [p for p in bloat_candidates if p.get("enabled") is not False]

    settings_map: dict[str, dict[str, str | None]] = {"global": {}, "secure": {}}
    for ns, key in _ANDROID_AUDIT_SETTINGS:
        try:
            settings_map.setdefault(ns, {})[key] = adb_prov.read_setting(serial, ns, key)
        except SuperPhreakError as exc:
            unknowns.append(f"Could not read setting {ns}/{key}: {exc.message}")

    try:
        battery = adb_prov.read_battery(serial).to_dict()
    except SuperPhreakError as exc:
        battery = None
        unknowns.append(f"Battery inspection failed: {exc.message}")

    try:
        display = adb_prov.read_display(serial)
    except SuperPhreakError as exc:
        display = None
        unknowns.append(f"Display inspection failed: {exc.message}")

    installed_set = {p.package_id for p in packages}
    storage_hygiene = None
    if include_storage_corpses:
        try:
            storage_hygiene = adb_prov.audit_storage_corpses(serial, installed_set)
        except SuperPhreakError as exc:
            limitations.append(f"Storage corpse scan skipped or restricted on this Android build: {exc.message}")

    try:
        shizuku = adb_prov.check_shizuku(serial)
    except SuperPhreakError:
        shizuku = {"shizuku_installed": None}

    normalized = {
        "os": "android",
        "serial": serial,
        "identity": identity,
        "package_count": len(pkg_dicts),
        "third_party_count": sum(1 for p in pkg_dicts if p["scope"] == "third_party"),
        "system_count": sum(1 for p in pkg_dicts if p["scope"] == "system"),
        "bloat_candidate_count": len(bloat_candidates),
        "enabled_bloat_count": len(enabled_bloat),
        "bloat_candidates": bloat_candidates,
        "packages": pkg_dicts,
        "settings": settings_map,
        "battery": battery,
        "display": display,
        "storage_hygiene": storage_hygiene,
        "shizuku": shizuku,
    }

    coverage = CoverageStatus.COMPLETE if not unknowns else CoverageStatus.PARTIAL
    rec = make_evidence(
        operation="audit_android_device",
        subject={"kind": "android_device", "serial": serial, "model": identity.get("model")},
        normalized_result=normalized,
        provider="superphreak-adb",
        claim_basis=ClaimBasis.OBSERVED,
        coverage=coverage,
        mutates_target=False,
        limitations=limitations,
        unknowns=unknowns,
    )
    store.save_evidence(rec)
    store.save_snapshot(
        snapshot_id=rec.evidence_id,
        device_id=serial,
        os_name="android",
        state={
            "installed_packages": sorted(installed_set),
            "enabled_packages": sorted(p.package_id for p in packages if p.enabled is True),
            "settings": settings_map,
        },
    )
    return rec


def audit_ios_device(
    udid: str,
    *,
    ios: IosProvider | None = None,
    ledger: EvidenceLedger | None = None,
) -> EvidenceRecord:
    """Run a comprehensive read-only sovereignty audit of an attached non-jailbroken iPhone/iPad."""
    ios_prov = ios or IosProvider()
    store = ledger or EvidenceLedger()
    limitations: list[str] = [
        "Stock iOS restricts direct USB reading of per-app Settings toggles; export Settings -> Privacy & Security -> App Privacy Report (.ndjson) and pass to `superphreak ios-report` for full tracker & sensor history.",
    ]
    unknowns: list[str] = []

    identity = ios_prov.inspect_device(udid)

    try:
        battery = ios_prov.read_battery(udid).to_dict()
    except SuperPhreakError as exc:
        battery = None
        unknowns.append(f"iOS battery diagnostics unavailable: {exc.message}")

    try:
        apps = ios_prov.list_apps(udid, app_type="User")
    except SuperPhreakError as exc:
        apps = []
        unknowns.append(f"iOS app inventory unavailable: {exc.message}")

    try:
        profiles = ios_prov.list_profiles(udid)
    except SuperPhreakError as exc:
        profiles = []
        unknowns.append(f"iOS configuration profiles unavailable: {exc.message}")

    encrypted_dns_active = any("dns" in str(p.get("profile_id", "")).lower() for p in profiles)

    normalized = {
        "os": "ios",
        "udid": udid,
        "identity": identity,
        "user_app_count": len(apps),
        "apps": apps,
        "profile_count": len(profiles),
        "profiles": profiles,
        "encrypted_dns_profile_detected": encrypted_dns_active,
        "battery": battery,
    }
    coverage = CoverageStatus.COMPLETE if not unknowns else CoverageStatus.PARTIAL
    rec = make_evidence(
        operation="audit_ios_device",
        subject={"kind": "ios_device", "udid": udid, "model": identity.get("product_type")},
        normalized_result=normalized,
        provider="superphreak-ios",
        claim_basis=ClaimBasis.OBSERVED,
        coverage=coverage,
        mutates_target=False,
        limitations=limitations,
        unknowns=unknowns,
    )
    store.save_evidence(rec)
    store.save_snapshot(
        snapshot_id=rec.evidence_id,
        device_id=udid,
        os_name="ios",
        state={
            "installed_packages": sorted(str(a["bundle_id"]) for a in apps),
            "ios_profiles": sorted(str(p["profile_id"]) for p in profiles),
        },
    )
    return rec
