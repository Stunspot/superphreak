"""OTA Drift Detection workflow — compare live phone state against EVERY key in a declared DeviceManifest."""

from __future__ import annotations

from typing import Any

from superphreak.application.audit import audit_android_device, audit_ios_device
from superphreak.domain.errors import SuperPhreakError
from superphreak.domain.evidence import ClaimBasis, CoverageStatus, EvidenceRecord, make_evidence
from superphreak.domain.models import DeviceOS
from superphreak.domain.profiles import DeviceManifest, compute_drift
from superphreak.ledger.store import EvidenceLedger
from superphreak.providers.adb_provider import AdbProvider
from superphreak.providers.ios_provider import IosProvider


def check_ota_drift(
    manifest: DeviceManifest,
    *,
    device_id: str,
    adb: AdbProvider | None = None,
    ios: IosProvider | None = None,
    ledger: EvidenceLedger | None = None,
    observed_override: dict[str, Any] | None = None,
) -> EvidenceRecord:
    """Detect OS-update regressions across packages, ALL manifest-declared settings, and iOS profiles."""
    store = ledger or EvidenceLedger()
    audit_evidence_id: str | None = None
    unknowns: list[str] = []

    if observed_override is not None:
        observed = observed_override
    elif manifest.os == DeviceOS.ANDROID:
        adb_prov = adb or AdbProvider()
        audit_rec = audit_android_device(device_id, adb=adb_prov, ledger=store, include_storage_corpses=False)
        audit_evidence_id = audit_rec.evidence_id
        pkgs = audit_rec.normalized_result.get("packages", [])
        settings_obs: dict[str, dict[str, Any]] = {
            ns: dict(vals) for ns, vals in (audit_rec.normalized_result.get("settings") or {}).items()
        }
        # Explicitly read every setting key required by the manifest (e.g., grayscale, custom settings).
        for act in manifest.expand_actions():
            if act.kind == "set_setting":
                ns = str(act.parameters.get("namespace", "global"))
                key = str(act.parameters.get("key", act.target))
                if key not in settings_obs.get(ns, {}):
                    try:
                        settings_obs.setdefault(ns, {})[key] = adb_prov.read_setting(device_id, ns, key)
                    except SuperPhreakError as exc:
                        unknowns.append(f"Could not observe required setting {ns}/{key}: {exc.message}")
        observed = {
            "installed_packages": [p["package_id"] for p in pkgs],
            "enabled_packages": [p["package_id"] for p in pkgs if p.get("enabled") is True],
            "settings": settings_obs,
        }
    else:
        audit_rec = audit_ios_device(device_id, ios=ios, ledger=store)
        audit_evidence_id = audit_rec.evidence_id
        observed = {
            "installed_packages": [a["bundle_id"] for a in audit_rec.normalized_result.get("apps", [])],
            "ios_profiles": [p["profile_id"] for p in audit_rec.normalized_result.get("profiles", [])],
        }

    # Verify required Android settings were observed before declaring in_sync=True.
    if manifest.os == DeviceOS.ANDROID:
        obs_settings = observed.get("settings") or {}
        for act in manifest.expand_actions():
            if act.kind == "set_setting":
                ns = str(act.parameters.get("namespace", "global"))
                key = str(act.parameters.get("key", act.target))
                if key not in obs_settings.get(ns, {}):
                    msg = f"Required setting {ns}/{key} was not observed."
                    if msg not in unknowns:
                        unknowns.append(msg)

    deltas = compute_drift(manifest, observed)
    coverage = CoverageStatus.COMPLETE if not unknowns else CoverageStatus.PARTIAL
    rec = make_evidence(
        operation="check_ota_drift",
        subject={"kind": f"{manifest.os.value}_device", "device_id": device_id, "manifest": manifest.name},
        normalized_result={
            "manifest_name": manifest.name,
            "os": manifest.os.value,
            "device_id": device_id,
            "source_audit_evidence_id": audit_evidence_id,
            "in_sync": len(deltas) == 0 and not unknowns,
            "drift_count": len(deltas),
            "deltas": [d.to_dict() for d in deltas],
        },
        provider="superphreak-drift",
        claim_basis=ClaimBasis.DERIVED,
        coverage=coverage,
        mutates_target=False,
        unknowns=unknowns,
    )
    store.save_evidence(rec)
    return rec
