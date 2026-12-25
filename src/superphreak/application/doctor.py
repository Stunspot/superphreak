"""Read-only environment, provider, and harness readiness probe (`superphreak doctor`)."""

from __future__ import annotations

import importlib.util
import platform
import sys
from typing import Any

from superphreak import __license__, __version__
from superphreak.domain.evidence import ClaimBasis, CoverageStatus, EvidenceRecord, make_evidence
from superphreak.engines.tools_manager import ToolsManager
from superphreak.ledger.store import EvidenceLedger
from superphreak.parsers.feeds import default_feed_registry
from superphreak.providers.adb_provider import AdbProvider
from superphreak.providers.ios_provider import IosProvider
from superphreak.providers.ssh_ios_provider import SshIosProvider


def run_doctor(
    *,
    adb: AdbProvider | None = None,
    ios: IosProvider | None = None,
    ssh_ios: SshIosProvider | None = None,
    ledger: EvidenceLedger | None = None,
    persist: bool = True,
) -> EvidenceRecord:
    """Inspect host runtime, Android/iOS/JB-SSH bridges, optional companions, and ledger health without mutating host state."""
    adb_prov = adb or AdbProvider()
    ios_prov = ios or IosProvider()
    ssh_prov = ssh_ios or SshIosProvider()
    store = ledger or EvidenceLedger()
    feeds = default_feed_registry(store.feeds_dir)

    adb_status = adb_prov.inspect_client()
    ios_status = ios_prov.inspect_client()
    ssh_status = ssh_prov.inspect_client()

    tools_mgr = ToolsManager(ledger=store)
    companions = {
        "scrcpy": tools_mgr.resolve_managed_binary("scrcpy"),
        "mvt_android": tools_mgr.resolve_managed_binary("mvt-android"),
        "mvt_ios": tools_mgr.resolve_managed_binary("mvt-ios"),
        "rea": tools_mgr.resolve_managed_binary("rea"),
        "iproxy": tools_mgr.resolve_managed_binary("iproxy"),
    }

    mcp_installed = importlib.util.find_spec("mcp") is not None
    os_name = platform.system().lower()
    ios_host_notes: list[str] = []
    if os_name == "windows":
        ios_host_notes.append(
            "Windows live iOS USB requires Apple Mobile Device Support (installed with iTunes or Apple Devices app)."
        )
    elif os_name == "linux":
        ios_host_notes.append("Linux live iOS USB requires `usbmuxd` service running.")

    normalized: dict[str, Any] = {
        "superphreak": {
            "version": __version__,
            "license": __license__,
            "python": sys.version.split()[0],
            "platform": platform.platform(),
        },
        "capabilities": {
            "tier0_offline_parsers": True,
            "mcp_server": mcp_installed,
            "android_live_adb": bool(adb_status.get("available")),
            "ios_live_pymobiledevice3": bool(ios_status.get("available")),
            "ios_jb_ssh": bool(ssh_status.get("available")),
            "local_deck_ui": True,
        },
        "providers": {
            "adb": adb_status,
            "pymobiledevice3": ios_status,
            "ssh_ios": ssh_status,
        },
        "optional_companions": {
            k: {"available": bool(v), "path": v} for k, v in companions.items()
        },
        "ledger": {
            "state_dir": str(store.state_dir),
            "db_path": str(store.db_path),
            "evidence_count": store.count_evidence(),
            "transaction_count": store.count_transactions(),
        },
        "feeds": {
            "builtin_tracker_sdks": len(feeds.tracker_sdks),
            "builtin_tracker_domains": len(feeds.tracker_domains),
            "builtin_bloat_rules": len(feeds.bloat_packages),
            "external_feeds_loaded": feeds.loaded_feeds,
            "feed_errors": feeds.feed_errors,
        },
        "ios_host_notes": ios_host_notes,
    }

    limitations: list[str] = [
        "Doctor probes binary/module availability only; it does not start the ADB daemon or contact attached devices.",
    ]
    if not adb_status.get("available"):
        limitations.append("Android live device bridge (`adb`) unavailable; Tier-0 offline APK/PCAP analysis remains active.")
    if not ios_status.get("available"):
        limitations.append(
            "iOS live USB bridge (`pymobiledevice3`) unavailable; Tier-0 App Privacy Report, .mobileconfig, .ips, backup, and PCAP analysis remain active."
        )

    rec = make_evidence(
        operation="doctor",
        subject={"kind": "host", "platform": platform.system(), "machine": platform.machine()},
        normalized_result=normalized,
        provider="superphreak-doctor",
        claim_basis=ClaimBasis.OBSERVED,
        coverage=CoverageStatus.COMPLETE,
        mutates_target=False,
        limitations=limitations,
    )
    if persist:
        store.save_evidence(rec)
    return rec
