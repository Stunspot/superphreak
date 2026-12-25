"""Pure-stdlib Apple .mobileconfig Encrypted DNS (DoH/DoT) profile generator and security inspector."""

from __future__ import annotations

import plistlib
import re
import uuid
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

_NAMESPACE = uuid.UUID("8f5c7a24-9c44-4a47-9c0c-73b241d46e88")
_FQDN_RE = re.compile(
    r"^(?=.{1,253}\Z)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+\Z"
)

DNS_PRESETS: dict[str, dict[str, Any]] = {
    "quad9": {
        "display_name": "SuperPhreak Encrypted DNS — Quad9",
        "description": "Quad9 malware-blocking, no-log DNS-over-HTTPS.",
        "profile_id": "com.superphreak.dns.quad9",
        "protocol": "HTTPS",
        "doh_url": "https://dns.quad9.net/dns-query",
        "bootstrap_ips": ["9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9"],
    },
    "mullvad-adblock": {
        "display_name": "SuperPhreak Encrypted DNS — Mullvad Adblock & Trackers",
        "description": "Mullvad DNS-over-HTTPS blocking ads and trackers system-wide without a VPN slot.",
        "profile_id": "com.superphreak.dns.mullvad_adblock",
        "protocol": "HTTPS",
        "doh_url": "https://adblock.dns.mullvad.net/dns-query",
        "bootstrap_ips": ["194.242.2.3", "2a07:e340::3"],
    },
    "mullvad-base": {
        "display_name": "SuperPhreak Encrypted DNS — Mullvad Base (Ads, Trackers, Malware)",
        "description": "Mullvad DNS-over-HTTPS blocking ads, trackers, and malware.",
        "profile_id": "com.superphreak.dns.mullvad_base",
        "protocol": "HTTPS",
        "doh_url": "https://base.dns.mullvad.net/dns-query",
        "bootstrap_ips": ["194.242.2.4", "2a07:e340::4"],
    },
    "adguard": {
        "display_name": "SuperPhreak Encrypted DNS — AdGuard DNS",
        "description": "AdGuard DNS-over-HTTPS blocking in-app ads and trackers.",
        "profile_id": "com.superphreak.dns.adguard",
        "protocol": "HTTPS",
        "doh_url": "https://dns.adguard-dns.com/dns-query",
        "bootstrap_ips": ["94.140.14.14", "94.140.15.15", "2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff"],
    },
    "cloudflare-malware": {
        "display_name": "SuperPhreak Encrypted DNS — Cloudflare Security (1.1.1.2)",
        "description": "Cloudflare DNS-over-HTTPS with malware filtering.",
        "profile_id": "com.superphreak.dns.cloudflare_security",
        "protocol": "HTTPS",
        "doh_url": "https://security.cloudflare-dns.com/dns-query",
        "bootstrap_ips": ["1.1.1.2", "1.0.0.2", "2606:4700:4700::1112", "2606:4700:4700::1002"],
    },
}

_SENSITIVE_PAYLOAD_TYPES: dict[str, str] = {
    "com.apple.security.root": "Installs a custom Root CA certificate (MITM decryption capability; verify trust carefully).",
    "com.apple.security.pkcs1": "Installs a certificate payload.",
    "com.apple.mdm": "Enrolls device in Mobile Device Management (MDM remote control).",
    "com.apple.proxy.http.global": "Routes all HTTP/HTTPS traffic through a global proxy.",
    "com.apple.vpn.managed": "Configures a VPN tunnel.",
    "com.apple.dnsSettings.managed": "Configures system-wide encrypted DNS (DoH/DoT).",
    "com.apple.applicationaccess": "Applies iOS app/feature restrictions.",
}


def build_dns_mobileconfig(
    *,
    preset: str | None = None,
    doh_url: str | None = None,
    dot_hostname: str | None = None,
    nextdns_id: str | None = None,
    controld_id: str | None = None,
    display_name: str | None = None,
    excluded_ssids: list[str] | None = None,
) -> tuple[bytes, dict[str, Any]]:
    """Build an inspectable Apple .mobileconfig XML plist for native iOS DoH/DoT DNS."""
    for fname, fval in (
        ("preset", preset),
        ("doh_url", doh_url),
        ("dot_hostname", dot_hostname),
        ("nextdns_id", nextdns_id),
        ("controld_id", controld_id),
        ("display_name", display_name),
    ):
        if fval is not None and not isinstance(fval, str):
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="build_dns_mobileconfig",
                message=f"Parameter '{fname}' must be a string.",
            )
    if excluded_ssids is not None and (
        not isinstance(excluded_ssids, list) or not all(isinstance(s, str) for s in excluded_ssids)
    ):
        raise SuperPhreakError(
            category=ErrorCategory.INVALID_REQUEST,
            operation="build_dns_mobileconfig",
            message="Parameter 'excluded_ssids' must be a list of strings.",
        )

    if nextdns_id:
        clean_id = nextdns_id.strip()
        if not re.match(r"^[A-Za-z0-9]{4,16}\Z", clean_id):
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="build_dns_mobileconfig",
                message=f"Invalid NextDNS profile ID '{clean_id}'.",
            )
        profile_id = f"com.superphreak.dns.nextdns.{clean_id}"
        name = display_name or f"SuperPhreak Encrypted DNS — NextDNS ({clean_id})"
        desc = f"NextDNS encrypted DNS-over-HTTPS profile ({clean_id})."
        dns_settings: dict[str, Any] = {
            "DNSProtocol": "HTTPS",
            "ServerURL": f"https://dns.nextdns.io/{clean_id}",
            "ServerAddresses": ["45.90.28.0", "45.90.30.0", "2a07:a8c0::", "2a07:a8c1::"],
        }
    elif controld_id:
        clean_id = controld_id.strip()
        if not re.match(r"^[A-Za-z0-9_-]{4,32}\Z", clean_id):
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="build_dns_mobileconfig",
                message=f"Invalid Control D resolver ID '{clean_id}'.",
            )
        profile_id = f"com.superphreak.dns.controld.{clean_id}"
        name = display_name or f"SuperPhreak Encrypted DNS — Control D ({clean_id})"
        desc = f"Control D encrypted DNS-over-HTTPS profile ({clean_id})."
        dns_settings = {
            "DNSProtocol": "HTTPS",
            "ServerURL": f"https://freedns.controld.com/{clean_id}",
        }
    elif preset:
        spec = DNS_PRESETS.get(preset)
        if not spec:
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="build_dns_mobileconfig",
                message=f"Unknown DNS preset '{preset}'. Valid presets: {', '.join(sorted(DNS_PRESETS))}",
            )
        profile_id = spec["profile_id"]
        name = display_name or spec["display_name"]
        desc = spec["description"]
        dns_settings = {
            "DNSProtocol": spec["protocol"],
            "ServerURL": spec["doh_url"],
            "ServerAddresses": list(spec["bootstrap_ips"]),
        }
    elif doh_url:
        if not doh_url.startswith("https://") or any(ord(c) < 32 for c in doh_url):
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="build_dns_mobileconfig",
                message="Custom DoH ServerURL must start with https:// and contain no control characters.",
            )
        profile_id = f"com.superphreak.dns.custom.{uuid.uuid5(_NAMESPACE, doh_url).hex[:10]}"
        name = display_name or "SuperPhreak Encrypted DNS — Custom DoH"
        desc = f"Custom DNS-over-HTTPS resolver: {doh_url}"
        dns_settings = {"DNSProtocol": "HTTPS", "ServerURL": doh_url}
    elif dot_hostname:
        if not _FQDN_RE.match(dot_hostname.strip()):
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="build_dns_mobileconfig",
                message=f"Custom DoT hostname '{dot_hostname}' is not a valid FQDN.",
            )
        host = dot_hostname.strip()
        profile_id = f"com.superphreak.dns.custom.{uuid.uuid5(_NAMESPACE, host).hex[:10]}"
        name = display_name or f"SuperPhreak Encrypted DNS — {host}"
        desc = f"Custom DNS-over-TLS resolver: {host}"
        dns_settings = {"DNSProtocol": "TLS", "ServerName": host}
    else:
        raise SuperPhreakError(
            category=ErrorCategory.INVALID_REQUEST,
            operation="build_dns_mobileconfig",
            message="Provide one of preset, nextdns_id, controld_id, doh_url, or dot_hostname.",
        )

    on_demand_rules: list[dict[str, Any]] = []
    if excluded_ssids:
        on_demand_rules.append(
            {
                "Action": "Disconnect",
                "SSIDMatch": [str(s) for s in excluded_ssids],
            }
        )
    on_demand_rules.append({"Action": "Connect"})

    payload_uuid = str(uuid.uuid5(_NAMESPACE, f"{profile_id}:dns")).upper()
    root_uuid = str(uuid.uuid5(_NAMESPACE, f"{profile_id}:root")).upper()

    dns_payload: dict[str, Any] = {
        "DNSSettings": dns_settings,
        "OnDemandRules": on_demand_rules,
        "PayloadDescription": desc,
        "PayloadDisplayName": name,
        "PayloadIdentifier": f"{profile_id}.dns",
        "PayloadType": "com.apple.dnsSettings.managed",
        "PayloadUUID": payload_uuid,
        "PayloadVersion": 1,
    }

    profile: dict[str, Any] = {
        "PayloadContent": [dns_payload],
        "PayloadDescription": desc,
        "PayloadDisplayName": name,
        "PayloadIdentifier": profile_id,
        "PayloadOrganization": "SuperPhreak (Local Device Sovereignty)",
        "PayloadRemovalDisallowed": False,
        "PayloadScope": "System",
        "PayloadType": "Configuration",
        "PayloadUUID": root_uuid,
        "PayloadVersion": 1,
    }

    xml_bytes = plistlib.dumps(profile, fmt=plistlib.FMT_XML, sort_keys=True)
    metadata = {
        "profile_id": profile_id,
        "display_name": name,
        "description": desc,
        "dns_settings": dns_settings,
        "excluded_ssids": list(excluded_ssids or []),
        "removable": True,
        "sha256": compute_sha256_bytes(xml_bytes),
        "size_bytes": len(xml_bytes),
    }
    return xml_bytes, metadata


def write_dns_mobileconfig(
    output_path: Path,
    **kwargs: Any,
) -> EvidenceRecord:
    xml_bytes, meta = build_dns_mobileconfig(**kwargs)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(xml_bytes)
    meta["output_path"] = str(output_path)
    return make_evidence(
        operation="generate_ios_dns_profile",
        subject={"kind": "mobileconfig_file", "path": str(output_path), "sha256": meta["sha256"]},
        normalized_result=meta,
        provider="superphreak-ios-mobileconfig",
        claim_basis=ClaimBasis.OBSERVED,
        coverage=CoverageStatus.COMPLETE,
        mutates_target=False,
        limitations=[
            "Unsigned local .mobileconfig files show 'Not Verified' in iOS Settings until signed with a TLS/Apple cert; inspect XML content directly before installing.",
        ],
    )


def inspect_mobileconfig(path: Path) -> EvidenceRecord:
    """Inspect an existing Apple .mobileconfig profile and flag sensitive payloads (Root CA, MDM, proxy)."""
    if not path.exists() or not path.is_file():
        raise SuperPhreakError(
            category=ErrorCategory.INVALID_REQUEST,
            operation="inspect_mobileconfig",
            message=f".mobileconfig file not found: {path}",
        )
    raw = path.read_bytes()
    sha256 = compute_sha256_bytes(raw)
    try:
        parsed = plistlib.loads(raw)
    except Exception as exc:
        raise SuperPhreakError(
            category=ErrorCategory.UNREADABLE_OUTPUT,
            operation="inspect_mobileconfig",
            message=f"Could not parse .mobileconfig plist (signed CMS-wrapped profiles must be unwrapped first): {exc}",
        ) from exc

    payloads_summary: list[dict[str, Any]] = []
    risk_flags: list[dict[str, str]] = []
    for item in parsed.get("PayloadContent", []):
        if not isinstance(item, dict):
            continue
        ptype = str(item.get("PayloadType", "unknown"))
        note = _SENSITIVE_PAYLOAD_TYPES.get(ptype)
        payloads_summary.append(
            {
                "payload_type": ptype,
                "identifier": item.get("PayloadIdentifier"),
                "display_name": item.get("PayloadDisplayName"),
                "dns_settings": item.get("DNSSettings"),
            }
        )
        if ptype in {"com.apple.security.root", "com.apple.mdm", "com.apple.proxy.http.global"}:
            risk_flags.append({"payload_type": ptype, "warning": note or "High-privilege profile payload."})

    normalized = {
        "profile_id": parsed.get("PayloadIdentifier"),
        "display_name": parsed.get("PayloadDisplayName"),
        "organization": parsed.get("PayloadOrganization"),
        "removal_disallowed": bool(parsed.get("PayloadRemovalDisallowed", False)),
        "payload_count": len(payloads_summary),
        "payloads": payloads_summary,
        "risk_flags": risk_flags,
    }
    return make_evidence(
        operation="inspect_mobileconfig",
        subject={"kind": "mobileconfig_file", "path": str(path), "sha256": sha256, "size_bytes": len(raw)},
        normalized_result=normalized,
        provider="superphreak-ios-mobileconfig",
        claim_basis=ClaimBasis.OBSERVED,
        coverage=CoverageStatus.COMPLETE,
        mutates_target=False,
    )
