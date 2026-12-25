"""Pure-stdlib Apple iOS App Privacy Report (.ndjson) tracker & TCC sensor access auditor."""

from __future__ import annotations

import json
from collections import defaultdict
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
from superphreak.parsers.feeds import FeedRegistry, default_feed_registry

_TCC_LABELS: dict[str, str] = {
    "kTCCServiceAddressBook": "Contacts",
    "kTCCServiceCamera": "Camera",
    "kTCCServiceMicrophone": "Microphone",
    "kTCCServicePhotos": "Photos",
    "kTCCServiceLocation": "Location",
    "kTCCServiceMediaLibrary": "Media Library",
    "kTCCServiceCalendar": "Calendar",
    "kTCCServiceReminders": "Reminders",
    "kTCCServiceBluetoothAlways": "Bluetooth",
    "kTCCServiceMotion": "Motion & Fitness",
    # Real Apple App Privacy Report v4 lowercase category values:
    "contacts": "Contacts",
    "camera": "Camera",
    "microphone": "Microphone",
    "photos": "Photos",
    "location": "Location",
    "medialibrary": "Media Library",
    "calendar": "Calendar",
    "calendars": "Calendar",
    "reminders": "Reminders",
    "bluetooth": "Bluetooth",
    "motion": "Motion & Fitness",
    "screenrecording": "Screen Recording",
}


def audit_ios_privacy_report(
    ndjson_path: Path,
    *,
    feeds: FeedRegistry | None = None,
) -> EvidenceRecord:
    """Parse Apple's exported App_Privacy_Report_*.ndjson for tracker domains and TCC sensor access."""
    if not ndjson_path.exists() or not ndjson_path.is_file():
        raise SuperPhreakError(
            category=ErrorCategory.INVALID_REQUEST,
            operation="audit_ios_privacy_report",
            message=f"iOS App Privacy Report file not found: {ndjson_path}",
        )
    raw_bytes = ndjson_path.read_bytes()
    sha256 = compute_sha256_bytes(raw_bytes)
    registry = feeds or default_feed_registry()

    total_lines = 0
    network_events = 0
    access_events = 0
    unparsed_lines: list[dict[str, Any]] = []

    app_stats: dict[str, dict[str, Any]] = {}
    tracker_domains: dict[str, dict[str, Any]] = {}
    sensor_accesses: dict[tuple[str, str], dict[str, Any]] = {}
    seen_access_intervals: set[tuple[str, str, str]] = set()

    def _app_bucket(bundle_id: str) -> dict[str, Any]:
        return app_stats.setdefault(
            bundle_id,
            {
                "bundle_id": bundle_id,
                "total_hits": 0,
                "tracker_hits": 0,
                "app_initiated_tracker_hits": 0,
                "unique_domains": set(),
                "tracker_domains": set(),
                "sensors_accessed": set(),
            },
        )

    for lineno, line in enumerate(raw_bytes.decode("utf-8", errors="replace").splitlines(), start=1):
        s = line.strip()
        if not s:
            continue
        total_lines += 1
        try:
            obj = json.loads(s)
        except json.JSONDecodeError as exc:
            if len(unparsed_lines) < 10:
                unparsed_lines.append({"line": lineno, "error": str(exc), "preview": s[:120]})
            continue
        if not isinstance(obj, dict):
            if len(unparsed_lines) < 10:
                unparsed_lines.append({"line": lineno, "error": "non-object JSON record", "preview": s[:120]})
            continue

        rtype = obj.get("type")
        if rtype == "networkActivity":
            try:
                raw_hits = obj.get("hits")
                hits = 1 if raw_hits is None else int(raw_hits)
            except (TypeError, ValueError) as exc:
                if len(unparsed_lines) < 10:
                    unparsed_lines.append({"line": lineno, "error": f"invalid hits value: {exc}", "preview": s[:120]})
                continue
            network_events += 1
            bundle_id = str(obj.get("bundleID") or "unknown")
            domain = str(obj.get("domain") or "").strip().lower()
            domain_owner = str(obj.get("domainOwner") or "")
            domain_type = obj.get("domainType")
            initiated = str(obj.get("initiatedType") or "unknown")
            first_ts = str(obj["firstTimeStamp"]) if obj.get("firstTimeStamp") is not None else None
            last_ts = str(obj["timeStamp"]) if obj.get("timeStamp") is not None else None

            feed_hit = registry.match_domain(domain)
            apple_flagged = domain_type == 1
            is_tracker = apple_flagged or (feed_hit is not None)

            bucket = _app_bucket(bundle_id)
            bucket["total_hits"] += hits
            if domain:
                bucket["unique_domains"].add(domain)
            if is_tracker:
                bucket["tracker_hits"] += hits
                if initiated == "AppInitiated":
                    bucket["app_initiated_tracker_hits"] += hits
                if domain:
                    bucket["tracker_domains"].add(domain)

                trec = tracker_domains.setdefault(
                    domain,
                    {
                        "domain": domain,
                        "owner": domain_owner or (feed_hit["name"] if feed_hit else "Unknown"),
                        "category": feed_hit["category"] if feed_hit else "apple_flagged_tracker",
                        "apple_flagged": apple_flagged,
                        "feed_matched": feed_hit["source"] if feed_hit else None,
                        "hits": 0,
                        "app_initiated_hits": 0,
                        "contacting_apps": set(),
                        "first_seen": first_ts,
                        "last_seen": last_ts,
                    },
                )
                trec["hits"] += hits
                if initiated == "AppInitiated":
                    trec["app_initiated_hits"] += hits
                trec["contacting_apps"].add(bundle_id)
                trec["apple_flagged"] = trec["apple_flagged"] or apple_flagged
                if first_ts and (not trec["first_seen"] or first_ts < trec["first_seen"]):
                    trec["first_seen"] = first_ts
                if last_ts and (not trec["last_seen"] or last_ts > trec["last_seen"]):
                    trec["last_seen"] = last_ts

        elif rtype == "access":
            accessor_raw = obj.get("accessor")
            if accessor_raw is not None and not isinstance(accessor_raw, dict):
                if len(unparsed_lines) < 10:
                    unparsed_lines.append({"line": lineno, "error": "accessor field must be a JSON object", "preview": s[:120]})
                continue
            access_events += 1
            accessor = accessor_raw or {}
            bundle_id = str(accessor.get("identifier") or obj.get("bundleID") or "unknown")
            raw_cat = str(obj.get("tccService") or obj.get("category") or "unknown")
            sensor_label = _TCC_LABELS.get(raw_cat) or _TCC_LABELS.get(raw_cat.lower()) or raw_cat
            raw_ts = obj.get("timestamp") if obj.get("timestamp") is not None else obj.get("timeStamp")
            ts = str(raw_ts) if raw_ts is not None else None
            kind = str(obj.get("kind") or "event")
            event_id = str(obj.get("identifier") or "")

            bucket = _app_bucket(bundle_id)
            bucket["sensors_accessed"].add(sensor_label)

            key = (bundle_id, sensor_label)
            srec = sensor_accesses.setdefault(
                key,
                {
                    "bundle_id": bundle_id,
                    "tcc_service": raw_cat,
                    "sensor": sensor_label,
                    "event_count": 0,
                    "first_seen": ts,
                    "last_seen": ts,
                },
            )
            # Real Apple exports emit paired intervalBegin + intervalEnd sharing the same identifier.
            # Count each distinct interval once while still capturing both start and end timestamps.
            should_increment = True
            if event_id and kind in {"intervalBegin", "intervalEnd"}:
                iv_key = (bundle_id, sensor_label, event_id)
                if iv_key in seen_access_intervals:
                    should_increment = False
                else:
                    seen_access_intervals.add(iv_key)
            if should_increment:
                srec["event_count"] += 1
            if ts and (not srec["first_seen"] or ts < srec["first_seen"]):
                srec["first_seen"] = ts
            if ts and (not srec["last_seen"] or ts > srec["last_seen"]):
                srec["last_seen"] = ts

    # Serialize sets cleanly and sort by impact.
    apps_list = [
        {
            "bundle_id": b["bundle_id"],
            "total_hits": b["total_hits"],
            "tracker_hits": b["tracker_hits"],
            "app_initiated_tracker_hits": b["app_initiated_tracker_hits"],
            "unique_domain_count": len(b["unique_domains"]),
            "tracker_domain_count": len(b["tracker_domains"]),
            "tracker_domains": sorted(b["tracker_domains"]),
            "sensors_accessed": sorted(b["sensors_accessed"]),
        }
        for b in app_stats.values()
    ]
    apps_list.sort(key=lambda x: (-x["tracker_hits"], -x["total_hits"], x["bundle_id"]))

    trackers_list = [
        {
            "domain": t["domain"],
            "owner": t["owner"],
            "category": t["category"],
            "apple_flagged": t["apple_flagged"],
            "feed_matched": t["feed_matched"],
            "hits": t["hits"],
            "app_initiated_hits": t["app_initiated_hits"],
            "contacting_apps": sorted(t["contacting_apps"]),
            "first_seen": t["first_seen"],
            "last_seen": t["last_seen"],
        }
        for t in tracker_domains.values()
    ]
    trackers_list.sort(key=lambda x: (-x["hits"], x["domain"]))

    sensor_list = sorted(
        sensor_accesses.values(),
        key=lambda x: (-x["event_count"], x["bundle_id"], x["sensor"]),
    )

    limitations: list[str] = [
        "Apple App Privacy Report records a rolling 7-day window starting after the user enabled the setting in iOS Privacy & Security.",
    ]
    if unparsed_lines:
        limitations.append(f"{len(unparsed_lines)} malformed NDJSON line(s) were skipped and recorded in unparsed_lines.")

    coverage = CoverageStatus.PARTIAL if unparsed_lines else CoverageStatus.COMPLETE
    normalized = {
        "total_records": total_lines,
        "network_activity_records": network_events,
        "sensor_access_records": access_events,
        "unique_apps": len(apps_list),
        "tracker_domain_count": len(trackers_list),
        "apps": apps_list,
        "tracker_domains": trackers_list,
        "sensor_accesses": sensor_list,
        "unparsed_lines": unparsed_lines,
    }

    return make_evidence(
        operation="audit_ios_privacy_report",
        subject={"kind": "ios_privacy_report", "path": str(ndjson_path), "sha256": sha256, "size_bytes": len(raw_bytes)},
        normalized_result=normalized,
        provider="superphreak-ios-privacy-report",
        claim_basis=ClaimBasis.OBSERVED,
        coverage=coverage,
        mutates_target=False,
        limitations=limitations,
    )
