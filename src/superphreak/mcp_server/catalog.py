"""Canonical SuperPhreak MCP catalog (72 surgical tools across 8 families, compact & full schemas)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from superphreak.application.audit import (
    audit_android_device,
    audit_ios_device,
    list_connected_devices,
)
from superphreak.application.doctor import run_doctor
from superphreak.application.drift import check_ota_drift
from superphreak.application.handoff import prepare_handoff
from superphreak.application.remediate import apply_remediation, plan_remediation, undo_transaction
from superphreak.domain.brick_guard import list_capabilities
from superphreak.domain.errors import ErrorCategory, SuperPhreakError
from superphreak.domain.evidence import ClaimBasis, CoverageStatus, EvidenceRecord, make_evidence
from superphreak.domain.models import DeviceOS
from superphreak.domain.profiles import (
    DeviceManifest,
    get_preset_manifest,
    list_presets,
    load_manifest,
)
from superphreak.domain.recipes import list_recipes
from superphreak.engines.android_muscle import (
    ANDROID_ROLE_MAP,
    COMMON_ANDROID_GLITCHES,
    STATUS_BAR_ICONS,
    AndroidMuscle,
    extract_ui_tweak_kwargs,
)
from superphreak.engines.ios_jb_muscle import IosJailbreakMuscle
from superphreak.engines.ios_muscle import IosMuscle
from superphreak.engines.tools_manager import ANDROID_FOSS_KIT, HOST_TOOL_SPECS, ToolsManager
from superphreak.ledger.store import EvidenceLedger
from superphreak.parsers.apk_static import inspect_apk_static
from superphreak.parsers.feeds import default_feed_registry
from superphreak.parsers.ios_backup import inspect_ios_backup
from superphreak.parsers.ios_ips import inspect_ios_ips
from superphreak.parsers.ios_mobileconfig import (
    DNS_PRESETS,
    build_dns_mobileconfig,
    inspect_mobileconfig,
    write_dns_mobileconfig,
)
from superphreak.parsers.ios_privacy_report import audit_ios_privacy_report
from superphreak.parsers.pcap_dns import inspect_pcap_trackers
from superphreak.providers.adb_provider import AdbProvider
from superphreak.providers.ios_provider import IosProvider
from superphreak.providers.ssh_ios_provider import SshIosProvider

TOOL_FAMILIES: tuple[str, ...] = (
    "core",
    "android",
    "ios",
    "ios_jb",
    "artifacts",
    "sovereignty",
    "tools",
    "ledger",
)


def _spec(
    name: str,
    family: str,
    summary: str,
    schema: dict[str, Any],
    *,
    mutates: bool = False,
    full_schema: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "name": name,
        "family": family,
        "mutates_target": mutates,
        "summary": summary,
        "schema_compact": schema,
        "schema_full": full_schema or schema,
    }


_EMPTY = {"type": "object", "properties": {}, "additionalProperties": False}

_TOOL_SPECS: list[dict[str, Any]] = [
    # ---- CORE (5) ----
    _spec("doctor", "core", "Check host readiness for ADB, pymobiledevice3, MVT, REA, scrcpy, feeds, and ledger.", _EMPTY),
    _spec("list_devices", "core", "Discover attached Android (ADB) and iOS (pymobiledevice3) phones.", _EMPTY),
    _spec(
        "list_recipes",
        "core",
        "List clean-room paired apply/revert sovereignty recipes for Android and iOS.",
        {"type": "object", "properties": {"os": {"type": "string", "enum": ["android", "ios"]}, "category": {"type": "string"}}, "additionalProperties": False},
    ),
    _spec(
        "list_presets",
        "core",
        "List built-in declarative phone sovereignty manifest presets.",
        {"type": "object", "properties": {"os": {"type": "string", "enum": ["android", "ios"]}}, "additionalProperties": False},
    ),
    _spec(
        "list_capabilities",
        "core",
        "List Brick-Guard user capability flags protecting dependency closures (Android Auto, Banking, Watch, CarPlay, Find My, Jailbreak Recovery).",
        {"type": "object", "properties": {"os": {"type": "string", "enum": ["android", "ios", "ios_jb"]}}, "additionalProperties": False},
    ),
    # ---- ANDROID AUDIT & EXECUTION MUSCLE (21) ----
    _spec(
        "audit_android_device",
        "android",
        "Full read-only sovereignty audit of an attached Android phone (bloat, settings, battery, storage corpses, Shizuku).",
        {"type": "object", "required": ["serial"], "properties": {"serial": {"type": "string"}, "detail": {"type": "string", "enum": ["summary", "complete"]}}, "additionalProperties": False},
    ),
    _spec(
        "list_android_packages",
        "android",
        "List installed Android packages classified against multi-OEM + synced UAD-NG bloat rules.",
        {"type": "object", "required": ["serial"], "properties": {"serial": {"type": "string"}, "scope": {"type": "string", "enum": ["all", "third_party", "system", "enabled", "disabled"]}, "detail": {"type": "string", "enum": ["summary", "complete"]}}, "additionalProperties": False},
    ),
    _spec(
        "inspect_android_package",
        "android",
        "Inspect an Android package's versions, installer, and high-risk granted/requested permissions.",
        {"type": "object", "required": ["serial", "package_id"], "properties": {"serial": {"type": "string"}, "package_id": {"type": "string"}}, "additionalProperties": False},
    ),
    _spec(
        "read_android_setting",
        "android",
        "Read one Android setting key from global, secure, or system namespace.",
        {"type": "object", "required": ["serial", "namespace", "key"], "properties": {"serial": {"type": "string"}, "namespace": {"type": "string", "enum": ["global", "secure", "system"]}, "key": {"type": "string"}}, "additionalProperties": False},
    ),
    _spec(
        "check_shizuku",
        "android",
        "Check whether Shizuku is installed on Android for untethered on-device sovereignty apps.",
        {"type": "object", "required": ["serial"], "properties": {"serial": {"type": "string"}}, "additionalProperties": False},
    ),
    _spec(
        "android_debloat_batch",
        "android",
        "Dry-run or execute Brick-Guard-protected multi-OEM batch debloat (--user 0 uninstall or disable) with standalone Undo scripts.",
        {
            "type": "object",
            "required": ["serial"],
            "properties": {
                "serial": {"type": "string"},
                "tier": {"type": "string", "enum": ["recommended", "advanced"]},
                "oem": {"type": "string"},
                "packages": {"type": "array", "items": {"type": "string"}},
                "mode": {"type": "string", "enum": ["uninstall_user0", "disable"]},
                "declared_capabilities": {"type": "array", "items": {"type": "string"}},
                "skip_blocked": {"type": "boolean"},
                "dry_run": {"type": "boolean"},
            },
            "additionalProperties": False,
        },
        mutates=True,
    ),
    _spec(
        "android_freeze_app",
        "android",
        "MUTATES DEVICE: Freeze an Android app via `pm suspend` (grays out icon cleanly) or `pm disable-user`, guarded by Brick Guard.",
        {"type": "object", "required": ["serial", "package_id"], "properties": {"serial": {"type": "string"}, "package_id": {"type": "string"}, "mode": {"type": "string", "enum": ["suspend", "disable"]}, "declared_capabilities": {"type": "array", "items": {"type": "string"}}}, "additionalProperties": False},
        mutates=True,
    ),
    _spec(
        "android_unfreeze_app",
        "android",
        "MUTATES DEVICE: Unfreeze a suspended or disabled Android app.",
        {"type": "object", "required": ["serial", "package_id"], "properties": {"serial": {"type": "string"}, "package_id": {"type": "string"}}, "additionalProperties": False},
        mutates=True,
    ),
    _spec(
        "android_scan_trackers",
        "android",
        "Pull installed third-party APKs over ADB, scan DEX/AXML/components for tracker SDKs, and rank worst spying apps.",
        {"type": "object", "required": ["serial"], "properties": {"serial": {"type": "string"}, "limit": {"type": "integer"}, "packages": {"type": "array", "items": {"type": "string"}}, "detail": {"type": "string", "enum": ["summary", "complete"]}}, "additionalProperties": False},
    ),
    _spec(
        "android_cage_app",
        "android",
        "MUTATES DEVICE: 5-layer Spyware Cage (NetPolicy bg-block + Standby restricted + Doze strip + AppOps + Undo scripts).",
        {"type": "object", "required": ["serial", "package_id"], "properties": {"serial": {"type": "string"}, "package_id": {"type": "string"}, "level": {"type": "string", "enum": ["balanced", "strict"]}, "declared_capabilities": {"type": "array", "items": {"type": "string"}}}, "additionalProperties": False},
        mutates=True,
    ),
    _spec(
        "android_uncage_app",
        "android",
        "MUTATES DEVICE: Remove Spyware Cage AppOps, Standby Bucket, and NetPolicy background restrictions.",
        {"type": "object", "required": ["serial", "package_id"], "properties": {"serial": {"type": "string"}, "package_id": {"type": "string"}}, "additionalProperties": False},
        mutates=True,
    ),
    _spec(
        "android_deep_clean_scan",
        "android",
        "Size-ranked SD Maid SE-style scan: folder MBs, uninstalled app corpses, orphan APKs, and >50MB huge files.",
        {"type": "object", "required": ["serial"], "properties": {"serial": {"type": "string"}}, "additionalProperties": False},
    ),
    _spec(
        "android_execute_clean",
        "android",
        "Dry-run or execute allowlisted Android cleanup (uninstalled corpses, orphan APKs, .thumbnails, pm trim-caches).",
        {"type": "object", "required": ["serial"], "properties": {"serial": {"type": "string"}, "clean_corpses": {"type": "boolean"}, "clean_orphan_apks": {"type": "boolean"}, "clean_thumbnails": {"type": "boolean"}, "trim_caches": {"type": "boolean"}, "dry_run": {"type": "boolean"}}, "additionalProperties": False},
        mutates=True,
    ),
    _spec(
        "android_find_dormant_apps",
        "android",
        "Parse `dumpsys usagestats` to find third-party apps untouched for N+ days.",
        {"type": "object", "required": ["serial"], "properties": {"serial": {"type": "string"}, "inactive_days": {"type": "integer"}}, "additionalProperties": False},
    ),
    _spec(
        "android_audit_battery_hogs",
        "android",
        "Audit Android Doze whitelist exemptions, battery stats, and top wakelocks.",
        {"type": "object", "required": ["serial"], "properties": {"serial": {"type": "string"}}, "additionalProperties": False},
    ),
    _spec(
        "android_apply_ui_tweaks",
        "android",
        "MUTATES DEVICE: Apply Android UI/UX switchboard (animations, DPI, font scale, 60-120Hz, dark mode, grayscale, status-bar icons, nav bar, Private DNS) with Undo.",
        {
            "type": "object",
            "required": ["serial"],
            "properties": {
                "serial": {"type": "string"},
                "animation_scale": {"type": "number"},
                "density_dpi": {"type": ["integer", "string"]},
                "font_scale": {"type": "number"},
                "refresh_rate_hz": {"type": "integer", "enum": [60, 90, 120, 144]},
                "dark_mode": {"type": "string", "enum": ["yes", "no", "auto"]},
                "grayscale": {"type": "boolean"},
                "night_light": {"type": "boolean"},
                "screen_timeout_sec": {"type": "integer"},
                "haptics": {"type": "boolean"},
                "touch_sounds": {"type": "boolean"},
                "show_clock_seconds": {"type": "boolean"},
                "show_battery_percent": {"type": "boolean"},
                "hide_status_icons": {"type": "array", "items": {"type": "string", "enum": list(STATUS_BAR_ICONS)}},
                "nav_mode": {"type": "string", "enum": ["gestural", "threebutton"]},
                "lockscreen_private_notifications": {"type": "boolean"},
                "private_dns": {"type": "string"},
            },
            "additionalProperties": False,
        },
        mutates=True,
    ),
    _spec(
        "android_audit_notifications",
        "android",
        "Identify the noisiest apps flooding the Android notification shade.",
        {"type": "object", "required": ["serial"], "properties": {"serial": {"type": "string"}}, "additionalProperties": False},
    ),
    _spec(
        "android_set_default_role",
        "android",
        "MUTATES DEVICE: Change default Android browser, home launcher, SMS, dialer, or assistant via `cmd role`.",
        {"type": "object", "required": ["serial", "role", "package_id"], "properties": {"serial": {"type": "string"}, "role": {"type": "string", "enum": sorted(ANDROID_ROLE_MAP)}, "package_id": {"type": "string"}}, "additionalProperties": False},
        mutates=True,
    ),
    _spec(
        "android_audit_supply_chain",
        "android",
        "Audit third-party app installer sources and flag sideloaded apps + high-risk granted permissions (set inspect_trusted_permissions=true to also deep-inspect store apps).",
        {
            "type": "object",
            "required": ["serial"],
            "properties": {
                "serial": {"type": "string"},
                "limit": {"type": "integer"},
                "inspect_trusted_permissions": {"type": "boolean"},
            },
            "additionalProperties": False,
        },
    ),
    _spec(
        "android_dump_ui_tree",
        "android",
        "Dump current Android UI hierarchy via `uiautomator dump` for visual OEM toggle inspection.",
        {"type": "object", "required": ["serial"], "properties": {"serial": {"type": "string"}}, "additionalProperties": False},
    ),
    _spec(
        "android_fix_glitch",
        "android",
        "Dry-run or execute safe one-click recovery for everyday Android glitches (stuck_downloads, play_store_pending, notification_storm, private_dns_rescue, media_rescan).",
        {
            "type": "object",
            "required": ["serial", "glitch_id"],
            "properties": {
                "serial": {"type": "string"},
                "glitch_id": {"type": "string", "enum": sorted(COMMON_ANDROID_GLITCHES)},
                "dry_run": {"type": "boolean"},
            },
            "additionalProperties": False,
        },
        mutates=True,
    ),
    # ---- iOS AUDIT & EXECUTION MUSCLE (11) ----
    _spec(
        "audit_ios_device",
        "ios",
        "Run read-only sovereignty audit of an attached non-jailbroken iPhone/iPad (apps, battery cycles/health, profiles).",
        {"type": "object", "required": ["udid"], "properties": {"udid": {"type": "string"}, "detail": {"type": "string", "enum": ["summary", "complete"]}}, "additionalProperties": False},
    ),
    _spec(
        "read_ios_battery",
        "ios",
        "Read hardware battery cycle count, max capacity percentage, voltage, and temperature from an attached iPhone/iPad.",
        {"type": "object", "required": ["udid"], "properties": {"udid": {"type": "string"}}, "additionalProperties": False},
    ),
    _spec(
        "list_ios_profiles",
        "ios",
        "List installed Apple Configuration Profiles (.mobileconfig) on an attached iPhone/iPad.",
        {"type": "object", "required": ["udid"], "properties": {"udid": {"type": "string"}}, "additionalProperties": False},
    ),
    _spec(
        "generate_ios_dns_profile",
        "ios",
        "Generate an inspectable Apple .mobileconfig Encrypted DNS (DoH/DoT) profile.",
        {"type": "object", "properties": {"preset": {"type": "string", "enum": sorted(DNS_PRESETS.keys())}, "nextdns_id": {"type": "string"}, "controld_id": {"type": "string"}, "doh_url": {"type": "string"}, "dot_hostname": {"type": "string"}, "output_path": {"type": "string"}, "excluded_ssids": {"type": "array", "items": {"type": "string"}}}, "additionalProperties": False},
    ),
    _spec(
        "ios_sniff_live_trackers",
        "ios",
        "Capture live iPhone traffic via com.apple.pcapd, decode Apple PKTAP per-process trackers, and optionally USB-install blocking DNS profile.",
        {"type": "object", "required": ["udid"], "properties": {"udid": {"type": "string"}, "duration_s": {"type": "integer"}, "auto_install_dns_preset": {"type": "string", "enum": sorted(DNS_PRESETS.keys())}}, "additionalProperties": False},
        mutates=True,
    ),
    _spec(
        "ios_forge_sovereignty_profile",
        "ios",
        "Build multi-payload iOS .mobileconfig (Encrypted DNS + anti-telemetry/lockscreen restrictions) and optionally USB-install with Undo.",
        {
            "type": "object",
            "properties": {
                "udid": {"type": "string"},
                "dns_preset": {"type": "string", "enum": sorted(DNS_PRESETS.keys())},
                "nextdns_id": {"type": "string"},
                "controld_id": {"type": "string"},
                "doh_url": {"type": "string"},
                "dot_hostname": {"type": "string"},
                "excluded_ssids": {"type": "array", "items": {"type": "string"}},
                "block_diagnostics": {"type": "boolean"},
                "limit_ad_tracking": {"type": "boolean"},
                "lockscreen_hardening": {"type": "boolean"},
                "output_path": {"type": "string"},
                "install_to_device": {"type": "boolean"},
            },
            "additionalProperties": False,
        },
        mutates=True,
    ),
    _spec(
        "ios_audit_storage_and_crashes",
        "ios",
        "Rank iPhone apps by exact Dynamic cache MB + Static MB, inspect AFC media, and pull/parse/optionally clear .ips crash logs.",
        {"type": "object", "required": ["udid"], "properties": {"udid": {"type": "string"}, "pull_crashes": {"type": "boolean"}, "clear_crashes": {"type": "boolean"}}, "additionalProperties": False},
        mutates=True,
    ),
    _spec(
        "ios_audit_backup_tcc",
        "ios",
        "Read Apple's SQLite Library/TCC/TCC.db from a local unencrypted iOS backup to expose every granted Camera/Contacts/Mic/Photos permission.",
        {"type": "object", "required": ["backup_dir"], "properties": {"backup_dir": {"type": "string"}}, "additionalProperties": False},
    ),
    _spec(
        "ios_backup_springboard",
        "ios",
        "Snapshot an iPhone's Home Screen icon & folder layout to JSON for safe restore.",
        {"type": "object", "required": ["udid"], "properties": {"udid": {"type": "string"}, "output_path": {"type": "string"}}, "additionalProperties": False},
    ),
    _spec(
        "ios_declutter_springboard",
        "ios",
        "Dry-run or move distracting social/shopping apps off iOS Home Screen pages into a Quarantine folder (auto-backs up original layout first).",
        {"type": "object", "required": ["udid"], "properties": {"udid": {"type": "string"}, "quarantine_bundles": {"type": "array", "items": {"type": "string"}}, "folder_name": {"type": "string"}, "dry_run": {"type": "boolean"}}, "additionalProperties": False},
        mutates=True,
    ),
    _spec(
        "ios_uninstall_batch",
        "ios",
        "Brick-Guard-checked dry-run or live batch removal of user iOS apps over USB.",
        {"type": "object", "required": ["udid", "bundle_ids"], "properties": {"udid": {"type": "string"}, "bundle_ids": {"type": "array", "items": {"type": "string"}}, "declared_capabilities": {"type": "array", "items": {"type": "string"}}, "skip_blocked": {"type": "boolean"}, "dry_run": {"type": "boolean"}}, "additionalProperties": False},
        mutates=True,
    ),
    # ---- JAILBROKEN iOS SSH EXECUTION MUSCLE (15) ----
    _spec(
        "ios_jb_audit_device",
        "ios_jb",
        "Read-only sovereignty audit of an already-jailbroken iPhone/iPad over SSH (auto-detects rootless /var/jb vs rootful /, tweaks, dpkg, repos, disk, hosts).",
        {"type": "object", "required": ["target"], "properties": {"target": {"type": "string"}, "port": {"type": "integer"}, "identity_file": {"type": "string"}}, "additionalProperties": False},
    ),
    _spec(
        "ios_jb_list_tweaks",
        "ios_jb",
        "List installed jailbreak tweak .dylib files, enabled/disabled state, and Filter.Bundles scope (highlighting global UIKit injectors).",
        {"type": "object", "required": ["target"], "properties": {"target": {"type": "string"}, "port": {"type": "integer"}, "identity_file": {"type": "string"}}, "additionalProperties": False},
    ),
    _spec(
        "ios_jb_toggle_tweak",
        "ios_jb",
        "MUTATES DEVICE: Reversibly disable or enable a jailbreak tweak (.dylib <-> .dylib.disabled) with Brick Guard, standalone Undo, and optional respring.",
        {"type": "object", "required": ["target", "dylib_name", "enabled"], "properties": {"target": {"type": "string"}, "dylib_name": {"type": "string"}, "enabled": {"type": "boolean"}, "respring": {"type": "boolean"}, "port": {"type": "integer"}, "identity_file": {"type": "string"}}, "additionalProperties": False},
        mutates=True,
    ),
    _spec(
        "ios_jb_crash_triage",
        "ios_jb",
        "Correlate on-device CrashReporter .ips logs against installed tweaks to rank suspect crashing .dylibs (faulting-thread blame leaderboard).",
        {"type": "object", "required": ["target"], "properties": {"target": {"type": "string"}, "limit": {"type": "integer"}, "port": {"type": "integer"}, "identity_file": {"type": "string"}}, "additionalProperties": False},
    ),
    _spec(
        "ios_jb_list_packages",
        "ios_jb",
        "List installed dpkg packages on a jailbroken iOS device with Brick-Guard bootstrap protection tags.",
        {"type": "object", "required": ["target"], "properties": {"target": {"type": "string"}, "port": {"type": "integer"}, "identity_file": {"type": "string"}, "detail": {"type": "string", "enum": ["summary", "complete"]}}, "additionalProperties": False},
    ),
    _spec(
        "ios_jb_remove_packages",
        "ios_jb",
        "Brick-Guard-protected dry-run or live dpkg/APT package removal with standalone Undo scripts (hard-blocks dpkg/apt/ellekit/openssh/uikittools).",
        {"type": "object", "required": ["target", "packages"], "properties": {"target": {"type": "string"}, "packages": {"type": "array", "items": {"type": "string"}}, "declared_capabilities": {"type": "array", "items": {"type": "string"}}, "skip_blocked": {"type": "boolean"}, "dry_run": {"type": "boolean"}, "port": {"type": "integer"}, "identity_file": {"type": "string"}}, "additionalProperties": False},
        mutates=True,
    ),
    _spec(
        "ios_jb_upgrade_packages",
        "ios_jb",
        "Dry-run (`apt-get -s upgrade`) or live jailbreak APT package upgrade.",
        {"type": "object", "required": ["target"], "properties": {"target": {"type": "string"}, "dry_run": {"type": "boolean"}, "port": {"type": "integer"}, "identity_file": {"type": "string"}}, "additionalProperties": False},
        mutates=True,
    ),
    _spec(
        "ios_jb_audit_repos",
        "ios_jb",
        "Audit jailbreak APT repositories for insecure http:// URIs and duplicates.",
        {"type": "object", "required": ["target"], "properties": {"target": {"type": "string"}, "port": {"type": "integer"}, "identity_file": {"type": "string"}}, "additionalProperties": False},
    ),
    _spec(
        "ios_jb_backup_setup",
        "ios_jb",
        "Export a portable JSON manifest of jailbreak topology, APT repos, installed dpkg packages, and tweak states.",
        {"type": "object", "required": ["target"], "properties": {"target": {"type": "string"}, "output_path": {"type": "string"}, "port": {"type": "integer"}, "identity_file": {"type": "string"}}, "additionalProperties": False},
    ),
    _spec(
        "ios_jb_list_daemons",
        "ios_jb",
        "List LaunchDaemons on jailbroken iOS classified by Brick Guard (boot-critical blocked vs safe optional telemetry).",
        {"type": "object", "required": ["target"], "properties": {"target": {"type": "string"}, "port": {"type": "integer"}, "identity_file": {"type": "string"}, "detail": {"type": "string", "enum": ["summary", "complete"]}}, "additionalProperties": False},
    ),
    _spec(
        "ios_jb_toggle_daemon",
        "ios_jb",
        "MUTATES DEVICE: Reversibly disable/enable a non-critical LaunchDaemon via rootless-SSV-safe `launchctl disable|enable system/<label>` with Brick Guard & Undo.",
        {"type": "object", "required": ["target", "label", "enabled"], "properties": {"target": {"type": "string"}, "label": {"type": "string"}, "enabled": {"type": "boolean"}, "declared_capabilities": {"type": "array", "items": {"type": "string"}}, "port": {"type": "integer"}, "identity_file": {"type": "string"}}, "additionalProperties": False},
        mutates=True,
    ),
    _spec(
        "ios_jb_deep_clean",
        "ios_jb",
        "Honest iCleaner-class scan or cleanup of allowlisted APT .debs, CrashReporter .ips, and opt-in app container Caches/tmp (never deletes user Photos/Messages/Keychain).",
        {"type": "object", "required": ["target"], "properties": {"target": {"type": "string"}, "include_apt": {"type": "boolean"}, "include_crashes": {"type": "boolean"}, "include_app_caches": {"type": "boolean"}, "dry_run": {"type": "boolean"}, "port": {"type": "integer"}, "identity_file": {"type": "string"}}, "additionalProperties": False},
        mutates=True,
    ),
    _spec(
        "ios_jb_hosts_blocker",
        "ios_jb",
        "Audit, apply, or cleanly restore a delimited SuperPhreak tracker blocklist in /etc/hosts (or /var/jb/etc/hosts) with backup & Undo.",
        {"type": "object", "required": ["target"], "properties": {"target": {"type": "string"}, "action": {"type": "string", "enum": ["audit", "apply", "restore"]}, "extra_domains": {"type": "array", "items": {"type": "string"}}, "port": {"type": "integer"}, "identity_file": {"type": "string"}}, "additionalProperties": False},
        mutates=True,
    ),
    _spec(
        "ios_jb_choicy",
        "ios_jb",
        "Audit Choicy per-app tweak-injection rules or cleanly disable/re-enable injection for a specific bundle ID (banking apps & battery) with backup & Undo.",
        {"type": "object", "required": ["target"], "properties": {"target": {"type": "string"}, "disable_injection_for": {"type": "string"}, "enable_injection_for": {"type": "string"}, "port": {"type": "integer"}, "identity_file": {"type": "string"}}, "additionalProperties": False},
        mutates=True,
    ),
    _spec(
        "ios_jb_power_action",
        "ios_jb",
        "MUTATES DEVICE: Execute explicit jailbreak maintenance action (respring, uicache, or userspace_reboot).",
        {"type": "object", "required": ["target", "action"], "properties": {"target": {"type": "string"}, "action": {"type": "string", "enum": ["respring", "uicache", "userspace_reboot"]}, "port": {"type": "integer"}, "identity_file": {"type": "string"}}, "additionalProperties": False},
        mutates=True,
    ),
    # ---- TIER-0 OFFLINE ARTIFACTS (6) ----
    _spec(
        "inspect_apk_static",
        "artifacts",
        "Static pure-Python APK audit: binary AXML manifest, high-risk permissions, DEX tracker SDK scan, and v1/v2/v3 signing blocks.",
        {"type": "object", "required": ["path"], "properties": {"path": {"type": "string"}, "detail": {"type": "string", "enum": ["summary", "complete"]}}, "additionalProperties": False},
    ),
    _spec(
        "audit_ios_privacy_report",
        "artifacts",
        "Audit exported Apple App_Privacy_Report_*.ndjson for cross-app tracker domains, background AppInitiated hits, and TCC sensor accesses.",
        {"type": "object", "required": ["path"], "properties": {"path": {"type": "string"}, "detail": {"type": "string", "enum": ["summary", "complete"]}}, "additionalProperties": False},
    ),
    _spec(
        "inspect_pcap_trackers",
        "artifacts",
        "Extract wire-observed DNS queries, TLS ClientHello SNI, and Apple PKTAP iOS process names from a .pcap or .pcapng capture.",
        {"type": "object", "required": ["path"], "properties": {"path": {"type": "string"}, "detail": {"type": "string", "enum": ["summary", "complete"]}}, "additionalProperties": False},
    ),
    _spec(
        "inspect_ios_ips",
        "artifacts",
        "Parse an Apple .ips crash log cleanly without Xcode.",
        {"type": "object", "required": ["path"], "properties": {"path": {"type": "string"}}, "additionalProperties": False},
    ),
    _spec(
        "inspect_ios_backup",
        "artifacts",
        "Inspect a local iOS backup directory (Info.plist, encryption state, installed apps, Manifest.db domains).",
        {"type": "object", "required": ["path"], "properties": {"path": {"type": "string"}, "detail": {"type": "string", "enum": ["summary", "complete"]}}, "additionalProperties": False},
    ),
    _spec(
        "inspect_mobileconfig",
        "artifacts",
        "Inspect an Apple .mobileconfig profile and flag Root CA, MDM, or global proxy payloads.",
        {"type": "object", "required": ["path"], "properties": {"path": {"type": "string"}}, "additionalProperties": False},
    ),
    # ---- SOVEREIGNTY MANIFESTS & ROLLBACK (5) ----
    _spec(
        "plan_remediation",
        "sovereignty",
        "Dry-run a preset or manifest file through Brick Guard to inspect safe actions, blocked dependencies, and manual steps.",
        {"type": "object", "properties": {"preset": {"type": "string"}, "manifest_path": {"type": "string"}, "declared_capabilities": {"type": "array", "items": {"type": "string"}}, "extra_disable_packages": {"type": "array", "items": {"type": "string"}}, "device_id": {"type": "string"}}, "additionalProperties": False},
    ),
    _spec(
        "apply_remediation",
        "sovereignty",
        "MUTATES DEVICE: Write standalone undo.sh/undo.ps1 first, then apply Brick-Guard-approved reversible manifest actions.",
        {"type": "object", "required": ["device_id"], "properties": {"device_id": {"type": "string"}, "preset": {"type": "string"}, "manifest_path": {"type": "string"}, "declared_capabilities": {"type": "array", "items": {"type": "string"}}, "skip_blocked": {"type": "boolean"}}, "additionalProperties": False},
        mutates=True,
    ),
    _spec(
        "undo_transaction",
        "sovereignty",
        "MUTATES DEVICE: Roll back a prior SuperPhreak transaction in reverse order using its recorded revert operations.",
        {"type": "object", "required": ["tx_id"], "properties": {"tx_id": {"type": "string"}}, "additionalProperties": False},
        mutates=True,
    ),
    _spec(
        "check_ota_drift",
        "sovereignty",
        "Compare an attached phone against a declarative manifest to catch OTA bloat re-enables, setting drift, or missing DNS profiles.",
        {"type": "object", "required": ["device_id"], "properties": {"device_id": {"type": "string"}, "preset": {"type": "string"}, "manifest_path": {"type": "string"}}, "additionalProperties": False},
    ),
    _spec(
        "prepare_handoff",
        "sovereignty",
        "Generate a structured handoff record for REA, MVT, or Shizuku.",
        {"type": "object", "required": ["target_tool"], "properties": {"target_tool": {"type": "string", "enum": ["rea", "mvt", "shizuku"]}, "artifact_path": {"type": "string"}}, "additionalProperties": False},
    ),
    # ---- UPSTREAM TOOLS & REPO ORCHESTRATION (6) ----
    _spec("tools_status", "tools", "Inventory installed host engines (adb, scrcpy, pymobiledevice3, MVT, REA) and cached FOSS Android APKs.", _EMPTY),
    _spec(
        "tools_install_host",
        "tools",
        "MUTATES HOST: Download/install an official upstream host engine (adb, scrcpy, pymobiledevice3, mvt, rea) into ~/.superphreak/bin or isolated tool env.",
        {"type": "object", "required": ["tool"], "properties": {"tool": {"type": "string", "enum": sorted(HOST_TOOL_SPECS)}}, "additionalProperties": False},
        mutates=True,
    ),
    _spec(
        "tools_bootstrap_android_kit",
        "tools",
        "MUTATES DEVICE: Download official GitHub APKs (Shizuku, Canta, SD Maid SE, RethinkDNS, App Manager, Obtainium, Hail, Olauncher), install via ADB, and start Shizuku over USB.",
        {"type": "object", "required": ["serial"], "properties": {"serial": {"type": "string"}, "apps": {"type": "array", "items": {"type": "string", "enum": sorted(ANDROID_FOSS_KIT)}}, "start_shizuku": {"type": "boolean"}}, "additionalProperties": False},
        mutates=True,
    ),
    _spec(
        "tools_export_obtainium",
        "tools",
        "Export an Obtainium JSON config tracking official GitHub releases of the Android FOSS sovereignty kit.",
        {"type": "object", "properties": {"apps": {"type": "array", "items": {"type": "string", "enum": sorted(ANDROID_FOSS_KIT)}}, "output_path": {"type": "string"}}, "additionalProperties": False},
    ),
    _spec(
        "tools_run_mvt",
        "tools",
        "Directly execute Amnesty MVT (`mvt-android check-adb` or `mvt-ios check-backup`) and ingest IOC scan reports.",
        {"type": "object", "required": ["os"], "properties": {"os": {"type": "string", "enum": ["android", "ios"]}, "serial": {"type": "string"}, "backup_dir": {"type": "string"}, "output_dir": {"type": "string"}}, "additionalProperties": False},
    ),
    _spec(
        "tools_run_rea",
        "tools",
        "Directly execute REA (`rea inspect-apk-signature` + `rea inspect-android-package`) on a local or pulled APK.",
        {"type": "object", "required": ["apk_path"], "properties": {"apk_path": {"type": "string"}}, "additionalProperties": False},
    ),
    # ---- LEDGER (3) ----
    _spec(
        "list_evidence",
        "ledger",
        "List recent retained Evidence records from the local SQLite ledger.",
        {"type": "object", "properties": {"limit": {"type": "integer"}, "operation": {"type": "string"}}, "additionalProperties": False},
    ),
    _spec(
        "inspect_evidence_view",
        "ledger",
        "Page or search a collection inside a retained Evidence record without re-running the tool.",
        {"type": "object", "required": ["evidence_id"], "properties": {"evidence_id": {"type": "string"}, "collection": {"type": "string"}, "offset": {"type": "integer"}, "limit": {"type": "integer"}, "query": {"type": "string"}}, "additionalProperties": False},
    ),
    _spec(
        "list_transactions",
        "ledger",
        "List recorded device mutation transactions and their standalone undo script locations.",
        {"type": "object", "properties": {"limit": {"type": "integer"}}, "additionalProperties": False},
    ),
]


def get_tool_catalog(
    *,
    families: list[str] | None = None,
    schema_profile: str = "compact",
) -> list[dict[str, Any]]:
    allowed = set(families) if families else set(TOOL_FAMILIES)
    key = "schema_full" if schema_profile == "full" else "schema_compact"
    out: list[dict[str, Any]] = []
    for spec in _TOOL_SPECS:
        if spec["family"] not in allowed:
            continue
        out.append(
            {
                "name": spec["name"],
                "family": spec["family"],
                "description": spec["summary"],
                "mutates_target": spec["mutates_target"],
                "inputSchema": spec[key],
            }
        )
    return out


def _req_str(args: dict[str, Any], key: str, op: str) -> str:
    if key not in args:
        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, op, f"Missing required argument: '{key}'.")
    val = args[key]
    if not isinstance(val, str) or not val.strip() or "\x00" in val:
        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, op, f"'{key}' must be a non-empty string.")
    return val


def _opt_str(args: dict[str, Any], key: str, op: str, default: str | None = None) -> str | None:
    if key not in args or args[key] is None:
        return default
    val = args[key]
    if not isinstance(val, str) or "\x00" in val:
        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, op, f"'{key}' must be a string.")
    return val


def _req_path(args: dict[str, Any], key: str, op: str) -> Path:
    raw = _req_str(args, key, op).strip()
    if "\r" in raw or "\n" in raw:
        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, op, f"'{key}' contains illegal newline characters.")
    return Path(raw)


def _opt_path(args: dict[str, Any], key: str, op: str) -> Path | None:
    raw = _opt_str(args, key, op)
    if raw is None:
        return None
    cleaned = raw.strip()
    if not cleaned:
        return None
    if "\r" in cleaned or "\n" in cleaned:
        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, op, f"'{key}' contains illegal newline characters.")
    return Path(cleaned)


def _req_int(args: dict[str, Any], key: str, default: int, op: str, *, minimum: int | None = None) -> int:
    if key not in args or args[key] is None:
        return default
    val = args[key]
    if isinstance(val, bool) or not isinstance(val, int):
        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, op, f"'{key}' must be an integer.")
    if minimum is not None and val < minimum:
        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, op, f"'{key}' must be >= {minimum}.")
    return val


def _opt_int(args: dict[str, Any], key: str, op: str) -> int | None:
    if key not in args or args[key] is None:
        return None
    val = args[key]
    if isinstance(val, bool) or not isinstance(val, int):
        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, op, f"'{key}' must be an integer.")
    return val


def _req_bool(args: dict[str, Any], key: str, default: bool, op: str) -> bool:
    if key not in args or args[key] is None:
        return default
    val = args[key]
    if not isinstance(val, bool):
        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, op, f"'{key}' must be a boolean.")
    return val


def _req_bool_required(args: dict[str, Any], key: str, op: str) -> bool:
    if key not in args:
        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, op, f"Missing required argument: '{key}'.")
    val = args[key]
    if not isinstance(val, bool):
        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, op, f"'{key}' must be a boolean.")
    return val


def _opt_str_list(args: dict[str, Any], key: str, op: str) -> list[str] | None:
    if key not in args or args[key] is None:
        return None
    val = args[key]
    if not isinstance(val, list) or not all(isinstance(x, str) for x in val):
        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, op, f"'{key}' must be a list of strings.")
    return list(val)


def _resolve_manifest(args: dict[str, Any]) -> DeviceManifest:
    preset_name = _opt_str(args, "preset", "resolve_manifest")
    manifest_path = _opt_path(args, "manifest_path", "resolve_manifest")
    if manifest_path is not None:
        base = load_manifest(manifest_path)
    elif preset_name:
        base = get_preset_manifest(preset_name)
        if not base:
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="resolve_manifest",
                message=f"Unknown preset '{preset_name}'.",
            )
    else:
        raise SuperPhreakError(
            category=ErrorCategory.INVALID_REQUEST,
            operation="resolve_manifest",
            message="Supply either 'preset' or 'manifest_path'.",
        )

    caps = _opt_str_list(args, "declared_capabilities", "resolve_manifest")
    raw_extra = _opt_str_list(args, "extra_disable_packages", "resolve_manifest") or []
    extra_disable = [x.strip() for x in raw_extra if x.strip()]
    if caps is None and not extra_disable:
        return base
    return DeviceManifest(
        name=base.name,
        os=base.os,
        schema_version=base.schema_version,
        description=base.description,
        declared_capabilities=list(caps) if caps is not None else list(base.declared_capabilities),
        protected_packages=list(base.protected_packages),
        recipes=list(base.recipes),
        disable_packages=list(base.disable_packages) + extra_disable,
        uninstall_user0_packages=list(base.uninstall_user0_packages),
        settings=dict(base.settings),
        appops_ignore=dict(base.appops_ignore),
        ios_profiles=list(base.ios_profiles),
        baseline_packages=list(base.baseline_packages),
    )


def _format_evidence(rec: EvidenceRecord, detail: str = "summary") -> dict[str, Any]:
    return rec.to_dict() if detail == "complete" else rec.to_summary()


def handle_tool_call(
    name: str,
    arguments: dict[str, Any] | None = None,
    *,
    ledger: EvidenceLedger | None = None,
    adb: AdbProvider | None = None,
    ios: IosProvider | None = None,
    ssh_ios: SshIosProvider | None = None,
    tools_mgr: ToolsManager | None = None,
) -> dict[str, Any]:
    """Execute one named SuperPhreak MCP tool contract and return a canonical JSON-serializable dict."""
    if arguments is not None and not isinstance(arguments, dict):
        return SuperPhreakError(
            category=ErrorCategory.INVALID_REQUEST,
            operation=f"mcp.{name}",
            message="Tool arguments must be a JSON object.",
        ).to_dict()
    args = dict(arguments or {})
    op = f"mcp.{name}"
    store = ledger or EvidenceLedger()
    adb_prov = adb or AdbProvider()
    ios_prov = ios or IosProvider()
    ssh_prov = ssh_ios or SshIosProvider()
    feeds = default_feed_registry(store.feeds_dir)
    android = AndroidMuscle(adb=adb_prov, ledger=store, feeds=feeds)
    ios_m = IosMuscle(ios=ios_prov, ledger=store, feeds=feeds)
    ios_jb = IosJailbreakMuscle(ssh=ssh_prov, ledger=store, feeds=feeds)
    tools = tools_mgr or ToolsManager(ledger=store)

    try:
        detail = _opt_str(args, "detail", op, "summary") or "summary"

        # CORE
        if name == "doctor":
            return run_doctor(adb=adb_prov, ios=ios_prov, ssh_ios=ssh_prov, ledger=store).to_dict()
        if name == "list_devices":
            return list_connected_devices(adb=adb_prov, ios=ios_prov, ledger=store).to_dict()
        if name == "list_recipes":
            recs = list_recipes(
                os_filter=_opt_str(args, "os", op),
                category=_opt_str(args, "category", op),
                risk_tier=_opt_str(args, "risk_tier", op),
            )
            return {"ok": True, "count": len(recs), "recipes": [r.to_dict() for r in recs]}
        if name == "list_presets":
            presets = list_presets(os_filter=_opt_str(args, "os", op))
            return {"ok": True, "count": len(presets), "presets": presets}
        if name == "list_capabilities":
            caps = list_capabilities(os_filter=_opt_str(args, "os", op))
            return {"ok": True, "count": len(caps), "capabilities": caps}

        # ANDROID
        if name == "audit_android_device":
            rec = audit_android_device(_req_str(args, "serial", op), adb=adb_prov, ledger=store, feeds=feeds)
            return _format_evidence(rec, detail)
        if name == "list_android_packages":
            serial = _req_str(args, "serial", op)
            scope = _opt_str(args, "scope", op, "all") or "all"
            pkgs = adb_prov.list_packages(serial, scope=scope, feeds=feeds)
            rec = store.save_evidence(
                make_evidence(
                    operation="list_android_packages",
                    subject={"kind": "android_device", "serial": serial},
                    normalized_result={"count": len(pkgs), "packages": [p.to_dict() for p in pkgs]},
                    provider="superphreak-adb",
                    claim_basis=ClaimBasis.OBSERVED,
                    coverage=CoverageStatus.COMPLETE,
                )
            )
            return _format_evidence(rec, detail)
        if name == "inspect_android_package":
            return {"ok": True, "result": adb_prov.inspect_package(_req_str(args, "serial", op), _req_str(args, "package_id", op))}
        if name == "read_android_setting":
            ns = _req_str(args, "namespace", op)
            key = _req_str(args, "key", op)
            val = adb_prov.read_setting(_req_str(args, "serial", op), ns, key)
            return {"ok": True, "namespace": ns, "key": key, "value": val}
        if name == "check_shizuku":
            return {"ok": True, "result": adb_prov.check_shizuku(_req_str(args, "serial", op))}
        if name == "android_debloat_batch":
            return android.debloat_batch(
                _req_str(args, "serial", op),
                tier=_opt_str(args, "tier", op, "recommended") or "recommended",
                oem=_opt_str(args, "oem", op),
                packages=_opt_str_list(args, "packages", op),
                mode=_opt_str(args, "mode", op, "uninstall_user0") or "uninstall_user0",
                declared_capabilities=_opt_str_list(args, "declared_capabilities", op),
                skip_blocked=_req_bool(args, "skip_blocked", False, op),
                dry_run=_req_bool(args, "dry_run", True, op),
            ).to_dict()
        if name == "android_freeze_app":
            return android.freeze_app(
                _req_str(args, "serial", op),
                _req_str(args, "package_id", op),
                mode=_opt_str(args, "mode", op, "suspend") or "suspend",
                declared_capabilities=_opt_str_list(args, "declared_capabilities", op),
            ).to_dict()
        if name == "android_unfreeze_app":
            return android.unfreeze_app(_req_str(args, "serial", op), _req_str(args, "package_id", op)).to_dict()
        if name == "android_scan_trackers":
            rec = android.scan_device_trackers(
                _req_str(args, "serial", op),
                limit=_req_int(args, "limit", 25, op, minimum=1),
                packages=_opt_str_list(args, "packages", op),
            )
            return _format_evidence(rec, detail)
        if name == "android_cage_app":
            return android.cage_app(
                _req_str(args, "serial", op),
                _req_str(args, "package_id", op),
                level=_opt_str(args, "level", op, "balanced") or "balanced",
                declared_capabilities=_opt_str_list(args, "declared_capabilities", op),
            ).to_dict()
        if name == "android_uncage_app":
            return android.uncage_app(_req_str(args, "serial", op), _req_str(args, "package_id", op)).to_dict()
        if name == "android_deep_clean_scan":
            return android.deep_clean_scan(_req_str(args, "serial", op)).to_dict()
        if name == "android_execute_clean":
            return android.execute_clean(
                _req_str(args, "serial", op),
                clean_corpses=_req_bool(args, "clean_corpses", True, op),
                clean_orphan_apks=_req_bool(args, "clean_orphan_apks", True, op),
                clean_thumbnails=_req_bool(args, "clean_thumbnails", True, op),
                trim_caches=_req_bool(args, "trim_caches", True, op),
                dry_run=_req_bool(args, "dry_run", True, op),
            ).to_dict()
        if name == "android_find_dormant_apps":
            return android.find_dormant_apps(
                _req_str(args, "serial", op), inactive_days=_req_int(args, "inactive_days", 90, op, minimum=1)
            ).to_dict()
        if name == "android_audit_battery_hogs":
            return android.audit_battery_hogs(_req_str(args, "serial", op)).to_dict()
        if name == "android_apply_ui_tweaks":
            serial = _req_str(args, "serial", op)
            rest = {k: v for k, v in args.items() if k != "serial"}
            tweak_kwargs = extract_ui_tweak_kwargs(rest, op)
            return android.apply_ui_tweaks(serial, **tweak_kwargs).to_dict()
        if name == "android_audit_notifications":
            return android.audit_notifications(_req_str(args, "serial", op)).to_dict()
        if name == "android_set_default_role":
            return android.set_default_role(
                _req_str(args, "serial", op), _req_str(args, "role", op), _req_str(args, "package_id", op)
            ).to_dict()
        if name == "android_audit_supply_chain":
            return android.audit_app_supply_chain(
                _req_str(args, "serial", op),
                limit=_req_int(args, "limit", 40, op, minimum=1),
                inspect_trusted_permissions=_req_bool(args, "inspect_trusted_permissions", False, op),
            ).to_dict()
        if name == "android_dump_ui_tree":
            return android.dump_ui_tree(_req_str(args, "serial", op)).to_dict()
        if name == "android_fix_glitch":
            return android.fix_common_glitch(
                _req_str(args, "serial", op),
                _req_str(args, "glitch_id", op),
                dry_run=_req_bool(args, "dry_run", True, op),
            ).to_dict()

        # iOS
        if name == "audit_ios_device":
            return _format_evidence(audit_ios_device(_req_str(args, "udid", op), ios=ios_prov, ledger=store), detail)
        if name == "read_ios_battery":
            return {"ok": True, "battery": ios_prov.read_battery(_req_str(args, "udid", op)).to_dict()}
        if name == "list_ios_profiles":
            profiles = ios_prov.list_profiles(_req_str(args, "udid", op))
            return {"ok": True, "count": len(profiles), "profiles": profiles}
        if name == "generate_ios_dns_profile":
            out_path = _opt_path(args, "output_path", op)
            kwargs = {
                "preset": _opt_str(args, "preset", op),
                "nextdns_id": _opt_str(args, "nextdns_id", op),
                "controld_id": _opt_str(args, "controld_id", op),
                "doh_url": _opt_str(args, "doh_url", op),
                "dot_hostname": _opt_str(args, "dot_hostname", op),
                "display_name": _opt_str(args, "display_name", op),
                "excluded_ssids": _opt_str_list(args, "excluded_ssids", op),
            }
            if out_path is not None:
                rec = write_dns_mobileconfig(out_path, **kwargs)
                store.save_evidence(rec)
                return rec.to_dict()
            xml_bytes, meta = build_dns_mobileconfig(**kwargs)
            return {"ok": True, "metadata": meta, "xml": xml_bytes.decode("utf-8")}
        if name == "ios_sniff_live_trackers":
            return ios_m.sniff_live_trackers(
                _req_str(args, "udid", op),
                duration_s=_req_int(args, "duration_s", 20, op, minimum=1),
                auto_install_dns_preset=_opt_str(args, "auto_install_dns_preset", op),
            ).to_dict()
        if name == "ios_forge_sovereignty_profile":
            out = _opt_path(args, "output_path", op)
            return ios_m.forge_and_install_profile(
                _opt_str(args, "udid", op),
                dns_preset=_opt_str(args, "dns_preset", op) if "dns_preset" in args else "mullvad-adblock",
                nextdns_id=_opt_str(args, "nextdns_id", op),
                controld_id=_opt_str(args, "controld_id", op),
                doh_url=_opt_str(args, "doh_url", op),
                dot_hostname=_opt_str(args, "dot_hostname", op),
                excluded_ssids=_opt_str_list(args, "excluded_ssids", op),
                block_diagnostics=_req_bool(args, "block_diagnostics", True, op),
                limit_ad_tracking=_req_bool(args, "limit_ad_tracking", True, op),
                lockscreen_hardening=_req_bool(args, "lockscreen_hardening", False, op),
                output_path=out,
                install_to_device=_req_bool(args, "install_to_device", False, op),
            ).to_dict()
        if name == "ios_audit_storage_and_crashes":
            return ios_m.audit_storage_and_crashes(
                _req_str(args, "udid", op),
                pull_crashes=_req_bool(args, "pull_crashes", True, op),
                clear_crashes=_req_bool(args, "clear_crashes", False, op),
            ).to_dict()
        if name == "ios_audit_backup_tcc":
            return ios_m.audit_backup_tcc_permissions(_req_path(args, "backup_dir", op)).to_dict()
        if name == "ios_backup_springboard":
            out = _opt_path(args, "output_path", op)
            return ios_m.backup_springboard_layout(_req_str(args, "udid", op), output_path=out).to_dict()
        if name == "ios_declutter_springboard":
            return ios_m.declutter_springboard_calm(
                _req_str(args, "udid", op),
                quarantine_bundles=_opt_str_list(args, "quarantine_bundles", op),
                folder_name=_opt_str(args, "folder_name", op, "Quarantine") or "Quarantine",
                dry_run=_req_bool(args, "dry_run", True, op),
            ).to_dict()
        if name == "ios_uninstall_batch":
            raw_bundles = args["bundle_ids"]
            if not isinstance(raw_bundles, list) or not all(isinstance(b, str) and b.strip() for b in raw_bundles):
                raise SuperPhreakError(
                    category=ErrorCategory.INVALID_REQUEST,
                    operation=op,
                    message="bundle_ids must be a list of non-empty strings.",
                )
            return ios_m.uninstall_apps_batch(
                _req_str(args, "udid", op),
                list(raw_bundles),
                declared_capabilities=_opt_str_list(args, "declared_capabilities", op),
                skip_blocked=_req_bool(args, "skip_blocked", False, op),
                dry_run=_req_bool(args, "dry_run", True, op),
            ).to_dict()

        # JAILBROKEN iOS (SSH)
        if name == "ios_jb_audit_device":
            return ios_jb.audit_jb_device(
                _req_str(args, "target", op),
                port=_opt_int(args, "port", op),
                identity_file=_opt_path(args, "identity_file", op),
            ).to_dict()
        if name == "ios_jb_list_tweaks":
            return ios_jb.list_tweaks(
                _req_str(args, "target", op),
                port=_opt_int(args, "port", op),
                identity_file=_opt_path(args, "identity_file", op),
            ).to_dict()
        if name == "ios_jb_toggle_tweak":
            return ios_jb.toggle_tweak(
                _req_str(args, "target", op),
                _req_str(args, "dylib_name", op),
                enabled=_req_bool_required(args, "enabled", op),
                respring=_req_bool(args, "respring", False, op),
                port=_opt_int(args, "port", op),
                identity_file=_opt_path(args, "identity_file", op),
            ).to_dict()
        if name == "ios_jb_crash_triage":
            return ios_jb.triage_crashing_tweaks(
                _req_str(args, "target", op),
                limit=_req_int(args, "limit", 25, op, minimum=1),
                port=_opt_int(args, "port", op),
                identity_file=_opt_path(args, "identity_file", op),
            ).to_dict()
        if name == "ios_jb_list_packages":
            rec = ios_jb.list_dpkg_packages(
                _req_str(args, "target", op),
                port=_opt_int(args, "port", op),
                identity_file=_opt_path(args, "identity_file", op),
            )
            return _format_evidence(rec, detail)
        if name == "ios_jb_remove_packages":
            return ios_jb.remove_dpkg_packages(
                _req_str(args, "target", op),
                args["packages"],
                declared_capabilities=_opt_str_list(args, "declared_capabilities", op),
                skip_blocked=_req_bool(args, "skip_blocked", False, op),
                dry_run=_req_bool(args, "dry_run", True, op),
                port=_opt_int(args, "port", op),
                identity_file=_opt_path(args, "identity_file", op),
            ).to_dict()
        if name == "ios_jb_upgrade_packages":
            return ios_jb.upgrade_dpkg_packages(
                _req_str(args, "target", op),
                dry_run=_req_bool(args, "dry_run", True, op),
                port=_opt_int(args, "port", op),
                identity_file=_opt_path(args, "identity_file", op),
            ).to_dict()
        if name == "ios_jb_audit_repos":
            return ios_jb.audit_apt_repos(
                _req_str(args, "target", op),
                port=_opt_int(args, "port", op),
                identity_file=_opt_path(args, "identity_file", op),
            ).to_dict()
        if name == "ios_jb_backup_setup":
            out = _opt_path(args, "output_path", op)
            return ios_jb.backup_tweak_setup(
                _req_str(args, "target", op),
                output_path=out,
                port=_opt_int(args, "port", op),
                identity_file=_opt_path(args, "identity_file", op),
            ).to_dict()
        if name == "ios_jb_list_daemons":
            rec = ios_jb.list_daemons(
                _req_str(args, "target", op),
                port=_opt_int(args, "port", op),
                identity_file=_opt_path(args, "identity_file", op),
            )
            return _format_evidence(rec, detail)
        if name == "ios_jb_toggle_daemon":
            return ios_jb.toggle_daemon(
                _req_str(args, "target", op),
                _req_str(args, "label", op),
                enabled=_req_bool_required(args, "enabled", op),
                declared_capabilities=_opt_str_list(args, "declared_capabilities", op),
                port=_opt_int(args, "port", op),
                identity_file=_opt_path(args, "identity_file", op),
            ).to_dict()
        if name == "ios_jb_deep_clean":
            return ios_jb.deep_clean_jb(
                _req_str(args, "target", op),
                include_apt=_req_bool(args, "include_apt", True, op),
                include_crashes=_req_bool(args, "include_crashes", True, op),
                include_app_caches=_req_bool(args, "include_app_caches", False, op),
                dry_run=_req_bool(args, "dry_run", True, op),
                port=_opt_int(args, "port", op),
                identity_file=_opt_path(args, "identity_file", op),
            ).to_dict()
        if name == "ios_jb_hosts_blocker":
            return ios_jb.manage_hosts_blocker(
                _req_str(args, "target", op),
                action=_opt_str(args, "action", op, "audit") or "audit",
                extra_domains=args.get("extra_domains"),
                port=_opt_int(args, "port", op),
                identity_file=_opt_path(args, "identity_file", op),
            ).to_dict()
        if name == "ios_jb_choicy":
            return ios_jb.audit_or_toggle_choicy(
                _req_str(args, "target", op),
                disable_injection_for=_opt_str(args, "disable_injection_for", op),
                enable_injection_for=_opt_str(args, "enable_injection_for", op),
                port=_opt_int(args, "port", op),
                identity_file=_opt_path(args, "identity_file", op),
            ).to_dict()
        if name == "ios_jb_power_action":
            return ios_jb.power_action(
                _req_str(args, "target", op),
                _req_str(args, "action", op),
                port=_opt_int(args, "port", op),
                identity_file=_opt_path(args, "identity_file", op),
            ).to_dict()

        # ARTIFACTS
        if name == "inspect_apk_static":
            return _format_evidence(store.save_evidence(inspect_apk_static(_req_path(args, "path", op), feeds=feeds)), detail)
        if name == "audit_ios_privacy_report":
            return _format_evidence(store.save_evidence(audit_ios_privacy_report(_req_path(args, "path", op), feeds=feeds)), detail)
        if name == "inspect_pcap_trackers":
            return _format_evidence(store.save_evidence(inspect_pcap_trackers(_req_path(args, "path", op), feeds=feeds)), detail)
        if name == "inspect_ios_ips":
            return store.save_evidence(inspect_ios_ips(_req_path(args, "path", op))).to_dict()
        if name == "inspect_ios_backup":
            return _format_evidence(store.save_evidence(inspect_ios_backup(_req_path(args, "path", op))), detail)
        if name == "inspect_mobileconfig":
            return store.save_evidence(inspect_mobileconfig(_req_path(args, "path", op))).to_dict()

        # SOVEREIGNTY
        if name == "plan_remediation":
            manifest = _resolve_manifest(args)
            return plan_remediation(
                manifest,
                device_id=_opt_str(args, "device_id", op),
                adb=adb_prov if manifest.os == DeviceOS.ANDROID else None,
                ios=ios_prov if manifest.os == DeviceOS.IOS else None,
                ledger=store,
            ).to_dict()
        if name == "apply_remediation":
            manifest = _resolve_manifest(args)
            return apply_remediation(
                manifest,
                device_id=_req_str(args, "device_id", op),
                adb=adb_prov if manifest.os == DeviceOS.ANDROID else None,
                ios=ios_prov if manifest.os == DeviceOS.IOS else None,
                ledger=store,
                skip_blocked=_req_bool(args, "skip_blocked", False, op),
            ).to_dict()
        if name == "undo_transaction":
            return undo_transaction(_req_str(args, "tx_id", op), adb=adb_prov, ios=ios_prov, ssh_ios=ssh_prov, ledger=store).to_dict()
        if name == "check_ota_drift":
            manifest = _resolve_manifest(args)
            return check_ota_drift(
                manifest,
                device_id=_req_str(args, "device_id", op),
                adb=adb_prov if manifest.os == DeviceOS.ANDROID else None,
                ios=ios_prov if manifest.os == DeviceOS.IOS else None,
                ledger=store,
            ).to_dict()
        if name == "prepare_handoff":
            art = _opt_path(args, "artifact_path", op)
            return prepare_handoff(_req_str(args, "target_tool", op), artifact_path=art, ledger=store).to_dict()

        # TOOLS
        if name == "tools_status":
            return tools.tools_status().to_dict()
        if name == "tools_install_host":
            return tools.install_host_tool(_req_str(args, "tool", op)).to_dict()
        if name == "tools_bootstrap_android_kit":
            return tools.bootstrap_android_foss_kit(
                _req_str(args, "serial", op),
                apps=_opt_str_list(args, "apps", op),
                start_shizuku=_req_bool(args, "start_shizuku", True, op),
                adb=adb_prov,
            ).to_dict()
        if name == "tools_export_obtainium":
            out = _opt_path(args, "output_path", op)
            return tools.build_obtainium_import(apps=_opt_str_list(args, "apps", op), output_path=out).to_dict()
        if name == "tools_run_mvt":
            bkp = _opt_path(args, "backup_dir", op)
            odir = _opt_path(args, "output_dir", op)
            return tools.run_mvt_scan(
                os_kind=_req_str(args, "os", op),
                serial=_opt_str(args, "serial", op),
                target_path=bkp,
                output_dir=odir,
            ).to_dict()
        if name == "tools_run_rea":
            return tools.run_rea_apk_analysis(_req_path(args, "apk_path", op)).to_dict()

        # LEDGER
        if name == "list_evidence":
            rows = store.list_evidence(
                limit=_req_int(args, "limit", 25, op, minimum=1),
                operation=_opt_str(args, "operation", op),
            )
            return {"ok": True, "count": len(rows), "evidence": rows}
        if name == "inspect_evidence_view":
            return store.inspect_view(
                _req_str(args, "evidence_id", op),
                collection=_opt_str(args, "collection", op),
                offset=_req_int(args, "offset", 0, op, minimum=0),
                limit=_req_int(args, "limit", 25, op, minimum=1),
                query=_opt_str(args, "query", op),
            )
        if name == "list_transactions":
            rows = store.list_transactions(limit=_req_int(args, "limit", 25, op, minimum=1))
            return {"ok": True, "count": len(rows), "transactions": rows}

        raise SuperPhreakError(
            category=ErrorCategory.INVALID_REQUEST,
            operation="mcp.call_tool",
            message=f"Unknown SuperPhreak tool '{name}'.",
        )
    except SuperPhreakError as exc:
        return exc.to_dict()
    except KeyError as exc:
        return SuperPhreakError(
            category=ErrorCategory.INVALID_REQUEST,
            operation=op,
            message=f"Missing required argument: {exc}",
        ).to_dict()
    except (TypeError, ValueError) as exc:
        return SuperPhreakError(
            category=ErrorCategory.INVALID_REQUEST,
            operation=op,
            message=f"Invalid argument value: {exc}",
        ).to_dict()
    except OSError as exc:
        return SuperPhreakError(
            category=ErrorCategory.INVALID_REQUEST,
            operation=op,
            message=f"Filesystem path error: {exc}",
        ).to_dict()
