"""One-shot CLI adapter (`superphreak` / `phreak`) exposing every Android, iOS, Tools, and Tier-0 engine."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from superphreak import __license__, __version__
from superphreak.application.audit import (
    audit_android_device,
    audit_ios_device,
    list_connected_devices,
)
from superphreak.application.doctor import run_doctor
from superphreak.application.drift import check_ota_drift
from superphreak.application.handoff import prepare_handoff
from superphreak.application.remediate import apply_remediation, plan_remediation, undo_transaction
from superphreak.application.setup import SUPPORTED_CLIENTS, run_setup
from superphreak.deck.server import serve_deck
from superphreak.domain.brick_guard import list_capabilities
from superphreak.domain.errors import ErrorCategory, SuperPhreakError
from superphreak.domain.models import DeviceOS
from superphreak.domain.profiles import (
    DeviceManifest,
    get_preset_manifest,
    list_presets,
    load_manifest,
    render_manifest_toml,
)
from superphreak.domain.recipes import list_recipes
from superphreak.engines.android_muscle import (
    ANDROID_ROLE_MAP,
    COMMON_ANDROID_GLITCHES,
    STATUS_BAR_ICONS,
    AndroidMuscle,
)
from superphreak.engines.ios_jb_muscle import IosJailbreakMuscle
from superphreak.engines.ios_muscle import IosMuscle
from superphreak.engines.tools_manager import ANDROID_FOSS_KIT, HOST_TOOL_SPECS, ToolsManager
from superphreak.ledger.store import EvidenceLedger
from superphreak.parsers.apk_static import inspect_apk_static
from superphreak.parsers.feeds import KNOWN_COMMUNITY_FEEDS, default_feed_registry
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


def _emit(payload: Any, *, as_json: bool) -> None:
    if as_json:
        sys.stdout.write(json.dumps(payload, indent=2, ensure_ascii=False, default=str) + "\n")
        return
    if isinstance(payload, dict):
        if "evidence_id" in payload:
            sys.stdout.write(
                f"[{payload.get('operation')}] evidence={payload['evidence_id']} "
                f"coverage={payload.get('coverage')} mutates={payload.get('mutates_target')}\n"
            )
            sys.stdout.write(
                json.dumps(payload.get("normalized_result", {}), indent=2, ensure_ascii=False, default=str) + "\n"
            )
            return
        if "parent_evidence_id" in payload:
            sys.stdout.write(
                f"[{payload.get('operation')}] parent={payload['parent_evidence_id']} detail=summary\n"
            )
            sys.stdout.write(
                json.dumps(payload.get("summary_result", payload), indent=2, ensure_ascii=False, default=str) + "\n"
            )
            return
    sys.stdout.write(json.dumps(payload, indent=2, ensure_ascii=False, default=str) + "\n")


def _parse_on_off(val: str | None) -> bool | None:
    if val is None:
        return None
    return val.lower() == "on"


def _load_manifest_from_args(args: argparse.Namespace) -> DeviceManifest:
    if getattr(args, "manifest", None):
        base = load_manifest(Path(args.manifest))
    elif getattr(args, "preset", None):
        base = get_preset_manifest(args.preset)
        if not base:
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="cli.manifest",
                message=f"Unknown preset '{args.preset}'. Run `superphreak presets` to list options.",
            )
    else:
        raise SuperPhreakError(
            category=ErrorCategory.INVALID_REQUEST,
            operation="cli.manifest",
            message="Provide --preset <name> or --manifest <file.toml|json>.",
        )

    caps = getattr(args, "capability", None)
    extra_disable = getattr(args, "disable_package", None) or []
    if not caps and not extra_disable:
        return base
    return DeviceManifest(
        name=base.name,
        os=base.os,
        schema_version=base.schema_version,
        description=base.description,
        declared_capabilities=list(caps) if caps else list(base.declared_capabilities),
        protected_packages=list(base.protected_packages),
        recipes=list(base.recipes),
        disable_packages=list(base.disable_packages) + list(extra_disable),
        uninstall_user0_packages=list(base.uninstall_user0_packages),
        settings=dict(base.settings),
        appops_ignore=dict(base.appops_ignore),
        ios_profiles=list(base.ios_profiles),
        baseline_packages=list(base.baseline_packages),
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="superphreak",
        description="SuperPhreak — Android & iOS phone sovereignty engine: debloat, tracker hunter & spyware cage, real cleaner, UI switchboard, upstream tool orchestrator, MCP & Control Deck.",
    )
    parser.add_argument("--version", action="version", version=f"superphreak {__version__} ({__license__})")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit canonical JSON output.")
    parser.add_argument("--state-dir", type=Path, default=None, help="Override local ledger/state directory.")

    sub = parser.add_subparsers(dest="command", required=True)

    # Core
    sub.add_parser("doctor", help="Check host readiness for ADB, pymobiledevice3, MVT, REA, scrcpy, feeds, and ledger.")
    p_setup = sub.add_parser("setup", help="Preview (--dry-run default) or install MCP + bundled skill into an agent harness.")
    p_setup.add_argument("--client", required=True, choices=list(SUPPORTED_CLIENTS))
    p_setup.add_argument("--yes", action="store_true", help="Apply configuration changes (backs up existing config first).")
    p_setup.add_argument("--command", dest="launch_command", default="superphreak", help="Executable name for MCP server launch.")
    p_setup.add_argument("--tool-families", default=None)
    p_setup.add_argument("--schema-profile", default="compact", choices=["compact", "full"])

    p_mcp = sub.add_parser("mcp", help="Run the SuperPhreak MCP server over stdio.")
    p_mcp.add_argument("--tool-families", default=None)
    p_mcp.add_argument("--schema-profile", default="compact", choices=["compact", "full"])

    sub.add_parser("devices", help="Discover attached Android (ADB) and iOS (pymobiledevice3) phones.")

    p_rec = sub.add_parser("recipes", help="List built-in paired apply/revert sovereignty recipes.")
    p_rec.add_argument("--os", choices=["android", "ios"], default=None)
    p_rec.add_argument("--category", default=None)

    p_pre = sub.add_parser("presets", help="List or export built-in declarative TOML phone manifests.")
    p_pre.add_argument("--os", choices=["android", "ios"], default=None)
    p_pre.add_argument("--export", dest="export_name", default=None)
    p_pre.add_argument("--output", type=Path, default=None)

    p_cap = sub.add_parser("capabilities", help="List Brick-Guard user capability dependency flags.")
    p_cap.add_argument("--os", choices=["android", "ios", "ios_jb"], default=None)

    # ---- ANDROID LIVE EXECUTION SUBCOMMANDS ----
    p_and = sub.add_parser("android", help="Live Android sovereignty actions (debloat, cage, clean, UI switchboard, FOSS kit).")
    asub = p_and.add_subparsers(dest="android_cmd", required=True)

    p_ad = asub.add_parser("debloat", help="Dry-run or execute multi-OEM Brick-Guard-protected batch debloat.")
    p_ad.add_argument("serial")
    p_ad.add_argument("--tier", choices=["recommended", "advanced"], default="recommended")
    p_ad.add_argument("--oem", default=None)
    p_ad.add_argument("--package", action="append", dest="packages", default=None)
    p_ad.add_argument("--mode", choices=["uninstall_user0", "disable"], default="uninstall_user0")
    p_ad.add_argument("--capability", action="append", default=[])
    p_ad.add_argument("--skip-blocked", action="store_true")
    p_ad.add_argument("--execute", action="store_true", help="Actually execute (default is dry-run).")

    p_afr = asub.add_parser("freeze", help="Freeze an app via `pm suspend` or `pm disable-user`.")
    p_afr.add_argument("serial")
    p_afr.add_argument("package_id")
    p_afr.add_argument("--mode", choices=["suspend", "disable"], default="suspend")
    p_afr.add_argument("--capability", action="append", default=[])

    p_auf = asub.add_parser("unfreeze", help="Unfreeze a suspended/disabled app.")
    p_auf.add_argument("serial")
    p_auf.add_argument("package_id")

    p_ast = asub.add_parser("scan-trackers", help="Pull installed APKs and rank worst embedded tracker SDKs & permissions.")
    p_ast.add_argument("serial")
    p_ast.add_argument("--limit", type=int, default=25)
    p_ast.add_argument("--complete", action="store_true")

    p_acg = asub.add_parser("cage", help="Apply 5-layer Spyware Cage (NetPolicy bg-block, Standby restricted, Doze strip, AppOps, Undo).")
    p_acg.add_argument("serial")
    p_acg.add_argument("package_id")
    p_acg.add_argument("--level", choices=["balanced", "strict"], default="balanced")
    p_acg.add_argument("--capability", action="append", default=[])

    p_auc = asub.add_parser("uncage", help="Remove Spyware Cage containment from an app.")
    p_auc.add_argument("serial")
    p_auc.add_argument("package_id")

    p_acl = asub.add_parser("clean", help="SD Maid SE-style deep scan & safe allowlisted cleanup (corpses, orphan APKs, thumbnails, cache trim).")
    p_acl.add_argument("serial")
    p_acl.add_argument("--execute", action="store_true", help="Execute deletions & cache trim (default is dry-run scan).")
    p_acl.add_argument("--no-corpses", action="store_true")
    p_acl.add_argument("--no-orphan-apks", action="store_true")
    p_acl.add_argument("--no-thumbnails", action="store_true")
    p_acl.add_argument("--no-trim-caches", action="store_true")

    p_ado = asub.add_parser("dormant", help="Find third-party apps untouched for N+ days via dumpsys usagestats.")
    p_ado.add_argument("serial")
    p_ado.add_argument("--days", type=int, default=90)

    p_abt = asub.add_parser("battery", help="Audit Doze exemptions and top wakelock hogs.")
    p_abt.add_argument("serial")

    p_aui = asub.add_parser("ui", help="Android UI/UX switchboard (animations, DPI, Hz, dark mode, grayscale, status-bar icons, nav bar, Private DNS).")
    p_aui.add_argument("serial")
    p_aui.add_argument("--animation-scale", type=float, default=None)
    p_aui.add_argument("--density", default=None)
    p_aui.add_argument("--font-scale", type=float, default=None)
    p_aui.add_argument("--refresh-rate", type=int, choices=[60, 90, 120, 144], default=None)
    p_aui.add_argument("--dark-mode", choices=["yes", "no", "auto"], default=None)
    p_aui.add_argument("--grayscale", choices=["on", "off"], default=None)
    p_aui.add_argument("--night-light", choices=["on", "off"], default=None)
    p_aui.add_argument("--timeout", type=int, default=None)
    p_aui.add_argument("--haptics", choices=["on", "off"], default=None)
    p_aui.add_argument("--touch-sounds", choices=["on", "off"], default=None)
    p_aui.add_argument("--clock-seconds", choices=["on", "off"], default=None)
    p_aui.add_argument("--battery-percent", choices=["on", "off"], default=None)
    p_aui.add_argument("--hide-icon", action="append", choices=list(STATUS_BAR_ICONS), default=None)
    p_aui.add_argument("--nav", choices=["gestural", "threebutton"], default=None)
    p_aui.add_argument("--lockscreen-private", choices=["on", "off"], default=None)
    p_aui.add_argument("--private-dns", default=None)

    p_ano = asub.add_parser("notifications", help="Identify noisiest notification-flooding apps.")
    p_ano.add_argument("serial")

    p_arl = asub.add_parser("role", help="Set default Android browser, home, sms, dialer, or assistant.")
    p_arl.add_argument("serial")
    p_arl.add_argument("role", choices=sorted(ANDROID_ROLE_MAP))
    p_arl.add_argument("package_id")

    p_asc = asub.add_parser("supply-chain", help="Audit sideloaded apps and high-risk granted permissions.")
    p_asc.add_argument("serial")
    p_asc.add_argument("--limit", type=int, default=40)

    p_aut = asub.add_parser("ui-tree", help="Dump live UI hierarchy via uiautomator.")
    p_aut.add_argument("serial")

    p_abk = asub.add_parser("bootstrap-kit", help="Download official GitHub APKs (Shizuku, Canta, SD Maid SE, RethinkDNS, Obtainium), install via ADB, and start Shizuku.")
    p_abk.add_argument("serial")
    p_abk.add_argument("--app", action="append", choices=sorted(ANDROID_FOSS_KIT), dest="apps", default=None)
    p_abk.add_argument("--no-start-shizuku", action="store_true")

    p_agl = asub.add_parser("fix-glitch", help="One-click safe recovery for everyday Android glitches (stuck downloads, Play Store pending, notification storm, DNS rescue, media rescan).")
    p_agl.add_argument("serial")
    p_agl.add_argument("glitch_id", choices=sorted(COMMON_ANDROID_GLITCHES))
    p_agl.add_argument("--execute", action="store_true", help="Execute fix (default is dry-run preview).")

    # ---- iOS LIVE EXECUTION SUBCOMMANDS ----
    p_ios = sub.add_parser("ios", help="Live non-jailbreak iOS sovereignty actions (pcap sniff, multi-payload profiles, storage/crash, SpringBoard, TCC).")
    isub = p_ios.add_subparsers(dest="ios_cmd", required=True)

    p_isn = isub.add_parser("sniff", help="Live com.apple.pcapd + Apple PKTAP per-process tracker sniff (optional auto-DNS install).")
    p_isn.add_argument("udid")
    p_isn.add_argument("--duration", type=int, default=20)
    p_isn.add_argument("--auto-dns", choices=sorted(DNS_PRESETS.keys()), default=None)

    p_ipr = isub.add_parser("profile", help="Forge multi-payload iOS sovereignty .mobileconfig (DNS + restrictions) and optionally USB-install.")
    p_ipr.add_argument("--udid", default=None)
    p_ipr.add_argument("--install", action="store_true")
    p_ipr.add_argument("--dns-preset", choices=sorted(DNS_PRESETS.keys()), default="mullvad-adblock")
    p_ipr.add_argument("--nextdns", default=None)
    p_ipr.add_argument("--controld", default=None)
    p_ipr.add_argument("--doh", default=None)
    p_ipr.add_argument("--dot", default=None)
    p_ipr.add_argument("--exclude-ssid", action="append", default=[])
    p_ipr.add_argument("--lockscreen-hardening", action="store_true")
    p_ipr.add_argument("--output", type=Path, default=None)

    p_ist = isub.add_parser("storage", help="Rank iPhone apps by Dynamic cache MB + Static MB, inspect AFC media, and pull/optionally clear crashes.")
    p_ist.add_argument("udid")
    p_ist.add_argument("--no-crashes", action="store_true")
    p_ist.add_argument("--clear-crashes", action="store_true")

    p_itc = isub.add_parser("tcc-backup", help="Read Apple's Library/TCC/TCC.db from a local unencrypted iOS backup.")
    p_itc.add_argument("backup_dir", type=Path)

    p_isb = isub.add_parser("springboard-backup", help="Snapshot iPhone Home Screen icon & folder layout to JSON.")
    p_isb.add_argument("udid")
    p_isb.add_argument("--output", type=Path, default=None)

    p_isc = isub.add_parser("springboard-calm", help="Move distracting apps off Home Screen pages into a Quarantine folder (auto-backs up original first).")
    p_isc.add_argument("udid")
    p_isc.add_argument("--folder", default="Quarantine")
    p_isc.add_argument("--bundle", action="append", dest="bundles", default=None)
    p_isc.add_argument("--execute", action="store_true")

    p_iun = isub.add_parser("uninstall", help="Brick-Guard-checked batch iOS user app uninstall.")
    p_iun.add_argument("udid")
    p_iun.add_argument("bundle_ids", nargs="+")
    p_iun.add_argument("--capability", action="append", default=[])
    p_iun.add_argument("--skip-blocked", action="store_true")
    p_iun.add_argument("--execute", action="store_true")

    # ---- JAILBROKEN iOS LIVE EXECUTION SUBCOMMANDS (SSH — ROOTLESS & ROOTFUL) ----
    def _add_ssh_opts(p: argparse.ArgumentParser) -> None:
        p.add_argument("target", help="SSH target e.g. mobile@192.168.1.42 or root@127.0.0.1:2222")
        p.add_argument("--port", type=int, default=None)
        p.add_argument("--key", dest="identity_file", type=Path, default=None)

    p_jb = sub.add_parser("ios-jb", help="Already-jailbroken iOS management over SSH (rootless /var/jb & rootful /).")
    jbsub = p_jb.add_subparsers(dest="jb_cmd", required=True)

    _add_ssh_opts(jbsub.add_parser("audit", help="Auto-detect rootless/rootful topology, tweaks, dpkg, APT repos, disk & hosts."))
    _add_ssh_opts(jbsub.add_parser("tweaks", help="List installed .dylib tweaks, enabled state, and Filter.Bundles scope."))

    p_jtw = jbsub.add_parser("tweak-toggle", help="Reversibly disable or enable a tweak (.dylib <-> .dylib.disabled) with Undo.")
    _add_ssh_opts(p_jtw)
    p_jtw.add_argument("dylib_name")
    tg = p_jtw.add_mutually_exclusive_group(required=True)
    tg.add_argument("--enable", action="store_true")
    tg.add_argument("--disable", action="store_true")
    p_jtw.add_argument("--respring", action="store_true")

    p_jct = jbsub.add_parser("crash-triage", help="Correlate on-device .ips crash logs to rank suspect crashing tweaks.")
    _add_ssh_opts(p_jct)
    p_jct.add_argument("--limit", type=int, default=25)

    p_jpk = jbsub.add_parser("packages", help="List installed dpkg packages with Brick-Guard bootstrap tags.")
    _add_ssh_opts(p_jpk)
    p_jpk.add_argument("--complete", action="store_true")

    p_jrm = jbsub.add_parser("pkg-remove", help="Brick-Guard-protected dpkg/APT package removal with Undo.")
    _add_ssh_opts(p_jrm)
    p_jrm.add_argument("packages", nargs="+")
    p_jrm.add_argument("--capability", action="append", default=[])
    p_jrm.add_argument("--skip-blocked", action="store_true")
    p_jrm.add_argument("--execute", action="store_true")

    p_jup = jbsub.add_parser("pkg-upgrade", help="Preview (`apt-get -s`) or execute jailbreak APT upgrades.")
    _add_ssh_opts(p_jup)
    p_jup.add_argument("--execute", action="store_true")

    _add_ssh_opts(jbsub.add_parser("repos", help="Audit configured APT repositories for insecure http:// URIs and duplicates."))

    p_jbk = jbsub.add_parser("backup-setup", help="Export portable JSON backup of repos, dpkg packages, and tweaks.")
    _add_ssh_opts(p_jbk)
    p_jbk.add_argument("--output", type=Path, default=None)

    p_jdm = jbsub.add_parser("daemons", help="List LaunchDaemons classified by Brick Guard.")
    _add_ssh_opts(p_jdm)
    p_jdm.add_argument("--complete", action="store_true")

    p_jdt = jbsub.add_parser("daemon-toggle", help="Reversibly disable/enable a safe telemetry LaunchDaemon via launchctl.")
    _add_ssh_opts(p_jdt)
    p_jdt.add_argument("label")
    dg = p_jdt.add_mutually_exclusive_group(required=True)
    dg.add_argument("--enable", action="store_true")
    dg.add_argument("--disable", action="store_true")
    p_jdt.add_argument("--capability", action="append", default=[])

    p_jcl = jbsub.add_parser("clean", help="Honest iCleaner-class allowlisted cleanup (APT .debs, .ips crashes, opt-in app Caches).")
    _add_ssh_opts(p_jcl)
    p_jcl.add_argument("--no-apt", action="store_true")
    p_jcl.add_argument("--no-crashes", action="store_true")
    p_jcl.add_argument("--include-app-caches", action="store_true")
    p_jcl.add_argument("--execute", action="store_true")

    p_jho = jbsub.add_parser("hosts", help="Audit, apply, or restore delimited SuperPhreak tracker blocklist in hosts.")
    _add_ssh_opts(p_jho)
    p_jho.add_argument("--action", choices=["audit", "apply", "restore"], default="audit")
    p_jho.add_argument("--domain", action="append", dest="extra_domains", default=None)

    p_jch = jbsub.add_parser("choicy", help="Audit Choicy tweak-injection rules or disable/enable injection for a bundle ID.")
    _add_ssh_opts(p_jch)
    p_jch.add_argument("--disable-injection-for", default=None)
    p_jch.add_argument("--enable-injection-for", default=None)

    p_jpw = jbsub.add_parser("power", help="Explicit jailbreak maintenance action (respring, uicache, userspace-reboot).")
    _add_ssh_opts(p_jpw)
    p_jpw.add_argument("power_action", choices=["respring", "uicache", "userspace-reboot"])

    p_jtn = jbsub.add_parser("tunnel", help="Launch local USB-to-SSH port forward (pymobiledevice3 usbmux forward / iproxy).")
    p_jtn.add_argument("udid")
    p_jtn.add_argument("--local-port", type=int, default=2222)
    p_jtn.add_argument("--remote-port", type=int, default=22)

    # ---- UPSTREAM TOOLS & INTEGRATIONS ----
    p_tools = sub.add_parser("tools", help="Install & execute upstream engines (adb, scrcpy, pymobiledevice3, Amnesty MVT, REA, Obtainium).")
    tsub = p_tools.add_subparsers(dest="tools_cmd", required=True)
    tsub.add_parser("status", help="Show status of all host engines and cached FOSS APKs.")
    p_tins = tsub.add_parser("install", help="Explicitly download/install an official host engine.")
    p_tins.add_argument("tool", choices=sorted(HOST_TOOL_SPECS))
    p_tobt = tsub.add_parser("obtainium", help="Export Obtainium JSON config for the Android FOSS sovereignty kit.")
    p_tobt.add_argument("--output", type=Path, default=None)
    p_tmvt = tsub.add_parser("mvt", help="Directly execute Amnesty MVT spyware IOC scan.")
    p_tmvt.add_argument("os", choices=["android", "ios"])
    p_tmvt.add_argument("--serial", default=None)
    p_tmvt.add_argument("--backup-dir", type=Path, default=None)
    p_tmvt.add_argument("--output-dir", type=Path, default=None)
    p_trea = tsub.add_parser("rea", help="Directly execute REA APK signature + JADX analysis on an APK.")
    p_trea.add_argument("apk_path", type=Path)
    p_tscr = tsub.add_parser("scrcpy", help="Launch live scrcpy mirror window for an Android device.")
    p_tscr.add_argument("serial")
    p_tscr.add_argument("--turn-screen-off", action="store_true")

    # Existing core/artifact/sovereignty/ledger/deck commands (100% preserved)
    p_aud = sub.add_parser("audit", help="Audit an attached Android or iOS handset (read-only).")
    p_aud.add_argument("os", choices=["android", "ios"])
    p_aud.add_argument("device_id")
    p_aud.add_argument("--complete", action="store_true")

    p_apk = sub.add_parser("apk", help="Static pure-Python APK audit (AXML, DEX trackers, permissions, signing).")
    p_apk.add_argument("path", type=Path)
    p_apk.add_argument("--complete", action="store_true")

    p_iosr = sub.add_parser("ios-report", help="Audit Apple App_Privacy_Report_*.ndjson for trackers and TCC sensor access.")
    p_iosr.add_argument("path", type=Path)
    p_iosr.add_argument("--complete", action="store_true")

    p_pcap = sub.add_parser("pcap", help="Extract DNS & TLS-SNI tracker observations (+ Apple PKTAP iOS process names) from .pcap/.pcapng.")
    p_pcap.add_argument("path", type=Path)
    p_pcap.add_argument("--complete", action="store_true")

    p_ips = sub.add_parser("ips", help="Parse an Apple .ips crash log.")
    p_ips.add_argument("path", type=Path)

    p_bkp = sub.add_parser("ios-backup", help="Inspect a local unencrypted iOS backup directory.")
    p_bkp.add_argument("path", type=Path)
    p_bkp.add_argument("--complete", action="store_true")

    p_dns = sub.add_parser("dns-profile", help="Generate an inspectable Apple .mobileconfig Encrypted DNS profile.")
    p_dns.add_argument("--preset", choices=sorted(DNS_PRESETS.keys()), default=None)
    p_dns.add_argument("--nextdns", dest="nextdns_id", default=None)
    p_dns.add_argument("--controld", dest="controld_id", default=None)
    p_dns.add_argument("--doh", dest="doh_url", default=None)
    p_dns.add_argument("--dot", dest="dot_hostname", default=None)
    p_dns.add_argument("--exclude-ssid", action="append", default=[])
    p_dns.add_argument("--output", type=Path, default=None)

    p_mc = sub.add_parser("inspect-profile", help="Inspect an Apple .mobileconfig profile for Root CA, MDM, or proxy payloads.")
    p_mc.add_argument("path", type=Path)

    p_plan = sub.add_parser("plan", help="Dry-run a preset or manifest through Brick Guard.")
    p_plan.add_argument("--preset", default=None)
    p_plan.add_argument("--manifest", default=None)
    p_plan.add_argument("--device", default=None)
    p_plan.add_argument("--capability", action="append", default=[])
    p_plan.add_argument("--disable-package", action="append", default=[])

    p_app = sub.add_parser("apply", help="Write standalone undo scripts first, then apply Brick-Guard-approved changes.")
    p_app.add_argument("--preset", default=None)
    p_app.add_argument("--manifest", default=None)
    p_app.add_argument("--device", required=True)
    p_app.add_argument("--capability", action="append", default=[])
    p_app.add_argument("--disable-package", action="append", default=[])
    p_app.add_argument("--skip-blocked", action="store_true")

    p_undo = sub.add_parser("undo", help="Roll back a previously applied SuperPhreak transaction.")
    p_undo.add_argument("tx_id")

    p_diff = sub.add_parser("diff", help="Check live device against a declarative manifest for OTA drift.")
    p_diff.add_argument("--preset", default=None)
    p_diff.add_argument("--manifest", default=None)
    p_diff.add_argument("--device", required=True)

    p_feeds = sub.add_parser("feeds", help="Inspect, import, or explicitly sync pluggable community feeds (UAD-NG, Exodus, DNS lists).")
    fsub = p_feeds.add_subparsers(dest="feeds_cmd", required=True)
    fsub.add_parser("list")
    p_fimp = fsub.add_parser("import")
    p_fimp.add_argument("--name", required=True)
    p_fimp.add_argument("--kind", required=True, choices=["uad_json", "exodus_json", "domain_list"])
    p_fimp.add_argument("--file", required=True, type=Path)
    p_fimp.add_argument("--license", dest="upstream_license", default="user-supplied")
    p_fsync = fsub.add_parser("sync")
    p_fsync.add_argument("name", choices=sorted(KNOWN_COMMUNITY_FEEDS.keys()))

    p_ev = sub.add_parser("evidence", help="List or page retained Evidence records from the SQLite ledger.")
    esub = p_ev.add_subparsers(dest="ev_cmd", required=True)
    p_evl = esub.add_parser("list")
    p_evl.add_argument("--limit", type=int, default=25)
    p_evl.add_argument("--operation", default=None)
    p_evv = esub.add_parser("view")
    p_evv.add_argument("evidence_id")
    p_evv.add_argument("--collection", default=None)
    p_evv.add_argument("--offset", type=int, default=0)
    p_evv.add_argument("--limit", type=int, default=25)
    p_evv.add_argument("--query", default=None)

    p_tx = sub.add_parser("transactions", help="List mutation transactions and standalone Undo script paths.")
    p_tx.add_argument("--limit", type=int, default=25)

    p_ho = sub.add_parser("handoff", help="Generate structured handoff record for REA, MVT, or Shizuku.")
    p_ho.add_argument("target_tool", choices=["rea", "mvt", "shizuku"])
    p_ho.add_argument("--artifact", type=Path, default=None)

    p_deck = sub.add_parser("deck", help="Launch the zero-cloud 127.0.0.1 interactive Control Deck UI.")
    p_deck.add_argument("--port", type=int, default=8765)
    p_deck.add_argument("--no-browser", action="store_true")

    return parser


def _collect_value_taking_flags(parser: argparse.ArgumentParser) -> set[str]:
    """Derive every value-taking CLI option directly from the live parser tree so it can never drift."""
    flags: set[str] = set()
    stack: list[argparse.ArgumentParser] = [parser]
    while stack:
        cur = stack.pop()
        for act in cur._actions:
            if isinstance(act, argparse._SubParsersAction):
                stack.extend(act.choices.values())
                continue
            if act.option_strings and act.nargs != 0:
                for opt in act.option_strings:
                    if opt not in {"--json", "--state-dir"}:
                        flags.add(opt)
    return flags


def _normalize_global_flags(
    raw_argv: list[str] | None,
    *,
    parser: argparse.ArgumentParser | None = None,
) -> list[str] | None:
    """Allow `--json` and `--state-dir <path>` anywhere on the command line (before OR after subcommands)."""
    if raw_argv is None:
        raw_argv = sys.argv[1:]
    value_flags = _collect_value_taking_flags(parser or build_parser())
    front: list[str] = []
    rest: list[str] = []
    i = 0
    while i < len(raw_argv):
        tok = raw_argv[i]
        if tok == "--":
            rest.extend(raw_argv[i:])
            break
        if tok in value_flags and i + 1 < len(raw_argv):
            rest.extend([tok, raw_argv[i + 1]])
            i += 2
        elif tok == "--json":
            front.append(tok)
            i += 1
        elif tok == "--state-dir":
            if i + 1 < len(raw_argv):
                front.extend([tok, raw_argv[i + 1]])
                i += 2
            else:
                rest.append(tok)
                i += 1
        elif tok.startswith("--state-dir="):
            front.append(tok)
            i += 1
        else:
            rest.append(tok)
            i += 1
    return front + rest


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(_normalize_global_flags(argv, parser=parser))
    ledger = EvidenceLedger(args.state_dir)
    feeds = default_feed_registry(ledger.feeds_dir)
    adb = AdbProvider()
    ios = IosProvider()
    ssh_ios = SshIosProvider()
    android_m = AndroidMuscle(adb=adb, ledger=ledger, feeds=feeds)
    ios_m = IosMuscle(ios=ios, ledger=ledger, feeds=feeds)
    ios_jb = IosJailbreakMuscle(ssh=ssh_ios, ledger=ledger, feeds=feeds)
    tools_m = ToolsManager(ledger=ledger)

    try:
        cmd = args.command
        if cmd == "doctor":
            _emit(run_doctor(adb=adb, ios=ios, ssh_ios=ssh_ios, ledger=ledger).to_dict(), as_json=args.as_json)
            return 0
        if cmd == "setup":
            _emit(
                run_setup(
                    client=args.client,
                    dry_run=not args.yes,
                    command=args.launch_command,
                    tool_families=args.tool_families,
                    schema_profile=args.schema_profile,
                    ledger=ledger,
                ).to_dict(),
                as_json=args.as_json,
            )
            return 0
        if cmd == "mcp":
            from superphreak.mcp_server.server import run_mcp_stdio

            fams = [f.strip() for f in args.tool_families.split(",") if f.strip()] if args.tool_families else None
            run_mcp_stdio(state_dir=args.state_dir, families=fams, schema_profile=args.schema_profile)
            return 0
        if cmd == "devices":
            _emit(list_connected_devices(adb=adb, ios=ios, ledger=ledger).to_dict(), as_json=args.as_json)
            return 0
        if cmd == "recipes":
            recs = [r.to_dict() for r in list_recipes(os_filter=args.os, category=args.category)]
            _emit({"ok": True, "count": len(recs), "recipes": recs}, as_json=args.as_json)
            return 0
        if cmd == "presets":
            if args.export_name:
                m = get_preset_manifest(args.export_name)
                if not m:
                    raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "presets.export", f"Unknown preset '{args.export_name}'.")
                toml_text = render_manifest_toml(m)
                if args.output:
                    args.output.parent.mkdir(parents=True, exist_ok=True)
                    args.output.write_text(toml_text, encoding="utf-8")
                    _emit({"ok": True, "preset": m.name, "output": str(args.output)}, as_json=args.as_json)
                else:
                    sys.stdout.write(toml_text)
                return 0
            presets = list_presets(os_filter=args.os)
            _emit({"ok": True, "count": len(presets), "presets": presets}, as_json=args.as_json)
            return 0
        if cmd == "capabilities":
            caps = list_capabilities(os_filter=args.os)
            _emit({"ok": True, "count": len(caps), "capabilities": caps}, as_json=args.as_json)
            return 0

        # ---- ANDROID ----
        if cmd == "android":
            ac = args.android_cmd
            if ac == "debloat":
                rec = android_m.debloat_batch(
                    args.serial,
                    tier=args.tier,
                    oem=args.oem,
                    packages=args.packages,
                    mode=args.mode,
                    declared_capabilities=args.capability or None,
                    skip_blocked=args.skip_blocked,
                    dry_run=not args.execute,
                )
            elif ac == "freeze":
                rec = android_m.freeze_app(args.serial, args.package_id, mode=args.mode, declared_capabilities=args.capability or None)
            elif ac == "unfreeze":
                rec = android_m.unfreeze_app(args.serial, args.package_id)
            elif ac == "scan-trackers":
                ev = android_m.scan_device_trackers(args.serial, limit=args.limit)
                _emit(ev.to_dict() if args.complete else ev.to_summary(), as_json=args.as_json)
                return 0
            elif ac == "cage":
                rec = android_m.cage_app(args.serial, args.package_id, level=args.level, declared_capabilities=args.capability or None)
            elif ac == "uncage":
                rec = android_m.uncage_app(args.serial, args.package_id)
            elif ac == "clean":
                rec = android_m.execute_clean(
                    args.serial,
                    clean_corpses=not args.no_corpses,
                    clean_orphan_apks=not args.no_orphan_apks,
                    clean_thumbnails=not args.no_thumbnails,
                    trim_caches=not args.no_trim_caches,
                    dry_run=not args.execute,
                )
            elif ac == "dormant":
                rec = android_m.find_dormant_apps(args.serial, inactive_days=args.days)
            elif ac == "battery":
                rec = android_m.audit_battery_hogs(args.serial)
            elif ac == "ui":
                rec = android_m.apply_ui_tweaks(
                    args.serial,
                    animation_scale=args.animation_scale,
                    density_dpi=args.density,
                    font_scale=args.font_scale,
                    refresh_rate_hz=args.refresh_rate,
                    dark_mode=args.dark_mode,
                    grayscale=_parse_on_off(args.grayscale),
                    night_light=_parse_on_off(args.night_light),
                    screen_timeout_sec=args.timeout,
                    haptics=_parse_on_off(args.haptics),
                    touch_sounds=_parse_on_off(args.touch_sounds),
                    show_clock_seconds=_parse_on_off(args.clock_seconds),
                    show_battery_percent=_parse_on_off(args.battery_percent),
                    hide_status_icons=args.hide_icon,
                    nav_mode=args.nav,
                    lockscreen_private_notifications=_parse_on_off(args.lockscreen_private),
                    private_dns=args.private_dns,
                )
            elif ac == "notifications":
                rec = android_m.audit_notifications(args.serial)
            elif ac == "role":
                rec = android_m.set_default_role(args.serial, args.role, args.package_id)
            elif ac == "supply-chain":
                rec = android_m.audit_app_supply_chain(args.serial, limit=args.limit)
            elif ac == "ui-tree":
                rec = android_m.dump_ui_tree(args.serial)
            elif ac == "bootstrap-kit":
                rec = tools_m.bootstrap_android_foss_kit(
                    args.serial, apps=args.apps, start_shizuku=not args.no_start_shizuku, adb=adb
                )
            elif ac == "fix-glitch":
                rec = android_m.fix_common_glitch(args.serial, args.glitch_id, dry_run=not args.execute)
            else:
                return 1
            _emit(rec.to_dict(), as_json=args.as_json)
            return 0

        # ---- iOS ----
        if cmd == "ios":
            ic = args.ios_cmd
            if ic == "sniff":
                rec = ios_m.sniff_live_trackers(args.udid, duration_s=args.duration, auto_install_dns_preset=args.auto_dns)
            elif ic == "profile":
                rec = ios_m.forge_and_install_profile(
                    args.udid,
                    dns_preset=args.dns_preset,
                    nextdns_id=args.nextdns,
                    controld_id=args.controld,
                    doh_url=args.doh,
                    dot_hostname=args.dot,
                    excluded_ssids=args.exclude_ssid or None,
                    lockscreen_hardening=args.lockscreen_hardening,
                    output_path=args.output,
                    install_to_device=args.install,
                )
            elif ic == "storage":
                rec = ios_m.audit_storage_and_crashes(
                    args.udid, pull_crashes=not args.no_crashes, clear_crashes=args.clear_crashes
                )
            elif ic == "tcc-backup":
                rec = ios_m.audit_backup_tcc_permissions(args.backup_dir)
            elif ic == "springboard-backup":
                rec = ios_m.backup_springboard_layout(args.udid, output_path=args.output)
            elif ic == "springboard-calm":
                rec = ios_m.declutter_springboard_calm(
                    args.udid, quarantine_bundles=args.bundles, folder_name=args.folder, dry_run=not args.execute
                )
            elif ic == "uninstall":
                rec = ios_m.uninstall_apps_batch(
                    args.udid,
                    args.bundle_ids,
                    declared_capabilities=args.capability or None,
                    skip_blocked=args.skip_blocked,
                    dry_run=not args.execute,
                )
            else:
                return 1
            _emit(rec.to_dict(), as_json=args.as_json)
            return 0

        # ---- JAILBROKEN iOS (SSH) ----
        if cmd == "ios-jb":
            jc = args.jb_cmd
            if jc == "tunnel":
                _emit(
                    tools_m.start_ios_ssh_tunnel(args.udid, local_port=args.local_port, remote_port=args.remote_port),
                    as_json=args.as_json,
                )
                return 0
            ssh_kw = {"port": args.port, "identity_file": args.identity_file}
            if jc == "audit":
                rec = ios_jb.audit_jb_device(args.target, **ssh_kw)
            elif jc == "tweaks":
                rec = ios_jb.list_tweaks(args.target, **ssh_kw)
            elif jc == "tweak-toggle":
                rec = ios_jb.toggle_tweak(
                    args.target, args.dylib_name, enabled=bool(args.enable), respring=args.respring, **ssh_kw
                )
            elif jc == "crash-triage":
                rec = ios_jb.triage_crashing_tweaks(args.target, limit=args.limit, **ssh_kw)
            elif jc == "packages":
                ev = ios_jb.list_dpkg_packages(args.target, **ssh_kw)
                _emit(ev.to_dict() if args.complete else ev.to_summary(), as_json=args.as_json)
                return 0
            elif jc == "pkg-remove":
                rec = ios_jb.remove_dpkg_packages(
                    args.target,
                    args.packages,
                    declared_capabilities=args.capability or None,
                    skip_blocked=args.skip_blocked,
                    dry_run=not args.execute,
                    **ssh_kw,
                )
            elif jc == "pkg-upgrade":
                rec = ios_jb.upgrade_dpkg_packages(args.target, dry_run=not args.execute, **ssh_kw)
            elif jc == "repos":
                rec = ios_jb.audit_apt_repos(args.target, **ssh_kw)
            elif jc == "backup-setup":
                rec = ios_jb.backup_tweak_setup(args.target, output_path=args.output, **ssh_kw)
            elif jc == "daemons":
                ev = ios_jb.list_daemons(args.target, **ssh_kw)
                _emit(ev.to_dict() if args.complete else ev.to_summary(), as_json=args.as_json)
                return 0
            elif jc == "daemon-toggle":
                rec = ios_jb.toggle_daemon(
                    args.target,
                    args.label,
                    enabled=bool(args.enable),
                    declared_capabilities=args.capability or None,
                    **ssh_kw,
                )
            elif jc == "clean":
                rec = ios_jb.deep_clean_jb(
                    args.target,
                    include_apt=not args.no_apt,
                    include_crashes=not args.no_crashes,
                    include_app_caches=args.include_app_caches,
                    dry_run=not args.execute,
                    **ssh_kw,
                )
            elif jc == "hosts":
                rec = ios_jb.manage_hosts_blocker(
                    args.target, action=args.action, extra_domains=args.extra_domains, **ssh_kw
                )
            elif jc == "choicy":
                rec = ios_jb.audit_or_toggle_choicy(
                    args.target,
                    disable_injection_for=args.disable_injection_for,
                    enable_injection_for=args.enable_injection_for,
                    **ssh_kw,
                )
            elif jc == "power":
                act_map = {"respring": "respring", "uicache": "uicache", "userspace-reboot": "userspace_reboot"}
                rec = ios_jb.power_action(args.target, act_map[args.power_action], **ssh_kw)
            else:
                return 1
            _emit(rec.to_dict(), as_json=args.as_json)
            return 0

        # ---- TOOLS ----
        if cmd == "tools":
            tc = args.tools_cmd
            if tc == "status":
                _emit(tools_m.tools_status().to_dict(), as_json=args.as_json)
            elif tc == "install":
                _emit(tools_m.install_host_tool(args.tool).to_dict(), as_json=args.as_json)
            elif tc == "obtainium":
                _emit(tools_m.build_obtainium_import(output_path=args.output).to_dict(), as_json=args.as_json)
            elif tc == "mvt":
                _emit(
                    tools_m.run_mvt_scan(
                        os_kind=args.os, serial=args.serial, target_path=args.backup_dir, output_dir=args.output_dir
                    ).to_dict(),
                    as_json=args.as_json,
                )
            elif tc == "rea":
                _emit(tools_m.run_rea_apk_analysis(args.apk_path).to_dict(), as_json=args.as_json)
            elif tc == "scrcpy":
                _emit(tools_m.launch_scrcpy(args.serial, turn_screen_off=args.turn_screen_off), as_json=args.as_json)
            return 0

        # ---- EXISTING CORE / ARTIFACT / SOVEREIGNTY / LEDGER / DECK ----
        if cmd == "audit":
            rec = audit_android_device(args.device_id, adb=adb, ledger=ledger, feeds=feeds) if args.os == "android" else audit_ios_device(args.device_id, ios=ios, ledger=ledger)
            _emit(rec.to_dict() if args.complete else rec.to_summary(), as_json=args.as_json)
            return 0
        if cmd == "apk":
            rec = ledger.save_evidence(inspect_apk_static(args.path, feeds=feeds))
            _emit(rec.to_dict() if args.complete else rec.to_summary(), as_json=args.as_json)
            return 0
        if cmd == "ios-report":
            rec = ledger.save_evidence(audit_ios_privacy_report(args.path, feeds=feeds))
            _emit(rec.to_dict() if args.complete else rec.to_summary(), as_json=args.as_json)
            return 0
        if cmd == "pcap":
            rec = ledger.save_evidence(inspect_pcap_trackers(args.path, feeds=feeds))
            _emit(rec.to_dict() if args.complete else rec.to_summary(), as_json=args.as_json)
            return 0
        if cmd == "ips":
            _emit(ledger.save_evidence(inspect_ios_ips(args.path)).to_dict(), as_json=args.as_json)
            return 0
        if cmd == "ios-backup":
            rec = ledger.save_evidence(inspect_ios_backup(args.path))
            _emit(rec.to_dict() if args.complete else rec.to_summary(), as_json=args.as_json)
            return 0
        if cmd == "dns-profile":
            kwargs = {
                "preset": args.preset,
                "nextdns_id": args.nextdns_id,
                "controld_id": args.controld_id,
                "doh_url": args.doh_url,
                "dot_hostname": args.dot_hostname,
                "excluded_ssids": args.exclude_ssid or None,
            }
            if args.output:
                _emit(ledger.save_evidence(write_dns_mobileconfig(args.output, **kwargs)).to_dict(), as_json=args.as_json)
            else:
                xml_bytes, meta = build_dns_mobileconfig(**kwargs)
                if args.as_json:
                    _emit({"ok": True, "metadata": meta, "xml": xml_bytes.decode("utf-8")}, as_json=True)
                else:
                    sys.stdout.write(xml_bytes.decode("utf-8"))
            return 0
        if cmd == "inspect-profile":
            _emit(ledger.save_evidence(inspect_mobileconfig(args.path)).to_dict(), as_json=args.as_json)
            return 0
        if cmd == "plan":
            manifest = _load_manifest_from_args(args)
            rec = plan_remediation(
                manifest,
                device_id=args.device,
                adb=adb if (args.device and manifest.os == DeviceOS.ANDROID) else None,
                ios=ios if (args.device and manifest.os == DeviceOS.IOS) else None,
                ledger=ledger,
            )
            _emit(rec.to_dict(), as_json=args.as_json)
            return 0
        if cmd == "apply":
            manifest = _load_manifest_from_args(args)
            rec = apply_remediation(
                manifest,
                device_id=args.device,
                adb=adb if manifest.os == DeviceOS.ANDROID else None,
                ios=ios if manifest.os == DeviceOS.IOS else None,
                ledger=ledger,
                skip_blocked=args.skip_blocked,
            )
            _emit(rec.to_dict(), as_json=args.as_json)
            return 0
        if cmd == "undo":
            _emit(undo_transaction(args.tx_id, adb=adb, ios=ios, ssh_ios=ssh_ios, ledger=ledger).to_dict(), as_json=args.as_json)
            return 0
        if cmd == "diff":
            manifest = _load_manifest_from_args(args)
            _emit(check_ota_drift(manifest, device_id=args.device, adb=adb, ios=ios, ledger=ledger).to_dict(), as_json=args.as_json)
            return 0
        if cmd == "feeds":
            if args.feeds_cmd == "list":
                _emit(
                    {
                        "ok": True,
                        "builtin_counts": {
                            "tracker_sdks": len(feeds.tracker_sdks),
                            "tracker_domains": len(feeds.tracker_domains),
                            "bloat_packages": len(feeds.bloat_packages),
                        },
                        "loaded_external_feeds": feeds.loaded_feeds,
                        "known_syncable_feeds": KNOWN_COMMUNITY_FEEDS,
                    },
                    as_json=args.as_json,
                )
            elif args.feeds_cmd == "import":
                entry = feeds.import_local_feed(
                    name=args.name, kind=args.kind, source_path=args.file, upstream_license=args.upstream_license
                )
                _emit({"ok": True, "imported": entry}, as_json=args.as_json)
            elif args.feeds_cmd == "sync":
                _emit({"ok": True, "synced": feeds.sync_named_feed(args.name)}, as_json=args.as_json)
            return 0
        if cmd == "evidence":
            if args.ev_cmd == "list":
                rows = ledger.list_evidence(limit=args.limit, operation=args.operation)
                _emit({"ok": True, "count": len(rows), "evidence": rows}, as_json=args.as_json)
            elif args.ev_cmd == "view":
                _emit(
                    ledger.inspect_view(
                        args.evidence_id, collection=args.collection, offset=args.offset, limit=args.limit, query=args.query
                    ),
                    as_json=args.as_json,
                )
            return 0
        if cmd == "transactions":
            rows = ledger.list_transactions(limit=args.limit)
            _emit({"ok": True, "count": len(rows), "transactions": rows}, as_json=args.as_json)
            return 0
        if cmd == "handoff":
            _emit(prepare_handoff(args.target_tool, artifact_path=args.artifact, ledger=ledger).to_dict(), as_json=args.as_json)
            return 0
        if cmd == "deck":
            serve_deck(port=args.port, open_browser=not args.no_browser, ledger=ledger)
            return 0

        parser.print_help()
        return 1
    except SuperPhreakError as exc:
        _emit(exc.to_dict(), as_json=True)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
