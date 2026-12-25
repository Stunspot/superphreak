"""Jailbroken iOS Execution Engine (rootless /var/jb, roothide, & rootful /) over fixed-vector OpenSSH.

Supports owners of already-jailbroken iPhones/iPads (Dopamine, palera1n, checkra1n, Taurine, unc0ver) with
Brick-Guard safety, tweak toggling, crash-to-tweak blame triage, APT/dpkg hygiene, rootless-SSV-safe LaunchDaemon
toggles, allowlisted iCleaner-class cleaning, managed hosts blocking, Choicy injection rules, and standalone Undo.
Never ships jailbreak exploits, security/activation bypasses, or piracy tooling.
"""

from __future__ import annotations

import base64
import json
import plistlib
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from superphreak.domain.brick_guard import (
    HARD_PROTECTED_JB_DAEMONS,
    HARD_PROTECTED_JB_DPKG,
    HARD_PROTECTED_JB_TWEAKS,
    evaluate_actions,
)
from superphreak.domain.errors import ErrorCategory, SuperPhreakError
from superphreak.domain.evidence import (
    ClaimBasis,
    CoverageStatus,
    EvidenceRecord,
    compute_sha256_bytes,
    make_evidence,
)
from superphreak.domain.models import DeviceOS, PlannedAction
from superphreak.ledger.store import EvidenceLedger
from superphreak.ledger.transactions import prepare_transaction_artifacts
from superphreak.parsers.feeds import FeedRegistry, default_feed_registry
from superphreak.providers.ssh_ios_provider import (
    SshIosProvider,
    parse_ssh_target,
    posix_sh_quote,
    validate_jb_root,
    validate_ssh_target,
)

# Curated optional Apple telemetry/OTA/diagnostic LaunchDaemons safe to toggle reversibly via launchctl disable/enable.
SAFE_OPTIONAL_JB_DAEMONS: dict[str, str] = {
    "com.apple.analyticsd": "Apple analytics & usage telemetry collector.",
    "com.apple.SubmitDiagInfo": "Diagnostic & crash telemetry upload daemon.",
    "com.apple.mobile.softwareupdated": "OTA iOS software update checker/downloader (prevents accidental OTA nags).",
    "com.apple.OTACrashCopier": "OTA crash/diagnostic copier daemon.",
    "com.apple.DiagnosticReportCleanUp": "Diagnostic report staging daemon.",
    "com.apple.gamed": "Apple Game Center background daemon.",
    "com.apple.tipsd": "Apple Tips recommendation daemon.",
    "com.apple.parsec-fbf": "Siri/Spotlight Parsec analytics feedback daemon.",
}

_TWEAK_BASE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
_DPKG_RE = re.compile(r"^[a-z0-9][a-z0-9+.-]{1,127}\Z")
_DAEMON_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,127}\Z")
_IOS_BUNDLE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]*(\.[A-Za-z0-9-]+)+\Z")
_SAFE_APP_CACHE_RE = re.compile(
    r"^/var/mobile/Containers/Data/Application/[0-9A-Fa-f-]{36}/(Library/Caches|tmp)\Z"
)
_SAFE_IPS_NAME_RE = re.compile(r"^[A-Za-z0-9._ +-]{1,180}\.(ips|ips\.synced)\Z")
_SAFE_HOSTS_RE = re.compile(
    r"^(?:/|/var/jb/|/var/containers/Bundle/Application/\.jbroot-[A-Za-z0-9._-]{4,64}/)etc/hosts\Z"
)
_DOMAIN_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\Z"
)

_HOSTS_START = "# >>> SUPERPHREAK BLOCKLIST START"
_HOSTS_END = "# <<< SUPERPHREAK BLOCKLIST END"
_CHOICY_PLIST = "/var/mobile/Library/Preferences/com.opa334.choicyprefs.plist"


def _normalize_tweak_base(name: str, op: str) -> str:
    if not isinstance(name, str) or not name.strip():
        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, op, "Tweak dylib name must be a non-empty string.")
    raw = name.strip()
    if raw.endswith(".dylib.disabled"):
        raw = raw[:-15]
    elif raw.endswith(".dylib"):
        raw = raw[:-6]
    if not _TWEAK_BASE_RE.match(raw) or ".." in raw or "/" in raw or "\\" in raw:
        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, op, f"Unsafe tweak dylib name '{name!r}'.")
    return raw


def _effective_target(target: str, port: int | None, op: str) -> str:
    user, host, embedded = parse_ssh_target(target, op)
    eff_port = port if port is not None else embedded
    return f"{user}@{host}:{eff_port}" if eff_port is not None else f"{user}@{host}"


def _bin_path(prefix: str, binary: str) -> str:
    """Resolve binary favoring <jb_root>/usr/bin or PATH on rootless & rootful iOS."""
    if prefix:
        return f"PATH={posix_sh_quote(f'{prefix}/usr/bin:{prefix}/bin:{prefix}/usr/sbin:/usr/bin:/bin:/usr/sbin:/sbin')} {binary}"
    return f"PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin {binary}"


class IosJailbreakMuscle:
    """Real deterministic management engine for already-jailbroken iOS devices (rootless & rootful)."""

    def __init__(
        self,
        *,
        ssh: SshIosProvider | None = None,
        ledger: EvidenceLedger | None = None,
        feeds: FeedRegistry | None = None,
    ) -> None:
        self.ssh = ssh or SshIosProvider()
        self.ledger = ledger or EvidenceLedger()
        self.feeds = feeds or default_feed_registry(self.ledger.feeds_dir)

    # =========================================================================
    # 1. FULL JAILBROKEN DEVICE AUDIT (TOPOLOGY, TWEAKS, REPOS, STORAGE, HYGIENE)
    # =========================================================================

    def audit_jb_device(
        self,
        target: str,
        *,
        port: int | None = None,
        identity_file: str | Path | None = None,
    ) -> EvidenceRecord:
        """Read-only sovereignty audit of a jailbroken iPhone/iPad: topology, tweaks, dpkg, repos, disk & hosts."""
        eff = _effective_target(target, port, "ios_jb.audit")
        topo = self.ssh.probe_topology(target, port=port, identity_file=identity_file)
        prefix = topo["prefix"]
        dylib_dir = topo["dylib_dir"]
        limitations: list[str] = []

        # Count active/disabled tweaks
        active_tweaks: list[str] = []
        disabled_tweaks: list[str] = []
        rc, out, _ = self.ssh.run_remote(
            target,
            f"{_bin_path(prefix, 'ls')} -1 {posix_sh_quote(dylib_dir)} 2>/dev/null || true",
            operation="ios_jb.audit",
            port=port,
            identity_file=identity_file,
            allow_nonzero=True,
        )
        if rc == 0:
            for ln in out.splitlines():
                name = ln.strip()
                if name.endswith(".dylib"):
                    active_tweaks.append(name[:-6])
                elif name.endswith(".dylib.disabled"):
                    disabled_tweaks.append(name[:-15])

        # Count installed dpkg packages
        dpkg_count = 0
        if topo["has_dpkg"]:
            rc_d, out_d, _ = self.ssh.run_remote(
                target,
                f"{_bin_path(prefix, 'dpkg-query')} -W -f='${{Package}}\\n' 2>/dev/null || true",
                operation="ios_jb.audit",
                port=port,
                identity_file=identity_file,
                allow_nonzero=True,
            )
            if rc_d == 0:
                dpkg_count = sum(1 for ln in out_d.splitlines() if ln.strip())
        else:
            limitations.append("dpkg-query not found in jailbreak bootstrap.")

        # Disk usage
        disk_info: list[dict[str, str]] = []
        _, df_out, _ = self.ssh.run_remote(
            target,
            f"{_bin_path(prefix, 'df')} -k / /private/var 2>/dev/null || {_bin_path(prefix, 'df')} -k /",
            operation="ios_jb.audit",
            port=port,
            identity_file=identity_file,
            allow_nonzero=True,
        )
        for ln in df_out.splitlines()[1:]:
            parts = ln.split()
            if len(parts) >= 6:
                disk_info.append(
                    {
                        "filesystem": parts[0],
                        "used_kb": parts[2],
                        "avail_kb": parts[3],
                        "capacity": parts[4],
                        "mount": parts[-1],
                    }
                )

        # Repo security summary
        repos_ev = self.audit_apt_repos(target, port=port, identity_file=identity_file, _topo=topo, _persist=False)
        hosts_ev = self.manage_hosts_blocker(target, action="audit", port=port, identity_file=identity_file, _topo=topo, _persist=False)

        rec = make_evidence(
            operation="ios_jb_audit_device",
            subject={"kind": "ios_jb_device", "target": eff},
            normalized_result={
                "target": eff,
                "topology": topo,
                "active_tweak_count": len(active_tweaks),
                "disabled_tweak_count": len(disabled_tweaks),
                "active_tweaks": sorted(active_tweaks),
                "disabled_tweaks": sorted(disabled_tweaks),
                "dpkg_package_count": dpkg_count,
                "apt_repos": repos_ev.normalized_result,
                "hosts_blocker": hosts_ev.normalized_result,
                "disk": disk_info,
                "ssh_security_note": (
                    "Verify you have changed both `root` and `mobile` passwords away from the legacy default "
                    "`alpine` and prefer SSH public-key authentication (`PasswordAuthentication no`)."
                ),
            },
            provider="superphreak-ios-jb",
            claim_basis=ClaimBasis.OBSERVED,
            coverage=CoverageStatus.COMPLETE if not limitations else CoverageStatus.PARTIAL,
            mutates_target=False,
            limitations=limitations,
        )
        self.ledger.save_evidence(rec)
        return rec

    # =========================================================================
    # 2. TWEAK (.dylib) INVENTORY, FILTER INSPECTION & REVERSIBLE TOGGLE
    # =========================================================================

    def list_tweaks(
        self,
        target: str,
        *,
        port: int | None = None,
        identity_file: str | Path | None = None,
    ) -> EvidenceRecord:
        """List every installed jailbreak tweak (.dylib) with enabled state and Filter.Bundles scope."""
        eff = _effective_target(target, port, "ios_jb.list_tweaks")
        topo = self.ssh.probe_topology(target, port=port, identity_file=identity_file)
        prefix = topo["prefix"]
        dylib_dir = topo["dylib_dir"]

        _, out, _ = self.ssh.run_remote(
            target,
            f"{_bin_path(prefix, 'ls')} -1 {posix_sh_quote(dylib_dir)} 2>/dev/null || true",
            operation="ios_jb.list_tweaks",
            port=port,
            identity_file=identity_file,
            allow_nonzero=True,
        )
        entries = {ln.strip() for ln in out.splitlines() if ln.strip()}
        tweak_map: dict[str, dict[str, Any]] = {}
        for name in sorted(entries):
            if name.endswith(".dylib"):
                base = name[:-6]
                tweak_map[base] = {"name": base, "enabled": True, "file": name}
            elif name.endswith(".dylib.disabled"):
                base = name[:-15]
                tweak_map[base] = {"name": base, "enabled": False, "file": name}

        tweaks: list[dict[str, Any]] = []
        for base, info in sorted(tweak_map.items()):
            bundles: list[str] = []
            executables: list[str] = []
            global_uikit = False
            plist_name = f"{base}.plist"
            if plist_name in entries:
                plist_path = f"{dylib_dir}/{plist_name}"
                rc_p, b64_out, _ = self.ssh.run_remote(
                    target,
                    f"{_bin_path(prefix, 'base64')} < {posix_sh_quote(plist_path)} 2>/dev/null || true",
                    operation="ios_jb.list_tweaks",
                    port=port,
                    identity_file=identity_file,
                    allow_nonzero=True,
                )
                if rc_p == 0 and b64_out.strip():
                    try:
                        parsed = plistlib.loads(base64.b64decode("".join(b64_out.split())))
                        flt = parsed.get("Filter") if isinstance(parsed, dict) else None
                        if isinstance(flt, dict):
                            bundles = [str(b) for b in (flt.get("Bundles") or [])]
                            executables = [str(e) for e in (flt.get("Executables") or [])]
                            global_uikit = "com.apple.UIKit" in bundles
                    except Exception:
                        pass
            tweaks.append(
                {
                    "name": base,
                    "enabled": info["enabled"],
                    "protected_core_injector": base.lower() in HARD_PROTECTED_JB_TWEAKS,
                    "filter_bundles": bundles,
                    "filter_executables": executables,
                    "injects_all_uikit_apps": global_uikit,
                }
            )

        rec = make_evidence(
            operation="ios_jb_list_tweaks",
            subject={"kind": "ios_jb_device", "target": eff},
            normalized_result={
                "target": eff,
                "mode": topo["mode"],
                "dylib_dir": dylib_dir,
                "tweak_count": len(tweaks),
                "enabled_count": sum(1 for t in tweaks if t["enabled"]),
                "disabled_count": sum(1 for t in tweaks if not t["enabled"]),
                "global_uikit_count": sum(1 for t in tweaks if t["injects_all_uikit_apps"]),
                "tweaks": tweaks,
            },
            provider="superphreak-ios-jb",
            claim_basis=ClaimBasis.OBSERVED,
            coverage=CoverageStatus.COMPLETE,
            mutates_target=False,
        )
        self.ledger.save_evidence(rec)
        return rec

    def toggle_tweak(
        self,
        target: str,
        dylib_name: str,
        *,
        enabled: bool,
        respring: bool = False,
        port: int | None = None,
        identity_file: str | Path | None = None,
    ) -> EvidenceRecord:
        """Reversibly enable or disable a jailbreak tweak (.dylib <-> .dylib.disabled) with Brick Guard & Undo."""
        eff = _effective_target(target, port, "ios_jb.toggle_tweak")
        base = _normalize_tweak_base(dylib_name, "ios_jb.toggle_tweak")
        topo = self.ssh.probe_topology(target, port=port, identity_file=identity_file)
        dylib_dir = topo["dylib_dir"]
        src_file = f"{dylib_dir}/{base}.dylib.disabled" if enabled else f"{dylib_dir}/{base}.dylib"
        dst_file = f"{dylib_dir}/{base}.dylib" if enabled else f"{dylib_dir}/{base}.dylib.disabled"

        act = PlannedAction(
            action_id="jb.tweak#1",
            os=DeviceOS.IOS_JB,
            kind="jb_toggle_tweak",
            target=base,
            parameters={"enabled": bool(enabled), "dylib_dir": dylib_dir, "prefix": topo["prefix"]},
            revert_kind="jb_toggle_tweak",
            revert_parameters={
                "enabled": not bool(enabled),
                "dylib_dir": dylib_dir,
                "prefix": topo["prefix"],
                "identity_file": str(identity_file) if identity_file else None,
            },
            reason=f"{'Enable' if enabled else 'Disable'} jailbreak tweak '{base}'",
        )
        verdict = evaluate_actions([act])
        if not verdict.passed:
            raise SuperPhreakError(
                category=ErrorCategory.BRICK_GUARD_BLOCKED,
                operation="ios_jb.toggle_tweak",
                message=f"Brick Guard refused tweak toggle for '{base}': {verdict.findings[0].message}",
                details={"brick_guard": verdict.to_dict()},
            )

        tx_id = f"tx-{uuid.uuid4().hex[:12]}"
        tx_art = prepare_transaction_artifacts(
            tx_id=tx_id,
            device_id=eff,
            os_kind=DeviceOS.IOS_JB,
            actions=[act],
            transactions_root=self.ledger.transactions_dir,
        )

        mv_cmd = (
            f"{_bin_path(topo['prefix'], 'mv')} -f {posix_sh_quote(src_file)} {posix_sh_quote(dst_file)} "
            f"&& test -f {posix_sh_quote(dst_file)} && echo OK"
        )
        try:
            _, out, _ = self.ssh.run_remote(
                target, mv_cmd, operation="ios_jb.toggle_tweak", port=port, identity_file=identity_file
            )
            verified = "OK" in out
        except SuperPhreakError as exc:
            tx_art = prepare_transaction_artifacts(
                tx_id=tx_id, device_id=eff, os_kind=DeviceOS.IOS_JB, actions=[], transactions_root=self.ledger.transactions_dir
            )
            self.ledger.save_transaction(
                tx_id=tx_id,
                device_id=eff,
                os_name=DeviceOS.IOS_JB.value,
                status="failed",
                undo_dir=Path(tx_art["tx_dir"]),
                plan=tx_art["manifest"],
                results=[{"action_id": act.action_id, "status": "failed", "target": base, "error": exc.message}],
            )
            raise

        # Persist rollback custody IMMEDIATELY after the rename succeeds, BEFORE attempting respring!
        status = "completed" if verified else "partial_failure"
        self.ledger.save_transaction(
            tx_id=tx_id,
            device_id=eff,
            os_name=DeviceOS.IOS_JB.value,
            status=status,
            undo_dir=Path(tx_art["tx_dir"]),
            plan=tx_art["manifest"],
            results=[{"action_id": act.action_id, "status": "applied" if verified else "unverified", "target": base}],
        )

        respring_out = None
        limitations: list[str] = []
        if respring:
            try:
                p_ev = self.power_action(target, "respring", port=port, identity_file=identity_file, _topo=topo, _persist=False)
                respring_out = p_ev.normalized_result
            except SuperPhreakError as exc:
                respring_out = {"attempted": True, "failed": True, "error": exc.message}
                limitations.append(
                    f"Tweak rename succeeded and transaction '{tx_id}' was recorded, but automatic respring failed: {exc.message}"
                )

        rec = make_evidence(
            operation="ios_jb_toggle_tweak",
            subject={"kind": "ios_jb_tweak", "target": eff, "tweak": base, "tx_id": tx_id},
            normalized_result={
                "target": eff,
                "tweak": base,
                "enabled": bool(enabled),
                "src": src_file,
                "dst": dst_file,
                "verified": verified,
                "respring": respring_out,
                "tx_id": tx_id,
                "status": status,
                "undo_artifacts": {"undo_sh": tx_art["undo_sh"], "undo_ps1": tx_art["undo_ps1"]},
            },
            provider="superphreak-ios-jb",
            claim_basis=ClaimBasis.OBSERVED,
            coverage=CoverageStatus.COMPLETE if (verified and not limitations) else CoverageStatus.PARTIAL,
            mutates_target=True,
            limitations=limitations,
        )
        self.ledger.save_evidence(rec)
        return rec

    # =========================================================================
    # 3. ON-DEVICE CRASH-TO-TWEAK BLAME TRIAGE (Cr4shed-style over SSH!)
    # =========================================================================

    def triage_crashing_tweaks(
        self,
        target: str,
        *,
        limit: int = 25,
        port: int | None = None,
        identity_file: str | Path | None = None,
    ) -> EvidenceRecord:
        """Correlate on-device .ips crash logs against installed tweaks to rank suspect crashing .dylibs."""
        eff = _effective_target(target, port, "ios_jb.crash_triage")
        if isinstance(limit, bool) or not isinstance(limit, int):
            raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "ios_jb.crash_triage", "limit must be an integer.")
        topo = self.ssh.probe_topology(target, port=port, identity_file=identity_file)
        prefix = topo["prefix"]
        dylib_dir = topo["dylib_dir"]
        bounded_limit = max(1, min(100, int(limit)))

        # Discover installed tweak dylib filenames (lowercase lookup -> canonical name)
        _, tw_out, _ = self.ssh.run_remote(
            target,
            f"{_bin_path(prefix, 'ls')} -1 {posix_sh_quote(dylib_dir)} 2>/dev/null || true",
            operation="ios_jb.crash_triage",
            port=port,
            identity_file=identity_file,
            allow_nonzero=True,
        )
        installed_dylibs: dict[str, str] = {}
        for ln in tw_out.splitlines():
            s = ln.strip()
            if s.endswith(".dylib"):
                installed_dylibs[s.lower()] = s[:-6]
            elif s.endswith(".dylib.disabled"):
                installed_dylibs[s[:-9].lower()] = s[:-15]

        # List newest .ips files in CrashReporter
        _, ls_out, _ = self.ssh.run_remote(
            target,
            f"{_bin_path(prefix, 'ls')} -1t /var/mobile/Library/Logs/CrashReporter 2>/dev/null || true",
            operation="ios_jb.crash_triage",
            port=port,
            identity_file=identity_file,
            allow_nonzero=True,
        )
        ips_names = [ln.strip() for ln in ls_out.splitlines() if _SAFE_IPS_NAME_RE.match(ln.strip())][:bounded_limit]

        blame_counts: dict[str, dict[str, Any]] = {}
        analyzed_crashes: list[dict[str, Any]] = []
        for fname in ips_names:
            fpath = f"/var/mobile/Library/Logs/CrashReporter/{fname}"
            rc_c, raw_ips, _ = self.ssh.run_remote(
                target,
                f"{_bin_path(prefix, 'cat')} {posix_sh_quote(fpath)} 2>/dev/null || true",
                operation="ios_jb.crash_triage",
                port=port,
                identity_file=identity_file,
                allow_nonzero=True,
            )
            if rc_c != 0 or not raw_ips.strip():
                continue
            lines = raw_ips.splitlines()
            try:
                hdr = json.loads(lines[0])
                body = json.loads("\n".join(lines[1:])) if len(lines) > 1 else {}
            except json.JSONDecodeError:
                continue
            if not isinstance(hdr, dict) or not isinstance(body, dict):
                continue

            proc_name = str(body.get("procName") or hdr.get("app_name") or "unknown")
            signal = ((body.get("exception") or {}).get("signal") if isinstance(body.get("exception"), dict) else None)
            used_images = body.get("usedImages") if isinstance(body.get("usedImages"), list) else []
            fault_idx = body.get("faultingThread")
            threads = body.get("threads") if isinstance(body.get("threads"), list) else []

            # Map imageIndex -> tweak name if image path/name matches an installed tweak dylib
            idx_to_tweak: dict[int, str] = {}
            loaded_tweaks_in_crash: set[str] = set()
            for idx, img in enumerate(used_images):
                if not isinstance(img, dict):
                    continue
                iname = str(img.get("name") or Path(str(img.get("path") or "")).name)
                if iname.lower() in installed_dylibs:
                    tname = installed_dylibs[iname.lower()]
                    idx_to_tweak[idx] = tname
                    loaded_tweaks_in_crash.add(tname)

            # Frames on the faulting thread get direct stack blame!
            stack_blamed: set[str] = set()
            if isinstance(fault_idx, int) and 0 <= fault_idx < len(threads):
                fthread = threads[fault_idx]
                frames = fthread.get("frames") if isinstance(fthread, dict) and isinstance(fthread.get("frames"), list) else []
                for fr in frames:
                    if isinstance(fr, dict) and isinstance(fr.get("imageIndex"), int):
                        tname = idx_to_tweak.get(fr["imageIndex"])
                        if tname:
                            stack_blamed.add(tname)

            for tname in stack_blamed:
                entry = blame_counts.setdefault(
                    tname, {"tweak": tname, "faulting_thread_hits": 0, "loaded_only_hits": 0, "crashed_processes": set()}
                )
                entry["faulting_thread_hits"] += 1
                entry["crashed_processes"].add(proc_name)
            for tname in loaded_tweaks_in_crash - stack_blamed:
                entry = blame_counts.setdefault(
                    tname, {"tweak": tname, "faulting_thread_hits": 0, "loaded_only_hits": 0, "crashed_processes": set()}
                )
                entry["loaded_only_hits"] += 1
                entry["crashed_processes"].add(proc_name)

            analyzed_crashes.append(
                {
                    "file": fname,
                    "process": proc_name,
                    "signal": signal,
                    "faulting_thread_tweaks": sorted(stack_blamed),
                    "loaded_tweaks_count": len(loaded_tweaks_in_crash),
                }
            )

        leaderboard = [
            {
                "tweak": v["tweak"],
                "faulting_thread_hits": v["faulting_thread_hits"],
                "loaded_only_hits": v["loaded_only_hits"],
                "crashed_processes": sorted(v["crashed_processes"]),
                "disable_command": f"superphreak ios-jb tweak-toggle {eff} {v['tweak']} --disable --respring",
            }
            for v in sorted(
                blame_counts.values(),
                key=lambda x: (-x["faulting_thread_hits"], -x["loaded_only_hits"], x["tweak"]),
            )
        ]

        rec = make_evidence(
            operation="ios_jb_crash_triage",
            subject={"kind": "ios_jb_device", "target": eff},
            normalized_result={
                "target": eff,
                "ips_analyzed": len(analyzed_crashes),
                "suspect_tweak_count": len(leaderboard),
                "blame_leaderboard": leaderboard,
                "crashes": analyzed_crashes[:20],
                "epistemic_note": (
                    "`faulting_thread_hits` means the tweak dylib appeared directly on the crashing thread's stack; "
                    "`loaded_only_hits` means it was loaded in the process address space (weaker correlation)."
                ),
            },
            provider="superphreak-ios-jb",
            claim_basis=ClaimBasis.OBSERVED,
            coverage=CoverageStatus.COMPLETE,
            mutates_target=False,
        )
        self.ledger.save_evidence(rec)
        return rec

    # =========================================================================
    # 4. DPKG / APT PACKAGE MAINTENANCE, REPO AUDIT & SETUP BACKUP
    # =========================================================================

    def list_dpkg_packages(
        self,
        target: str,
        *,
        port: int | None = None,
        identity_file: str | Path | None = None,
    ) -> EvidenceRecord:
        """List installed dpkg packages with Brick-Guard bootstrap protection classification."""
        eff = _effective_target(target, port, "ios_jb.list_packages")
        topo = self.ssh.probe_topology(target, port=port, identity_file=identity_file)
        prefix = topo["prefix"]
        _, out, _ = self.ssh.run_remote(
            target,
            f"{_bin_path(prefix, 'dpkg-query')} -W -f='${{Package}}\\t${{Version}}\\t${{Status}}\\t${{Section}}\\n'",
            operation="ios_jb.list_packages",
            port=port,
            identity_file=identity_file,
        )
        packages: list[dict[str, Any]] = []
        for ln in out.splitlines():
            parts = ln.split("\t")
            if len(parts) < 3:
                continue
            pkg, ver, st = parts[0].strip(), parts[1].strip(), parts[2].strip()
            sec = parts[3].strip() if len(parts) > 3 else ""
            if "installed" not in st.lower():
                continue
            packages.append(
                {
                    "package": pkg,
                    "version": ver,
                    "section": sec,
                    "protected_essential": pkg in HARD_PROTECTED_JB_DPKG,
                }
            )
        packages.sort(key=lambda x: x["package"])
        rec = make_evidence(
            operation="ios_jb_list_packages",
            subject={"kind": "ios_jb_device", "target": eff},
            normalized_result={
                "target": eff,
                "mode": topo["mode"],
                "package_count": len(packages),
                "protected_count": sum(1 for p in packages if p["protected_essential"]),
                "packages": packages,
            },
            provider="superphreak-ios-jb",
            claim_basis=ClaimBasis.OBSERVED,
            coverage=CoverageStatus.COMPLETE,
            mutates_target=False,
        )
        self.ledger.save_evidence(rec)
        return rec

    def remove_dpkg_packages(
        self,
        target: str,
        packages: list[str],
        *,
        declared_capabilities: list[str] | None = None,
        skip_blocked: bool = False,
        dry_run: bool = True,
        port: int | None = None,
        identity_file: str | Path | None = None,
    ) -> EvidenceRecord:
        """Brick-Guard-checked dpkg/APT package removal with standalone Undo scripts."""
        eff = _effective_target(target, port, "ios_jb.remove_packages")
        if not isinstance(packages, list) or not packages or not all(isinstance(p, str) and p.strip() for p in packages):
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="ios_jb.remove_packages",
                message="packages must be a non-empty list of dpkg package name strings.",
            )
        if declared_capabilities is not None and (
            not isinstance(declared_capabilities, list) or not all(isinstance(c, str) for c in declared_capabilities)
        ):
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="ios_jb.remove_packages",
                message="declared_capabilities must be a list of strings.",
            )
        topo = self.ssh.probe_topology(target, port=port, identity_file=identity_file)
        prefix = topo["prefix"]
        actions = [
            PlannedAction(
                action_id=f"jb.rm#{i}",
                os=DeviceOS.IOS_JB,
                kind="jb_remove_dpkg",
                target=p.strip(),
                parameters={"prefix": prefix},
                revert_kind="jb_install_dpkg",
                revert_parameters={
                    "prefix": prefix,
                    "identity_file": str(identity_file) if identity_file else None,
                },
                reason="Remove user-selected jailbreak dpkg package",
            )
            for i, p in enumerate(packages, start=1)
        ]
        verdict = evaluate_actions(actions, declared_capabilities=declared_capabilities)

        # Simulate APT transitive dependency removals (`apt-get -s remove`) and feed EVERY cascade package through Brick Guard!
        # Fail CLOSED if `apt-get -s remove` exits non-zero so dpkg lock errors or broken graphs never bypass Brick Guard.
        cascade_safe: list[tuple[PlannedAction, list[str]]] = []
        cascade_blocked: list[dict[str, Any]] = []
        simulated_transitive_removals: dict[str, list[str]] = {}
        for act in verdict.safe_actions:
            sim_cmd = f"DEBIAN_FRONTEND=noninteractive {_bin_path(prefix, 'apt-get')} -s remove {posix_sh_quote(act.target)}"
            rc_s, sim_out, sim_err = self.ssh.run_remote(
                target,
                sim_cmd,
                operation="ios_jb.remove_packages",
                port=port,
                identity_file=identity_file,
                allow_nonzero=True,
                timeout_s=45.0,
            )
            transitive = sorted(
                {m.group(1) for m in re.finditer(r"^Remv\s+([a-z0-9][a-z0-9+.-]+)", sim_out, re.MULTILINE)}
            )
            t_verdict = None
            if transitive:
                trans_actions = [
                    PlannedAction(
                        action_id=f"{act.action_id}.cascade#{j}",
                        os=DeviceOS.IOS_JB,
                        kind="jb_remove_dpkg",
                        target=tp,
                        parameters={"prefix": prefix},
                        revert_kind="jb_install_dpkg",
                        revert_parameters={
                            "prefix": prefix,
                            "identity_file": str(identity_file) if identity_file else None,
                        },
                        reason=f"Transitive APT dependency removed with '{act.target}'",
                    )
                    for j, tp in enumerate(transitive, start=1)
                ]
                t_verdict = evaluate_actions(trans_actions, declared_capabilities=declared_capabilities)
            if rc_s != 0:
                cascade_blocked.append(
                    {
                        "requested_package": act.target,
                        "simulation_failed": True,
                        "returncode": rc_s,
                        "error": (sim_err.strip() or sim_out.strip() or f"apt-get -s remove exited {rc_s}")[-400:],
                        "transitive_removals": transitive,
                        "brick_guard_findings": [f.to_dict() for f in t_verdict.findings]
                        if t_verdict is not None and not t_verdict.passed
                        else [],
                    }
                )
                continue
            if t_verdict is not None and not t_verdict.passed:
                cascade_blocked.append(
                    {
                        "requested_package": act.target,
                        "simulation_failed": False,
                        "transitive_removals": transitive,
                        "brick_guard_findings": [f.to_dict() for f in t_verdict.findings],
                    }
                )
                continue
            collateral = [tp for tp in transitive if tp != act.target]
            if collateral:
                simulated_transitive_removals[act.target] = collateral
            cascade_safe.append((act, collateral))

        all_passed = verdict.passed and not cascade_blocked
        total_blocked = len(verdict.blocked_actions) + len(cascade_blocked)
        if dry_run:
            rec = make_evidence(
                operation="ios_jb_remove_packages",
                subject={"kind": "ios_jb_device", "target": eff},
                normalized_result={
                    "target": eff,
                    "dry_run": True,
                    "brick_guard": verdict.to_dict(),
                    "transitive_cascade_blocked": cascade_blocked,
                    "simulated_transitive_removals": simulated_transitive_removals,
                    "passed": all_passed,
                },
                provider="superphreak-ios-jb",
                claim_basis=ClaimBasis.DERIVED,
                coverage=CoverageStatus.COMPLETE,
                mutates_target=False,
            )
            self.ledger.save_evidence(rec)
            return rec

        if not all_passed and not skip_blocked:
            if verdict.findings:
                reason_msg = verdict.findings[0].message
            else:
                cb0 = cascade_blocked[0]
                if cb0.get("brick_guard_findings"):
                    reason_msg = (
                        f"Transitive APT cascade removal of '{cb0['requested_package']}' would remove protected package(s): "
                        + ", ".join(f["target"] for f in cb0["brick_guard_findings"])
                    )
                else:
                    reason_msg = (
                        f"APT dependency simulation failed closed (rc={cb0.get('returncode')}) for "
                        f"'{cb0['requested_package']}': {cb0.get('error', 'unknown error')}"
                    )
            raise SuperPhreakError(
                category=ErrorCategory.BRICK_GUARD_BLOCKED,
                operation="ios_jb.remove_packages",
                message=f"Brick Guard blocked {total_blocked} protected dpkg package(s): {reason_msg}",
                details={"brick_guard": verdict.to_dict(), "transitive_cascade_blocked": cascade_blocked},
            )

        if not cascade_safe:
            rec = make_evidence(
                operation="ios_jb_remove_packages",
                subject={"kind": "ios_jb_device", "target": eff},
                normalized_result={
                    "target": eff,
                    "dry_run": False,
                    "tx_id": None,
                    "status": "no_safe_targets",
                    "removed_count": 0,
                    "failed_count": 0,
                    "skipped_blocked_count": total_blocked,
                    "transitive_cascade_blocked": cascade_blocked,
                    "simulated_transitive_removals": simulated_transitive_removals,
                    "results": [],
                },
                provider="superphreak-ios-jb",
                claim_basis=ClaimBasis.OBSERVED,
                coverage=CoverageStatus.COMPLETE,
                mutates_target=False,
            )
            self.ledger.save_evidence(rec)
            return rec

        def _expand_undo_actions(items: list[tuple[PlannedAction, list[str]]]) -> list[PlannedAction]:
            seen_pkgs: set[str] = set()
            expanded: list[PlannedAction] = []
            for main_act, col_pkgs in items:
                # Place collateral dependents BEFORE the main package so reverse-order Undo installs base library first.
                for j, cp in enumerate(col_pkgs, start=1):
                    if cp in seen_pkgs:
                        continue
                    seen_pkgs.add(cp)
                    expanded.append(
                        PlannedAction(
                            action_id=f"{main_act.action_id}.collateral#{j}",
                            os=DeviceOS.IOS_JB,
                            kind="jb_remove_dpkg",
                            target=cp,
                            parameters={"prefix": prefix},
                            revert_kind="jb_install_dpkg",
                            revert_parameters={
                                "prefix": prefix,
                                "identity_file": str(identity_file) if identity_file else None,
                            },
                            reason=f"Collateral APT dependency removed with '{main_act.target}'",
                        )
                    )
                if main_act.target not in seen_pkgs:
                    seen_pkgs.add(main_act.target)
                    expanded.append(main_act)
            return expanded

        tx_id = f"tx-{uuid.uuid4().hex[:12]}"
        tx_art = prepare_transaction_artifacts(
            tx_id=tx_id,
            device_id=eff,
            os_kind=DeviceOS.IOS_JB,
            actions=_expand_undo_actions(cascade_safe),
            transactions_root=self.ledger.transactions_dir,
        )

        results: list[dict[str, Any]] = []
        executed: list[tuple[PlannedAction, list[str]]] = []
        failed_count = 0
        for act, collateral in cascade_safe:
            cmd = f"DEBIAN_FRONTEND=noninteractive {_bin_path(prefix, 'apt-get')} remove -y {posix_sh_quote(act.target)}"
            try:
                _, out, _ = self.ssh.run_remote(
                    target, cmd, operation="ios_jb.remove_packages", port=port, identity_file=identity_file, timeout_s=120.0
                )
                executed.append((act, collateral))
                results.append(
                    {
                        "action_id": act.action_id,
                        "package": act.target,
                        "collateral_packages": collateral,
                        "status": "applied",
                        "output_tail": out[-300:],
                    }
                )
                for j, cp in enumerate(collateral, start=1):
                    results.append(
                        {
                            "action_id": f"{act.action_id}.collateral#{j}",
                            "package": cp,
                            "collateral_of": act.target,
                            "status": "applied",
                        }
                    )
            except SuperPhreakError as exc:
                failed_count += 1
                results.append({"action_id": act.action_id, "package": act.target, "status": "failed", "error": exc.message})

        if failed_count > 0:
            tx_art = prepare_transaction_artifacts(
                tx_id=tx_id,
                device_id=eff,
                os_kind=DeviceOS.IOS_JB,
                actions=_expand_undo_actions(executed),
                transactions_root=self.ledger.transactions_dir,
            )

        collateral_removed = sorted({cp for _, cols in executed for cp in cols})
        status = "completed" if failed_count == 0 else ("partial_failure" if executed else "failed")
        self.ledger.save_transaction(
            tx_id=tx_id,
            device_id=eff,
            os_name=DeviceOS.IOS_JB.value,
            status=status,
            undo_dir=Path(tx_art["tx_dir"]),
            plan=tx_art["manifest"],
            results=results,
        )
        rec = make_evidence(
            operation="ios_jb_remove_packages",
            subject={"kind": "ios_jb_device", "target": eff, "tx_id": tx_id},
            normalized_result={
                "target": eff,
                "dry_run": False,
                "tx_id": tx_id,
                "status": status,
                "removed_count": len(executed),
                "collateral_removed": collateral_removed,
                "failed_count": failed_count,
                "skipped_blocked_count": total_blocked,
                "transitive_cascade_blocked": cascade_blocked,
                "undo_artifacts": {"undo_sh": tx_art["undo_sh"], "undo_ps1": tx_art["undo_ps1"]},
                "results": results,
            },
            provider="superphreak-ios-jb",
            claim_basis=ClaimBasis.OBSERVED,
            coverage=CoverageStatus.COMPLETE if status == "completed" else CoverageStatus.PARTIAL,
            mutates_target=bool(executed),
        )
        self.ledger.save_evidence(rec)
        return rec

    def upgrade_dpkg_packages(
        self,
        target: str,
        *,
        dry_run: bool = True,
        port: int | None = None,
        identity_file: str | Path | None = None,
    ) -> EvidenceRecord:
        """Preview (`apt-get -s upgrade`) or execute (`apt-get -y upgrade`) jailbreak package updates."""
        eff = _effective_target(target, port, "ios_jb.upgrade_packages")
        topo = self.ssh.probe_topology(target, port=port, identity_file=identity_file)
        prefix = topo["prefix"]
        apt = _bin_path(prefix, "apt-get")
        cmd = f"DEBIAN_FRONTEND=noninteractive {apt} update && DEBIAN_FRONTEND=noninteractive {apt} {'-s' if dry_run else '-y'} upgrade"
        _, out, _ = self.ssh.run_remote(
            target, cmd, operation="ios_jb.upgrade_packages", port=port, identity_file=identity_file, timeout_s=180.0
        )
        upgradable = [m.group(1) for m in re.finditer(r"^Inst\s+([a-z0-9][a-z0-9+.-]+)", out, re.MULTILINE)]
        rec = make_evidence(
            operation="ios_jb_upgrade_packages",
            subject={"kind": "ios_jb_device", "target": eff},
            normalized_result={
                "target": eff,
                "dry_run": dry_run,
                "upgradable_count": len(upgradable),
                "upgradable_packages": upgradable,
                "output_tail": out[-1500:],
            },
            provider="superphreak-ios-jb",
            claim_basis=ClaimBasis.OBSERVED,
            coverage=CoverageStatus.COMPLETE,
            mutates_target=not dry_run,
        )
        self.ledger.save_evidence(rec)
        return rec

    def audit_apt_repos(
        self,
        target: str,
        *,
        port: int | None = None,
        identity_file: str | Path | None = None,
        _topo: dict[str, Any] | None = None,
        _persist: bool = True,
    ) -> EvidenceRecord:
        """Audit configured APT repositories for insecure http:// URIs, duplicates, and legacy dead sources."""
        eff = _effective_target(target, port, "ios_jb.audit_repos")
        topo = _topo or self.ssh.probe_topology(target, port=port, identity_file=identity_file)
        prefix = topo["prefix"]
        sources_dir = f"{prefix}/etc/apt/sources.list.d"
        # Use `find` instead of login-shell globs so zsh NOMATCH on Procursus/Dopamine never zeroes out .sources repos!
        _, out, _ = self.ssh.run_remote(
            target,
            f"{_bin_path(prefix, 'find')} {posix_sh_quote(sources_dir)} -maxdepth 1 -type f \\( -name '*.list' -o -name '*.sources' \\) -exec cat -- {{}} + 2>/dev/null || true",
            operation="ios_jb.audit_repos",
            port=port,
            identity_file=identity_file,
            allow_nonzero=True,
        )
        uris: list[str] = []
        for ln in out.splitlines():
            s = ln.strip()
            if not s or s.startswith("#"):
                continue
            if s.lower().startswith("uris:"):
                for tok in s.split(":", 1)[1].split():
                    if tok.startswith(("http://", "https://")):
                        uris.append(tok.rstrip("/"))
            elif s.startswith("deb "):
                parts = s.split()
                for tok in parts[1:]:
                    if tok.startswith(("http://", "https://")):
                        uris.append(tok.rstrip("/"))
                        break

        seen: set[str] = set()
        duplicates: list[str] = []
        insecure_http: list[str] = []
        for u in uris:
            if u in seen:
                duplicates.append(u)
            seen.add(u)
            if u.startswith("http://"):
                insecure_http.append(u)

        rec = make_evidence(
            operation="ios_jb_audit_repos",
            subject={"kind": "ios_jb_device", "target": eff},
            normalized_result={
                "target": eff,
                "sources_dir": sources_dir,
                "repo_count": len(seen),
                "repos": sorted(seen),
                "insecure_http_repos": sorted(set(insecure_http)),
                "duplicate_repos": sorted(set(duplicates)),
            },
            provider="superphreak-ios-jb",
            claim_basis=ClaimBasis.OBSERVED,
            coverage=CoverageStatus.COMPLETE,
            mutates_target=False,
        )
        if _persist:
            self.ledger.save_evidence(rec)
        return rec

    def backup_tweak_setup(
        self,
        target: str,
        *,
        output_path: Path | None = None,
        port: int | None = None,
        identity_file: str | Path | None = None,
    ) -> EvidenceRecord:
        """Export a portable JSON manifest of topology, APT repos, installed dpkg packages, and tweak states."""
        eff = _effective_target(target, port, "ios_jb.backup_setup")
        topo = self.ssh.probe_topology(target, port=port, identity_file=identity_file)
        repos = self.audit_apt_repos(target, port=port, identity_file=identity_file, _topo=topo, _persist=False).normalized_result
        pkgs = self.list_dpkg_packages(target, port=port, identity_file=identity_file).normalized_result
        tweaks = self.list_tweaks(target, port=port, identity_file=identity_file).normalized_result

        bundle = {
            "schema": "superphreak.ios_jb_setup_backup/v1",
            "captured_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "target": eff,
            "topology": topo,
            "repos": repos["repos"],
            "packages": pkgs["packages"],
            "tweaks": tweaks["tweaks"],
        }
        raw = (json.dumps(bundle, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        dest = output_path or (self.ledger.state_dir / "jb_backups" / f"jb-setup-{ts}-{uuid.uuid4().hex[:6]}.json")
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(raw)

        rec = make_evidence(
            operation="ios_jb_backup_setup",
            subject={"kind": "ios_jb_device", "target": eff},
            normalized_result={
                "target": eff,
                "backup_path": str(dest),
                "sha256": compute_sha256_bytes(raw),
                "repo_count": len(repos["repos"]),
                "package_count": pkgs["package_count"],
                "tweak_count": tweaks["tweak_count"],
            },
            provider="superphreak-ios-jb",
            claim_basis=ClaimBasis.OBSERVED,
            coverage=CoverageStatus.COMPLETE,
            mutates_target=False,
        )
        self.ledger.save_evidence(rec)
        return rec

    # =========================================================================
    # 5. ROOTLESS-SSV-SAFE LAUNCHDAEMON AUDIT & REVERSIBLE TOGGLE
    # =========================================================================

    def list_daemons(
        self,
        target: str,
        *,
        port: int | None = None,
        identity_file: str | Path | None = None,
    ) -> EvidenceRecord:
        """List running/disabled LaunchDaemons classified by Brick Guard (boot-critical vs safe optional)."""
        eff = _effective_target(target, port, "ios_jb.list_daemons")
        topo = self.ssh.probe_topology(target, port=port, identity_file=identity_file)
        prefix = topo["prefix"]
        _, out, _ = self.ssh.run_remote(
            target,
            f"{_bin_path(prefix, 'launchctl')} list 2>/dev/null || true",
            operation="ios_jb.list_daemons",
            port=port,
            identity_file=identity_file,
            allow_nonzero=True,
        )
        hard_low = {k.lower(): v for k, v in HARD_PROTECTED_JB_DAEMONS.items()}
        opt_low = {k.lower(): v for k, v in SAFE_OPTIONAL_JB_DAEMONS.items()}
        daemons: list[dict[str, Any]] = []
        for ln in out.splitlines():
            parts = ln.split()
            if len(parts) < 3 or parts[0] == "PID":
                continue
            pid_str, status_str, label = parts[0], parts[1], parts[2]
            lbl_low = label.lower()
            if lbl_low in hard_low:
                tier = "boot_critical_blocked"
                notes = hard_low[lbl_low]
            elif lbl_low in opt_low:
                tier = "safe_optional_telemetry"
                notes = opt_low[lbl_low]
            else:
                tier = "review_required"
                notes = ""
            daemons.append(
                {
                    "label": label,
                    "pid": int(pid_str) if pid_str.isdigit() else None,
                    "exit_status": status_str,
                    "brick_guard_tier": tier,
                    "notes": notes,
                }
            )
        daemons.sort(key=lambda d: (d["brick_guard_tier"] != "safe_optional_telemetry", d["label"]))
        rec = make_evidence(
            operation="ios_jb_list_daemons",
            subject={"kind": "ios_jb_device", "target": eff},
            normalized_result={
                "target": eff,
                "mode": topo["mode"],
                "daemon_count": len(daemons),
                "safe_optional_present": [d["label"] for d in daemons if d["brick_guard_tier"] == "safe_optional_telemetry"],
                "daemons": daemons,
            },
            provider="superphreak-ios-jb",
            claim_basis=ClaimBasis.OBSERVED,
            coverage=CoverageStatus.COMPLETE,
            mutates_target=False,
        )
        self.ledger.save_evidence(rec)
        return rec

    def toggle_daemon(
        self,
        target: str,
        label: str,
        *,
        enabled: bool,
        declared_capabilities: list[str] | None = None,
        port: int | None = None,
        identity_file: str | Path | None = None,
    ) -> EvidenceRecord:
        """Reversibly disable or enable a LaunchDaemon via native `launchctl disable|enable system/<label>` (rootless SSV safe!)."""
        eff = _effective_target(target, port, "ios_jb.toggle_daemon")
        if not isinstance(label, str) or not _DAEMON_RE.match(label) or ".." in label:
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="ios_jb.toggle_daemon",
                message=f"Invalid LaunchDaemon label '{label!r}'.",
            )
        if declared_capabilities is not None and (
            not isinstance(declared_capabilities, list) or not all(isinstance(c, str) for c in declared_capabilities)
        ):
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="ios_jb.toggle_daemon",
                message="declared_capabilities must be a list of strings.",
            )
        topo = self.ssh.probe_topology(target, port=port, identity_file=identity_file)
        prefix = topo["prefix"]

        act = PlannedAction(
            action_id="jb.daemon#1",
            os=DeviceOS.IOS_JB,
            kind="jb_disable_daemon" if not enabled else "jb_enable_daemon",
            target=label,
            parameters={"enabled": bool(enabled), "prefix": prefix},
            revert_kind="jb_toggle_daemon",
            revert_parameters={
                "enabled": not bool(enabled),
                "prefix": prefix,
                "identity_file": str(identity_file) if identity_file else None,
            },
            reason=f"{'Enable' if enabled else 'Disable'} LaunchDaemon '{label}' via launchctl override",
        )
        verdict = evaluate_actions([act], declared_capabilities=declared_capabilities)
        if not verdict.passed:
            raise SuperPhreakError(
                category=ErrorCategory.BRICK_GUARD_BLOCKED,
                operation="ios_jb.toggle_daemon",
                message=f"Brick Guard refused daemon change for '{label}': {verdict.findings[0].message}",
                details={"brick_guard": verdict.to_dict()},
            )

        tx_id = f"tx-{uuid.uuid4().hex[:12]}"
        tx_art = prepare_transaction_artifacts(
            tx_id=tx_id,
            device_id=eff,
            os_kind=DeviceOS.IOS_JB,
            actions=[act],
            transactions_root=self.ledger.transactions_dir,
        )

        subcmd = "enable" if enabled else "disable"
        lctl = _bin_path(prefix, "launchctl")
        cmd = f"{lctl} {subcmd} {posix_sh_quote(f'system/{label}')}"
        try:
            _, out, _ = self.ssh.run_remote(
                target, cmd, operation="ios_jb.toggle_daemon", port=port, identity_file=identity_file
            )
        except SuperPhreakError as exc:
            tx_art = prepare_transaction_artifacts(
                tx_id=tx_id, device_id=eff, os_kind=DeviceOS.IOS_JB, actions=[], transactions_root=self.ledger.transactions_dir
            )
            self.ledger.save_transaction(
                tx_id=tx_id,
                device_id=eff,
                os_name=DeviceOS.IOS_JB.value,
                status="failed",
                undo_dir=Path(tx_art["tx_dir"]),
                plan=tx_art["manifest"],
                results=[{"action_id": act.action_id, "status": "failed", "target": label, "error": exc.message}],
            )
            raise

        self.ledger.save_transaction(
            tx_id=tx_id,
            device_id=eff,
            os_name=DeviceOS.IOS_JB.value,
            status="completed",
            undo_dir=Path(tx_art["tx_dir"]),
            plan=tx_art["manifest"],
            results=[{"action_id": act.action_id, "status": "applied", "target": label}],
        )
        rec = make_evidence(
            operation="ios_jb_toggle_daemon",
            subject={"kind": "ios_jb_daemon", "target": eff, "label": label, "tx_id": tx_id},
            normalized_result={
                "target": eff,
                "label": label,
                "action": subcmd,
                "mode": topo["mode"],
                "tx_id": tx_id,
                "output": out.strip(),
                "undo_artifacts": {"undo_sh": tx_art["undo_sh"], "undo_ps1": tx_art["undo_ps1"]},
            },
            provider="superphreak-ios-jb",
            claim_basis=ClaimBasis.OBSERVED,
            coverage=CoverageStatus.COMPLETE,
            mutates_target=True,
        )
        self.ledger.save_evidence(rec)
        return rec

    # =========================================================================
    # 6. HONEST iCLEANER-CLASS STORAGE CLEANER (STRICT ALLOWLIST, ZERO USER DATA TOUCHED)
    # =========================================================================

    def deep_clean_jb(
        self,
        target: str,
        *,
        include_apt: bool = True,
        include_crashes: bool = True,
        include_app_caches: bool = False,
        dry_run: bool = True,
        port: int | None = None,
        identity_file: str | Path | None = None,
    ) -> EvidenceRecord:
        """Scan or clean strictly allowlisted jailbreak junk (APT .debs, CrashReporter .ips, opt-in app Caches/tmp)."""
        eff = _effective_target(target, port, "ios_jb.deep_clean")
        topo = self.ssh.probe_topology(target, port=port, identity_file=identity_file)
        prefix = topo["prefix"]
        apt_dir = f"{prefix}/var/cache/apt/archives"
        crash_dir = "/var/mobile/Library/Logs/CrashReporter"

        # 1. Measure APT .deb cache & crash logs
        apt_kb = 0
        crash_kb = 0
        rc_a, out_a, _ = self.ssh.run_remote(
            target, f"{_bin_path(prefix, 'du')} -ks {posix_sh_quote(apt_dir)} 2>/dev/null || true", operation="ios_jb.deep_clean", port=port, identity_file=identity_file, allow_nonzero=True
        )
        if rc_a == 0 and out_a.strip() and out_a.split()[0].isdigit():
            apt_kb = int(out_a.split()[0])

        rc_c, out_c, _ = self.ssh.run_remote(
            target, f"{_bin_path(prefix, 'du')} -ks {posix_sh_quote(crash_dir)} 2>/dev/null || true", operation="ios_jb.deep_clean", port=port, identity_file=identity_file, allow_nonzero=True
        )
        if rc_c == 0 and out_c.strip() and out_c.split()[0].isdigit():
            crash_kb = int(out_c.split()[0])

        # 2. Measure app container Library/Caches & tmp via `find` (zsh NOMATCH safe!)
        app_cache_targets: list[dict[str, Any]] = []
        _, app_out, _ = self.ssh.run_remote(
            target,
            f"{_bin_path(prefix, 'find')} /var/mobile/Containers/Data/Application -mindepth 2 -maxdepth 3 -type d "
            "\\( -path '*/Library/Caches' -o -name 'tmp' \\) -exec du -ks -- {} + 2>/dev/null || true",
            operation="ios_jb.deep_clean",
            port=port,
            identity_file=identity_file,
            allow_nonzero=True,
        )
        for ln in app_out.splitlines():
            parts = ln.strip().split(None, 1)
            if len(parts) == 2 and parts[0].isdigit():
                kb, p = int(parts[0]), parts[1].strip()
                if ".." not in p and _SAFE_APP_CACHE_RE.match(p) and kb > 0:
                    app_cache_targets.append({"path": p, "size_kb": kb, "size_mb": round(kb / 1024.0, 2)})
        app_cache_targets.sort(key=lambda x: -x["size_kb"])

        # 3. Audit candidate orphaned tweak preference plists (read-only, zsh NOMATCH safe!)
        _, pref_out, _ = self.ssh.run_remote(
            target,
            f"{_bin_path(prefix, 'find')} /var/mobile/Library/Preferences -maxdepth 1 -type f -name '*.plist' 2>/dev/null || true",
            operation="ios_jb.deep_clean",
            port=port,
            identity_file=identity_file,
            allow_nonzero=True,
        )
        non_apple_prefs = sorted(
            Path(ln.strip()).name
            for ln in pref_out.splitlines()
            if ln.strip().endswith(".plist") and not Path(ln.strip()).name.startswith("com.apple.")
        )

        reclaim_kb = (apt_kb if include_apt else 0) + (crash_kb if include_crashes else 0) + (
            sum(a["size_kb"] for a in app_cache_targets) if include_app_caches else 0
        )

        if dry_run:
            rec = make_evidence(
                operation="ios_jb_deep_clean",
                subject={"kind": "ios_jb_device", "target": eff},
                normalized_result={
                    "target": eff,
                    "dry_run": True,
                    "apt_cache_kb": apt_kb,
                    "crash_logs_kb": crash_kb,
                    "top_app_caches": app_cache_targets[:25],
                    "non_apple_preference_plists_count": len(non_apple_prefs),
                    "non_apple_preference_plists_sample": non_apple_prefs[:30],
                    "estimated_reclaimable_mb": round(reclaim_kb / 1024.0, 2),
                    "safety_note": "Strictly allowlisted caches/logs only; Photos, Messages, Notes, Keychain, and preference plists are never auto-deleted.",
                },
                provider="superphreak-ios-jb",
                claim_basis=ClaimBasis.OBSERVED,
                coverage=CoverageStatus.COMPLETE,
                mutates_target=False,
            )
            self.ledger.save_evidence(rec)
            return rec

        cleaned: list[str] = []
        errors: list[dict[str, str]] = []
        if include_apt:
            try:
                self.ssh.run_remote(
                    target,
                    f"{_bin_path(prefix, 'find')} {posix_sh_quote(apt_dir)} -maxdepth 1 -type f -name '*.deb' -exec rm -f -- {{}} +",
                    operation="ios_jb.deep_clean",
                    port=port,
                    identity_file=identity_file,
                )
                cleaned.append(f"{apt_dir}/*.deb")
            except SuperPhreakError as exc:
                errors.append({"target": apt_dir, "error": exc.message})

        if include_crashes:
            try:
                self.ssh.run_remote(
                    target,
                    f"{_bin_path(prefix, 'find')} {posix_sh_quote(crash_dir)} -maxdepth 1 -type f \\( -name '*.ips' -o -name '*.ips.synced' \\) -exec rm -f -- {{}} +",
                    operation="ios_jb.deep_clean",
                    port=port,
                    identity_file=identity_file,
                )
                cleaned.append(f"{crash_dir}/*.ips")
            except SuperPhreakError as exc:
                errors.append({"target": crash_dir, "error": exc.message})

        if include_app_caches:
            for item in app_cache_targets:
                cpath = item["path"]
                if ".." in cpath or not _SAFE_APP_CACHE_RE.match(cpath):
                    raise SuperPhreakError(
                        category=ErrorCategory.PATH_SAFETY_VIOLATION,
                        operation="ios_jb.deep_clean",
                        message=f"Refusing deletion outside allowlisted app cache container: '{cpath}'.",
                    )
                try:
                    self.ssh.run_remote(
                        target,
                        f"{_bin_path(prefix, 'find')} {posix_sh_quote(cpath)} -mindepth 1 -maxdepth 1 -exec rm -rf -- {{}} +",
                        operation="ios_jb.deep_clean",
                        port=port,
                        identity_file=identity_file,
                    )
                    cleaned.append(cpath)
                except SuperPhreakError as exc:
                    errors.append({"target": cpath, "error": exc.message})

        rec = make_evidence(
            operation="ios_jb_deep_clean",
            subject={"kind": "ios_jb_device", "target": eff},
            normalized_result={
                "target": eff,
                "dry_run": False,
                "cleaned_count": len(cleaned),
                "cleaned_targets": cleaned,
                "estimated_reclaimed_mb": round(reclaim_kb / 1024.0, 2),
                "errors": errors,
            },
            provider="superphreak-ios-jb",
            claim_basis=ClaimBasis.OBSERVED,
            coverage=CoverageStatus.COMPLETE if not errors else CoverageStatus.PARTIAL,
            mutates_target=bool(cleaned),
        )
        self.ledger.save_evidence(rec)
        return rec

    # =========================================================================
    # 7. MANAGED /etc/hosts TRACKER BLOCKER (DELIMITED, BACKUP + UNDO)
    # =========================================================================

    def manage_hosts_blocker(
        self,
        target: str,
        *,
        action: str = "audit",
        extra_domains: list[str] | None = None,
        port: int | None = None,
        identity_file: str | Path | None = None,
        _topo: dict[str, Any] | None = None,
        _persist: bool = True,
    ) -> EvidenceRecord:
        """Audit, apply, or cleanly restore a delimited SuperPhreak tracker block section in hosts."""
        eff = _effective_target(target, port, "ios_jb.hosts")
        if action not in {"audit", "apply", "restore"}:
            raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "ios_jb.hosts", "action must be 'audit', 'apply', or 'restore'.")
        topo = _topo or self.ssh.probe_topology(target, port=port, identity_file=identity_file)
        prefix = topo["prefix"]
        # Prefer <prefix>/etc/hosts on rootless/roothide when /etc/hosts is SSV read-only, else /etc/hosts
        hosts_path = "/etc/hosts"
        if prefix:
            rc_h, _, _ = self.ssh.run_remote(
                target,
                f"{_bin_path(prefix, 'test')} -w /etc/hosts",
                operation="ios_jb.hosts",
                port=port,
                identity_file=identity_file,
                allow_nonzero=True,
            )
            if rc_h != 0:
                hosts_path = f"{prefix}/etc/hosts"
        if ".." in hosts_path or not _SAFE_HOSTS_RE.match(hosts_path):
            raise SuperPhreakError(
                category=ErrorCategory.PATH_SAFETY_VIOLATION,
                operation="ios_jb.hosts",
                message=f"Refusing unexpected hosts path '{hosts_path!r}'.",
            )

        _, raw_hosts, _ = self.ssh.run_remote(
            target,
            f"{_bin_path(prefix, 'cat')} {posix_sh_quote(hosts_path)} 2>/dev/null || true",
            operation="ios_jb.hosts",
            port=port,
            identity_file=identity_file,
            allow_nonzero=True,
        )
        has_managed = _HOSTS_START in raw_hosts and _HOSTS_END in raw_hosts
        blocked_entries = sum(
            1 for ln in raw_hosts.splitlines() if ln.strip().startswith(("0.0.0.0 ", "127.0.0.1 ")) and "localhost" not in ln
        )

        if action == "audit":
            rec = make_evidence(
                operation="ios_jb_hosts_blocker",
                subject={"kind": "ios_jb_device", "target": eff},
                normalized_result={
                    "target": eff,
                    "action": "audit",
                    "hosts_path": hosts_path,
                    "has_superphreak_block": has_managed,
                    "blocked_domain_entries": blocked_entries,
                },
                provider="superphreak-ios-jb",
                claim_basis=ClaimBasis.OBSERVED,
                coverage=CoverageStatus.COMPLETE,
                mutates_target=False,
            )
            if _persist:
                self.ledger.save_evidence(rec)
            return rec

        # Strip any prior managed block cleanly without touching localhost or user entries
        kept_lines: list[str] = []
        in_block = False
        for ln in raw_hosts.splitlines():
            if ln.strip() == _HOSTS_START:
                in_block = True
                continue
            if ln.strip() == _HOSTS_END:
                in_block = False
                continue
            if not in_block:
                kept_lines.append(ln)

        domains: list[str] = []
        if action == "apply":
            dom_set = set(self.feeds.tracker_domains.keys())
            if extra_domains is not None:
                if not isinstance(extra_domains, list) or not all(isinstance(d, str) for d in extra_domains):
                    raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "ios_jb.hosts", "extra_domains must be a list of domain strings.")
                invalid_doms = []
                for d in extra_domains:
                    cd = d.strip().lower()
                    if _DOMAIN_RE.match(cd):
                        dom_set.add(cd)
                    else:
                        invalid_doms.append(d)
                if invalid_doms:
                    raise SuperPhreakError(
                        ErrorCategory.INVALID_REQUEST,
                        "ios_jb.hosts",
                        f"Invalid domain(s) in extra_domains: {invalid_doms}",
                    )
            domains = sorted(dom_set)
            kept_lines.append(_HOSTS_START)
            for dom in domains:
                kept_lines.append(f"0.0.0.0 {dom}")
            kept_lines.append(_HOSTS_END)

        new_content = "\n".join(kept_lines).rstrip("\n") + "\n"
        # Save local backup of original hosts file
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        bkp_path = self.ledger.state_dir / "jb_backups" / f"hosts-{ts}-{uuid.uuid4().hex[:6]}.bak"
        bkp_path.parent.mkdir(parents=True, exist_ok=True)
        bkp_path.write_text(raw_hosts, encoding="utf-8")

        act = PlannedAction(
            action_id="jb.hosts#1",
            os=DeviceOS.IOS_JB,
            kind="jb_update_hosts",
            target=hosts_path,
            parameters={"action": action, "domain_count": len(domains), "prefix": prefix},
            revert_kind="jb_restore_hosts",
            revert_parameters={
                "hosts_path": hosts_path,
                "prefix": prefix,
                "identity_file": str(identity_file) if identity_file else None,
            },
            reason=f"{action} SuperPhreak managed hosts tracker blocklist",
        )
        tx_id = f"tx-{uuid.uuid4().hex[:12]}"
        tx_art = prepare_transaction_artifacts(
            tx_id=tx_id,
            device_id=eff,
            os_kind=DeviceOS.IOS_JB,
            actions=[act] if action == "apply" else [],
            transactions_root=self.ledger.transactions_dir,
        )

        # Stream hosts bytes via SSH stdin (never argv!) so 100k+ synced feed domains never hit Windows WinError 206 / ARG_MAX.
        tmp_hosts = hosts_path + ".superphreak.tmp"
        write_cmd = (
            f"{_bin_path(prefix, 'cat')} > {posix_sh_quote(tmp_hosts)} "
            f"&& {_bin_path(prefix, 'chmod')} 644 {posix_sh_quote(tmp_hosts)} "
            f"&& {_bin_path(prefix, 'mv')} -f {posix_sh_quote(tmp_hosts)} {posix_sh_quote(hosts_path)} && echo OK"
        )
        try:
            _, w_out, _ = self.ssh.run_remote(
                target,
                write_cmd,
                operation="ios_jb.hosts",
                port=port,
                identity_file=identity_file,
                input_bytes=new_content.encode("utf-8"),
                timeout_s=60.0,
            )
            verified = "OK" in w_out
        except SuperPhreakError as exc:
            tx_art = prepare_transaction_artifacts(
                tx_id=tx_id, device_id=eff, os_kind=DeviceOS.IOS_JB, actions=[], transactions_root=self.ledger.transactions_dir
            )
            self.ledger.save_transaction(
                tx_id=tx_id,
                device_id=eff,
                os_name=DeviceOS.IOS_JB.value,
                status="failed",
                undo_dir=Path(tx_art["tx_dir"]),
                plan=tx_art["manifest"],
                results=[{"action_id": act.action_id, "status": "failed", "target": hosts_path, "error": exc.message}],
            )
            raise
        status = "completed" if verified else "partial_failure"
        self.ledger.save_transaction(
            tx_id=tx_id,
            device_id=eff,
            os_name=DeviceOS.IOS_JB.value,
            status=status,
            undo_dir=Path(tx_art["tx_dir"]),
            plan=tx_art["manifest"],
            results=[{"action_id": act.action_id, "status": "applied" if verified else "unverified", "target": hosts_path}],
        )
        rec = make_evidence(
            operation="ios_jb_hosts_blocker",
            subject={"kind": "ios_jb_device", "target": eff, "tx_id": tx_id},
            normalized_result={
                "target": eff,
                "action": action,
                "hosts_path": hosts_path,
                "domains_written": len(domains),
                "verified": verified,
                "local_backup_path": str(bkp_path),
                "tx_id": tx_id,
                "undo_artifacts": {"undo_sh": tx_art["undo_sh"], "undo_ps1": tx_art["undo_ps1"]},
            },
            provider="superphreak-ios-jb",
            claim_basis=ClaimBasis.OBSERVED,
            coverage=CoverageStatus.COMPLETE if verified else CoverageStatus.PARTIAL,
            mutates_target=True,
        )
        self.ledger.save_evidence(rec)
        return rec

    # =========================================================================
    # 8. CHOICY PER-APP TWEAK INJECTION AUDIT & TOGGLE (BANKING / BATTERY)
    # =========================================================================

    def audit_or_toggle_choicy(
        self,
        target: str,
        *,
        disable_injection_for: str | None = None,
        enable_injection_for: str | None = None,
        port: int | None = None,
        identity_file: str | Path | None = None,
    ) -> EvidenceRecord:
        """Audit Choicy per-app tweak-injection rules or cleanly disable/re-enable injection for one app bundle ID."""
        eff = _effective_target(target, port, "ios_jb.choicy")
        if disable_injection_for is not None and not isinstance(disable_injection_for, str):
            raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "ios_jb.choicy", "disable_injection_for must be a string.")
        if enable_injection_for is not None and not isinstance(enable_injection_for, str):
            raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "ios_jb.choicy", "enable_injection_for must be a string.")
        if disable_injection_for and enable_injection_for:
            raise SuperPhreakError(
                ErrorCategory.INVALID_REQUEST,
                "ios_jb.choicy",
                "Provide either disable_injection_for or enable_injection_for, not both.",
            )

        topo = self.ssh.probe_topology(target, port=port, identity_file=identity_file)
        prefix = topo["prefix"]
        rc, b64_raw, _ = self.ssh.run_remote(
            target,
            f"{_bin_path(prefix, 'base64')} < {posix_sh_quote(_CHOICY_PLIST)} 2>/dev/null || true",
            operation="ios_jb.choicy",
            port=port,
            identity_file=identity_file,
            allow_nonzero=True,
        )
        existed_before = bool(rc == 0 and b64_raw.strip())
        plist_data: dict[str, Any] = {}
        if existed_before:
            try:
                loaded = plistlib.loads(base64.b64decode("".join(b64_raw.split())))
                if isinstance(loaded, dict):
                    plist_data = loaded
            except Exception as exc:
                raise SuperPhreakError(
                    ErrorCategory.UNREADABLE_OUTPUT, "ios_jb.choicy", f"Could not parse Choicy plist: {exc}"
                ) from exc

        app_settings = plist_data.get("appSettings")
        if not isinstance(app_settings, dict):
            app_settings = {}

        if not disable_injection_for and not enable_injection_for:
            disabled_apps = sorted(
                bid for bid, cfg in app_settings.items() if isinstance(cfg, dict) and cfg.get("tweakInjectionDisabled") is True
            )
            rec = make_evidence(
                operation="ios_jb_choicy",
                subject={"kind": "ios_jb_device", "target": eff},
                normalized_result={
                    "target": eff,
                    "choicy_plist_present": existed_before,
                    "disabled_injection_count": len(disabled_apps),
                    "disabled_injection_bundles": disabled_apps,
                },
                provider="superphreak-ios-jb",
                claim_basis=ClaimBasis.OBSERVED,
                coverage=CoverageStatus.COMPLETE,
                mutates_target=False,
            )
            self.ledger.save_evidence(rec)
            return rec

        bundle_id = (disable_injection_for or enable_injection_for or "").strip()
        disable_flag = bool(disable_injection_for)
        tx_id = f"tx-{uuid.uuid4().hex[:12]}"
        per_tx_backup = f"{_CHOICY_PLIST}.superphreak.{tx_id}.bak"
        act = PlannedAction(
            action_id="jb.choicy#1",
            os=DeviceOS.IOS_JB,
            kind="jb_choicy_toggle",
            target=bundle_id,
            parameters={"tweak_injection_disabled": disable_flag, "prefix": prefix},
            revert_kind="jb_restore_choicy",
            revert_parameters={
                "existed_before": existed_before,
                "backup_path": per_tx_backup if existed_before else None,
                "prefix": prefix,
                "identity_file": str(identity_file) if identity_file else None,
            },
            reason=f"{'Disable' if disable_flag else 'Re-enable'} tweak injection via Choicy for '{bundle_id}'",
        )
        verdict = evaluate_actions([act])
        if not verdict.passed:
            raise SuperPhreakError(
                category=ErrorCategory.BRICK_GUARD_BLOCKED,
                operation="ios_jb.choicy",
                message=verdict.findings[0].message,
                details={"brick_guard": verdict.to_dict()},
            )

        raw_existing_entry = app_settings.get(bundle_id)
        if raw_existing_entry is not None and not isinstance(raw_existing_entry, dict):
            raise SuperPhreakError(
                category=ErrorCategory.UNREADABLE_OUTPUT,
                operation="ios_jb.choicy",
                message=f"Existing Choicy appSettings entry for '{bundle_id}' is not a dictionary.",
            )

        # Back up original Choicy plist to a per-transaction path so sequential toggles never clobber prior Undo snapshots!
        if existed_before:
            self.ssh.run_remote(
                target,
                f"{_bin_path(prefix, 'cp')} -p {posix_sh_quote(_CHOICY_PLIST)} {posix_sh_quote(per_tx_backup)}",
                operation="ios_jb.choicy",
                port=port,
                identity_file=identity_file,
            )

        tx_art = prepare_transaction_artifacts(
            tx_id=tx_id,
            device_id=eff,
            os_kind=DeviceOS.IOS_JB,
            actions=[act],
            transactions_root=self.ledger.transactions_dir,
        )

        entry = dict(raw_existing_entry or {})
        entry["tweakInjectionDisabled"] = disable_flag
        app_settings[bundle_id] = entry
        plist_data["appSettings"] = app_settings
        new_bytes = plistlib.dumps(plist_data, fmt=plistlib.FMT_BINARY)
        tmp_plist = f"{_CHOICY_PLIST}.{tx_id}.tmp"
        # Stream binary plist via stdin, keep 644 permissions and preserve mobile:mobile ownership when running as root!
        write_cmd = (
            f"{_bin_path(prefix, 'cat')} > {posix_sh_quote(tmp_plist)} "
            f"&& {_bin_path(prefix, 'chmod')} 644 {posix_sh_quote(tmp_plist)} "
            f"&& (if [ \"$({_bin_path(prefix, 'id')} -u)\" = \"0\" ]; then {_bin_path(prefix, 'chown')} mobile:mobile {posix_sh_quote(tmp_plist)} 2>/dev/null || true; fi) "
            f"&& {_bin_path(prefix, 'mv')} -f {posix_sh_quote(tmp_plist)} {posix_sh_quote(_CHOICY_PLIST)} && echo OK"
        )
        try:
            _, out, _ = self.ssh.run_remote(
                target,
                write_cmd,
                operation="ios_jb.choicy",
                port=port,
                identity_file=identity_file,
                input_bytes=new_bytes,
            )
            verified = "OK" in out
        except SuperPhreakError as exc:
            tx_art = prepare_transaction_artifacts(
                tx_id=tx_id, device_id=eff, os_kind=DeviceOS.IOS_JB, actions=[], transactions_root=self.ledger.transactions_dir
            )
            self.ledger.save_transaction(
                tx_id=tx_id,
                device_id=eff,
                os_name=DeviceOS.IOS_JB.value,
                status="failed",
                undo_dir=Path(tx_art["tx_dir"]),
                plan=tx_art["manifest"],
                results=[{"action_id": act.action_id, "status": "failed", "target": bundle_id, "error": exc.message}],
            )
            raise
        status = "completed" if verified else "partial_failure"
        self.ledger.save_transaction(
            tx_id=tx_id,
            device_id=eff,
            os_name=DeviceOS.IOS_JB.value,
            status=status,
            undo_dir=Path(tx_art["tx_dir"]),
            plan=tx_art["manifest"],
            results=[{"action_id": act.action_id, "status": "applied" if verified else "unverified", "target": bundle_id}],
        )
        rec = make_evidence(
            operation="ios_jb_choicy",
            subject={"kind": "ios_jb_device", "target": eff, "tx_id": tx_id},
            normalized_result={
                "target": eff,
                "bundle_id": bundle_id,
                "tweak_injection_disabled": disable_flag,
                "verified": verified,
                "tx_id": tx_id,
                "undo_artifacts": {"undo_sh": tx_art["undo_sh"], "undo_ps1": tx_art["undo_ps1"]},
            },
            provider="superphreak-ios-jb",
            claim_basis=ClaimBasis.OBSERVED,
            coverage=CoverageStatus.COMPLETE if verified else CoverageStatus.PARTIAL,
            mutates_target=True,
        )
        self.ledger.save_evidence(rec)
        return rec

    # =========================================================================
    # 9. EXPLICIT POWER / MAINTENANCE ACTIONS (RESPRING, UICACHE, USERSPACE REBOOT)
    # =========================================================================

    def power_action(
        self,
        target: str,
        action: str,
        *,
        port: int | None = None,
        identity_file: str | Path | None = None,
        _topo: dict[str, Any] | None = None,
        _persist: bool = True,
    ) -> EvidenceRecord:
        """Execute an explicit jailbreak maintenance action: respring, uicache, or userspace_reboot."""
        eff = _effective_target(target, port, "ios_jb.power")
        if action not in {"respring", "uicache", "userspace_reboot"}:
            raise SuperPhreakError(
                ErrorCategory.INVALID_REQUEST,
                "ios_jb.power",
                "action must be 'respring', 'uicache', or 'userspace_reboot'.",
            )
        topo = _topo or self.ssh.probe_topology(target, port=port, identity_file=identity_file)
        prefix = topo["prefix"]
        if action == "respring":
            cmd = f"{_bin_path(prefix, 'sbreload')} || {_bin_path(prefix, 'killall')} -9 SpringBoard"
        elif action == "uicache":
            cmd = f"{_bin_path(prefix, 'uicache')} -a"
        else:
            cmd = f"{_bin_path(prefix, 'launchctl')} reboot userspace"

        _, out, _ = self.ssh.run_remote(
            target, cmd, operation="ios_jb.power", port=port, identity_file=identity_file, timeout_s=45.0
        )
        rec = make_evidence(
            operation="ios_jb_power_action",
            subject={"kind": "ios_jb_device", "target": eff},
            normalized_result={"target": eff, "action": action, "mode": topo["mode"], "output": out.strip()},
            provider="superphreak-ios-jb",
            claim_basis=ClaimBasis.OBSERVED,
            coverage=CoverageStatus.COMPLETE,
            mutates_target=True,
        )
        if _persist:
            self.ledger.save_evidence(rec)
        return rec
