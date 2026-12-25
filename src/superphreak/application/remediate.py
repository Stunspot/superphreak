"""Plan (dry-run + Brick Guard), Snapshot + Undo Script, Execute + Verify, and Rollback workflows."""

from __future__ import annotations

import re
import uuid
from pathlib import Path
from typing import Any, Callable

from superphreak.domain.brick_guard import evaluate_actions
from superphreak.domain.errors import ErrorCategory, SuperPhreakError
from superphreak.domain.evidence import ClaimBasis, CoverageStatus, EvidenceRecord, make_evidence
from superphreak.domain.models import DeviceOS, PlannedAction
from superphreak.domain.profiles import DeviceManifest
from superphreak.domain.recipes import get_recipe
from superphreak.ledger.store import EvidenceLedger
from superphreak.ledger.transactions import prepare_transaction_artifacts
from superphreak.parsers.ios_mobileconfig import write_dns_mobileconfig
from superphreak.providers.adb_provider import AdbProvider, _validate_pkg
from superphreak.providers.ios_provider import IosProvider
from superphreak.providers.ssh_ios_provider import SshIosProvider, posix_sh_quote


def _query_live_device_packages(
    os_kind: DeviceOS,
    device_id: str,
    *,
    adb: AdbProvider | None,
    ios: IosProvider | None,
) -> tuple[set[str] | None, set[str] | None]:
    """Query live (installed_packages, enabled_packages) so absent bloat is skipped and disabled launchers don't bypass Brick Guard."""
    if os_kind == DeviceOS.ANDROID and adb is not None:
        pkgs = adb.list_packages(device_id, scope="all")
        installed = {p.package_id for p in pkgs}
        enabled = {p.package_id for p in pkgs if p.enabled is True}
        return installed, enabled
    if os_kind == DeviceOS.IOS and ios is not None:
        installed = {str(a["bundle_id"]) for a in ios.list_apps(device_id, app_type="Any")}
        return installed, installed
    return None, None


def plan_remediation(
    manifest: DeviceManifest,
    *,
    installed_packages: set[str] | None = None,
    enabled_packages: set[str] | None = None,
    device_id: str | None = None,
    adb: AdbProvider | None = None,
    ios: IosProvider | None = None,
    ledger: EvidenceLedger | None = None,
) -> EvidenceRecord:
    """Expand a declarative manifest, pass every action through Brick Guard, and emit a dry-run plan."""
    store = ledger or EvidenceLedger()
    resolved_installed = installed_packages
    resolved_enabled = enabled_packages
    limitations: list[str] = []
    if resolved_installed is None and device_id is not None:
        adb_prov = adb or (AdbProvider() if manifest.os == DeviceOS.ANDROID else None)
        ios_prov = ios or (IosProvider() if manifest.os == DeviceOS.IOS else None)
        try:
            resolved_installed, resolved_enabled = _query_live_device_packages(
                manifest.os, device_id, adb=adb_prov, ios=ios_prov
            )
        except SuperPhreakError as exc:
            limitations.append(
                f"Live device package query skipped during offline dry-run ({exc.category.value}: {exc.message}); "
                "plan reflects full manifest scope."
            )

    actions = manifest.expand_actions(installed_packages=resolved_installed)
    verdict = evaluate_actions(
        actions,
        declared_capabilities=manifest.declared_capabilities,
        installed_packages=resolved_installed,
        enabled_packages=resolved_enabled,
        custom_protected=set(manifest.protected_packages),
    )

    manual_guides: list[dict[str, Any]] = []
    for rid in manifest.recipes:
        r = get_recipe(rid)
        if r and r.manual_steps and (r.reversibility == "guided_manual" or not r.operations):
            manual_guides.append({"recipe_id": r.recipe_id, "title": r.title, "steps": list(r.manual_steps)})

    normalized = {
        "manifest_name": manifest.name,
        "os": manifest.os.value,
        "device_id": device_id,
        "dry_run": True,
        "live_packages_checked": resolved_installed is not None,
        "brick_guard": verdict.to_dict(),
        "manual_guides": manual_guides,
    }
    rec = make_evidence(
        operation="plan_remediation",
        subject={"kind": f"{manifest.os.value}_plan", "manifest": manifest.name, "device_id": device_id},
        normalized_result=normalized,
        provider="superphreak-planner",
        claim_basis=ClaimBasis.DERIVED,
        coverage=CoverageStatus.COMPLETE if not limitations else CoverageStatus.PARTIAL,
        mutates_target=False,
        limitations=limitations,
    )
    store.save_evidence(rec)
    return rec


def _execute_single_action(
    action: PlannedAction,
    *,
    device_id: str,
    adb: AdbProvider | None,
    ios: IosProvider | None,
    profiles_dir: Path,
) -> dict[str, Any]:
    if action.kind == "manual_guided" or not action.mutates_target:
        return {"action_id": action.action_id, "status": "manual_guided", "verified": False}

    if action.os == DeviceOS.ANDROID:
        if adb is None:
            raise SuperPhreakError(
                category=ErrorCategory.CAPABILITY_UNAVAILABLE,
                operation="remediate.execute",
                message="Android ADB provider required to apply Android actions.",
            )
        if action.kind == "disable_package":
            res = adb.disable_package(device_id, action.target, user=int(action.parameters.get("user", 0)))
        elif action.kind == "enable_package":
            res = adb.enable_package(device_id, action.target, user=int(action.parameters.get("user", 0)))
        elif action.kind == "uninstall_user0":
            res = adb.uninstall_user0(device_id, action.target, user=int(action.parameters.get("user", 0)))
        elif action.kind == "install_existing":
            res = adb.install_existing(device_id, action.target, user=int(action.parameters.get("user", 0)))
        elif action.kind == "set_setting":
            ns = str(action.parameters["namespace"])
            key = str(action.parameters.get("key", action.target))
            val = str(action.parameters["value"])
            res = adb.write_setting(device_id, ns, key, val)
        elif action.kind == "set_appop":
            res = adb.set_appop(
                device_id,
                action.target,
                str(action.parameters["op"]),
                str(action.parameters.get("mode", "ignore")),
            )
        elif action.kind == "set_display_density":
            res = adb.set_display_density(device_id, str(action.parameters.get("density", "reset")))
        elif action.kind == "trim_caches":
            res = adb.trim_caches(device_id, str(action.parameters.get("target_free_bytes", "10G")))
        else:
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="remediate.execute",
                message=f"Unsupported Android action kind '{action.kind}'.",
            )
        verified = bool(res.get("verified"))
        return {
            "action_id": action.action_id,
            "kind": action.kind,
            "target": action.target,
            "status": "applied" if verified else "unverified",
            "result": res,
            "verified": verified,
        }

    if action.os == DeviceOS.IOS:
        if ios is None:
            raise SuperPhreakError(
                category=ErrorCategory.CAPABILITY_UNAVAILABLE,
                operation="remediate.execute",
                message="iOS pymobiledevice3 provider required to apply iOS USB actions.",
            )
        if action.kind == "install_ios_profile":
            preset = action.parameters.get("preset")
            root = profiles_dir.resolve()
            root.mkdir(parents=True, exist_ok=True)
            out_file = (root / f"{action.target}.mobileconfig").resolve()
            if not out_file.is_relative_to(root):
                raise SuperPhreakError(
                    category=ErrorCategory.PATH_SAFETY_VIOLATION,
                    operation="remediate.execute",
                    message=f"Unsafe profile destination derived from target '{action.target}'.",
                )
            write_dns_mobileconfig(
                out_file,
                preset=preset,
                doh_url=None if preset else action.parameters.get("doh_url"),
                dot_hostname=None if preset else action.parameters.get("dot_hostname"),
            )
            res = ios.install_profile(device_id, out_file)
            verified = bool(res.get("verified"))
            return {
                "action_id": action.action_id,
                "kind": action.kind,
                "target": action.target,
                "status": "applied" if verified else "unverified",
                "profile_path": str(out_file),
                "result": res,
                "verified": verified,
            }
        if action.kind == "remove_ios_profile":
            res = ios.remove_profile(device_id, action.target)
            verified = bool(res.get("verified"))
            return {
                "action_id": action.action_id,
                "kind": action.kind,
                "target": action.target,
                "status": "applied" if verified else "unverified",
                "result": res,
                "verified": verified,
            }
        if action.kind == "uninstall_ios_app":
            res = ios.uninstall_app(device_id, action.target)
            verified = bool(res.get("verified"))
            return {
                "action_id": action.action_id,
                "kind": action.kind,
                "target": action.target,
                "status": "applied" if verified else "unverified",
                "result": res,
                "verified": verified,
            }

    raise SuperPhreakError(
        category=ErrorCategory.INVALID_REQUEST,
        operation="remediate.execute",
        message=f"Unsupported action '{action.kind}' for OS '{action.os.value}'.",
    )


def apply_remediation(
    manifest: DeviceManifest,
    *,
    device_id: str,
    adb: AdbProvider | None = None,
    ios: IosProvider | None = None,
    ledger: EvidenceLedger | None = None,
    installed_packages: set[str] | None = None,
    enabled_packages: set[str] | None = None,
    skip_blocked: bool = False,
) -> EvidenceRecord:
    """Apply a Brick-Guard-verified manifest after querying live packages and writing Undo scripts first."""
    store = ledger or EvidenceLedger()
    adb_prov = adb or (AdbProvider() if manifest.os == DeviceOS.ANDROID else None)
    ios_prov = ios or (IosProvider() if manifest.os == DeviceOS.IOS else None)

    resolved_installed = installed_packages
    resolved_enabled = enabled_packages
    if resolved_installed is None:
        resolved_installed, resolved_enabled = _query_live_device_packages(
            manifest.os, device_id, adb=adb_prov, ios=ios_prov
        )

    actions = manifest.expand_actions(installed_packages=resolved_installed)
    verdict = evaluate_actions(
        actions,
        declared_capabilities=manifest.declared_capabilities,
        installed_packages=resolved_installed,
        enabled_packages=resolved_enabled,
        custom_protected=set(manifest.protected_packages),
    )

    if not verdict.passed and not skip_blocked:
        raise SuperPhreakError(
            category=ErrorCategory.BRICK_GUARD_BLOCKED,
            operation="apply_remediation",
            message=(
                f"Brick Guard blocked {len(verdict.blocked_actions)} action(s) to protect boot integrity "
                "or declared capabilities. Fix the manifest or pass skip_blocked=True to run only safe actions."
            ),
            details={"brick_guard": verdict.to_dict()},
        )

    executable = [a for a in verdict.safe_actions if a.mutates_target]

    # 1. Capture exact pre-mutation setting and AppOp values without swallowing provider errors.
    prior_settings: dict[str, str | None] = {}
    prior_appops: dict[str, str | None] = {}
    if manifest.os == DeviceOS.ANDROID and adb_prov is not None:
        for act in executable:
            if act.kind == "set_setting":
                ns = str(act.parameters["namespace"])
                key = str(act.parameters.get("key", act.target))
                prior_settings[f"{ns}/{key}"] = adb_prov.read_setting(device_id, ns, key)
            elif act.kind == "set_appop":
                op = str(act.parameters["op"])
                prior_appops[f"{act.target}/{op}"] = adb_prov.read_appop(device_id, act.target, op)

    # 2. Write pre-flight standalone undo.sh, undo.ps1, and transaction.json BEFORE touching the phone.
    tx_id = f"tx-{uuid.uuid4().hex[:12]}"
    tx_artifacts = prepare_transaction_artifacts(
        tx_id=tx_id,
        device_id=device_id,
        os_kind=manifest.os,
        actions=executable,
        transactions_root=store.transactions_dir,
        prior_settings=prior_settings,
        prior_appops=prior_appops,
    )

    # 3. Execute verified safe actions one by one, retaining partial progress if any step fails.
    results: list[dict[str, Any]] = []
    executed_actions: list[PlannedAction] = []
    failed_count = 0
    unverified_count = 0
    for act in executable:
        try:
            outcome = _execute_single_action(
                act,
                device_id=device_id,
                adb=adb_prov,
                ios=ios_prov,
                profiles_dir=store.profiles_dir,
            )
            results.append(outcome)
            if outcome["status"] in {"applied", "unverified"}:
                executed_actions.append(act)
            if outcome["status"] == "unverified":
                unverified_count += 1
        except SuperPhreakError as exc:
            failed_count += 1
            results.append(
                {
                    "action_id": act.action_id,
                    "kind": act.kind,
                    "target": act.target,
                    "status": "failed",
                    "verified": False,
                    "error": exc.message,
                    "category": exc.category.value,
                }
            )

    # 4. If any action failed, refresh standalone Undo scripts strictly to actions that actually touched the phone.
    if failed_count > 0:
        tx_artifacts = prepare_transaction_artifacts(
            tx_id=tx_id,
            device_id=device_id,
            os_kind=manifest.os,
            actions=executed_actions,
            transactions_root=store.transactions_dir,
            prior_settings=prior_settings,
            prior_appops=prior_appops,
        )

    applied_count = sum(1 for r in results if r["status"] == "applied")
    if failed_count == 0 and unverified_count == 0:
        status = "completed"
    elif applied_count > 0 or unverified_count > 0:
        status = "partial_failure"
    else:
        status = "failed"

    store.save_transaction(
        tx_id=tx_id,
        device_id=device_id,
        os_name=manifest.os.value,
        status=status,
        undo_dir=Path(tx_artifacts["tx_dir"]),
        plan=tx_artifacts["manifest"],
        results=results,
    )

    normalized = {
        "tx_id": tx_id,
        "device_id": device_id,
        "os": manifest.os.value,
        "status": status,
        "applied_count": applied_count,
        "unverified_count": unverified_count,
        "failed_count": failed_count,
        "skipped_blocked_count": len(verdict.blocked_actions),
        "undo_artifacts": {
            "tx_dir": tx_artifacts["tx_dir"],
            "undo_sh": tx_artifacts["undo_sh"],
            "undo_ps1": tx_artifacts["undo_ps1"],
            "transaction_json": tx_artifacts["transaction_json"],
        },
        "results": results,
    }
    rec = make_evidence(
        operation="apply_remediation",
        subject={"kind": f"{manifest.os.value}_device", "device_id": device_id, "tx_id": tx_id},
        normalized_result=normalized,
        provider=f"superphreak-{manifest.os.value}",
        claim_basis=ClaimBasis.OBSERVED,
        coverage=CoverageStatus.COMPLETE if status == "completed" else CoverageStatus.PARTIAL,
        mutates_target=True,
    )
    store.save_evidence(rec)
    return rec


def undo_transaction(
    tx_id: str,
    *,
    action_ids: list[str] | None = None,
    adb: AdbProvider | None = None,
    ios: IosProvider | None = None,
    ssh_ios: SshIosProvider | None = None,
    ledger: EvidenceLedger | None = None,
    progress_cb: Callable[[int, int, str, str], None] | None = None,
) -> EvidenceRecord:
    """Replay paired revert actions in reverse order — for an entire checkpoint OR specific action_ids."""
    store = ledger or EvidenceLedger()
    tx = store.get_transaction(tx_id)
    os_kind = DeviceOS(tx["os"])
    device_id = str(tx["device_id"])
    adb_prov = adb or (AdbProvider() if os_kind == DeviceOS.ANDROID else None)
    ios_prov = ios or (IosProvider() if os_kind == DeviceOS.IOS else None)
    ssh_prov = ssh_ios or (SshIosProvider() if os_kind == DeviceOS.IOS_JB else None)

    plan = dict(tx["plan"] or {})
    prior_settings: dict[str, str | None] = plan.get("prior_settings") or {}
    prior_appops: dict[str, str | None] = plan.get("prior_appops") or {}
    raw_actions = list(plan.get("actions") or [])
    already_restored: set[str] = {str(x) for x in (plan.get("restored_action_ids") or [])}

    # Only revert actions that actually ran (applied or unverified), never failed/unexecuted ones.
    recorded_results = tx.get("results") or []
    has_recorded_results = isinstance(recorded_results, list) and len(recorded_results) > 0
    executed_ids = {
        str(r.get("action_id"))
        for r in recorded_results
        if r.get("status") in {"applied", "unverified"}
    }

    all_revertible_ids = {
        str(raw.get("action_id"))
        for raw in raw_actions
        if raw.get("revert_kind") and (not has_recorded_results or str(raw.get("action_id")) in executed_ids)
    }
    # Legacy pre-v0.6.1 rolled_back checkpoints lacked restored_action_ids; treat all revertible IDs as restored.
    if str(tx.get("status") or "") == "rolled_back":
        already_restored |= all_revertible_ids

    requested_ids: set[str] | None = None
    if action_ids is not None:
        if not isinstance(action_ids, list) or not action_ids or not all(isinstance(a, str) and a.strip() for a in action_ids):
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="undo_transaction",
                message="action_ids must be a non-empty list of action IDs.",
            )
        requested_ids = {a.strip() for a in action_ids}
        unknown_ids = sorted(requested_ids - (all_revertible_ids | already_restored))
        if unknown_ids:
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="undo_transaction",
                message=f"Unknown action_id(s) for transaction '{tx_id}': {', '.join(unknown_ids)}.",
            )

    eligible_actions = [
        raw
        for raw in reversed(raw_actions)
        if raw.get("revert_kind")
        and (not has_recorded_results or str(raw.get("action_id")) in executed_ids)
        and str(raw.get("action_id")) not in already_restored
        and (requested_ids is None or str(raw.get("action_id")) in requested_ids)
    ]

    rollback_results: list[dict[str, Any]] = []
    failures = 0
    unverified_count = 0
    total_to_revert = len(eligible_actions)

    for idx, raw in enumerate(eligible_actions, start=1):
        rk = raw.get("revert_kind")
        rp = dict(raw.get("revert_parameters") or {})
        target = str(raw["target"])
        if progress_cb is not None:
            progress_cb(idx - 1, total_to_revert, target, "restoring")
        try:
            if os_kind == DeviceOS.ANDROID:
                assert adb_prov is not None
                if rk == "enable_package":
                    res = adb_prov.enable_package(device_id, target, user=int(rp.get("user", 0)))
                elif rk == "install_existing":
                    res = adb_prov.install_existing(device_id, target, user=int(rp.get("user", 0)))
                elif rk in {"set_setting", "delete_or_restore_setting"}:
                    ns = str(rp.get("namespace", (raw.get("parameters") or {}).get("namespace", "global")))
                    key = str(rp.get("key", target))
                    lookup = f"{ns}/{key}"
                    if lookup in prior_settings:
                        pval = prior_settings[lookup]
                        res = (
                            adb_prov.delete_setting(device_id, ns, key)
                            if pval is None
                            else adb_prov.write_setting(device_id, ns, key, str(pval))
                        )
                    else:
                        fallback_val = rp.get("value")
                        res = (
                            adb_prov.delete_setting(device_id, ns, key)
                            if (fallback_val is None or fallback_val == "")
                            else adb_prov.write_setting(device_id, ns, key, str(fallback_val))
                        )
                elif rk == "set_appop":
                    op = str(rp.get("op", (raw.get("parameters") or {}).get("op", "")))
                    mode = prior_appops.get(f"{target}/{op}") or str(rp.get("mode", "allow"))
                    res = adb_prov.set_appop(device_id, target, op, mode)
                elif rk == "set_display_density":
                    res = adb_prov.set_display_density(device_id, str(rp.get("density", "reset")))
                elif rk == "set_standby_bucket":
                    pkg = _validate_pkg(target, "undo_transaction")
                    bucket = str(rp.get("bucket", "active"))
                    if bucket not in {"active", "working_set", "frequent", "rare", "restricted"}:
                        raise SuperPhreakError(
                            category=ErrorCategory.INVALID_REQUEST,
                            operation="undo_transaction",
                            message=f"Invalid standby bucket '{bucket!r}'.",
                        )
                    out = adb_prov.run_shell_argv(
                        device_id,
                        ["am", "set-standby-bucket", pkg, bucket],
                        operation="undo_transaction",
                        check_cli_error=True,
                    )
                    res = {"package_id": pkg, "bucket": bucket, "output": out.strip(), "verified": True}
                elif rk == "remove_netpolicy_bg_blacklist":
                    raw_uid = rp.get("uid")
                    if isinstance(raw_uid, bool) or raw_uid is None or not str(raw_uid).isdigit():
                        raise SuperPhreakError(
                            category=ErrorCategory.INVALID_REQUEST,
                            operation="undo_transaction",
                            message=f"Invalid netpolicy UID '{raw_uid!r}'.",
                        )
                    uid_str = str(int(raw_uid))
                    out = adb_prov.run_shell_argv(
                        device_id,
                        ["cmd", "netpolicy", "remove", "restrict-background-blacklist", uid_str],
                        operation="undo_transaction",
                        check_cli_error=True,
                    )
                    res = {"uid": int(uid_str), "output": out.strip(), "verified": True}
                elif rk == "set_dark_mode":
                    mode = str(rp.get("mode", "auto"))
                    if mode not in {"yes", "no", "auto"}:
                        raise SuperPhreakError(
                            category=ErrorCategory.INVALID_REQUEST,
                            operation="undo_transaction",
                            message=f"Invalid dark mode '{mode!r}'.",
                        )
                    out = adb_prov.run_shell_argv(
                        device_id, ["cmd", "uimode", "night", mode], operation="undo_transaction", check_cli_error=True
                    )
                    res = {"dark_mode": mode, "output": out.strip(), "verified": True}
                elif rk == "set_nav_overlay":
                    ov = str(rp.get("overlay", "com.android.internal.systemui.navbar.gestural"))
                    if ov not in {
                        "com.android.internal.systemui.navbar.gestural",
                        "com.android.internal.systemui.navbar.threebutton",
                    }:
                        raise SuperPhreakError(
                            category=ErrorCategory.INVALID_REQUEST,
                            operation="undo_transaction",
                            message=f"Invalid nav overlay '{ov!r}'.",
                        )
                    out = adb_prov.run_shell_argv(
                        device_id, ["cmd", "overlay", "enable", ov], operation="undo_transaction", check_cli_error=True
                    )
                    res = {"overlay": ov, "output": out.strip(), "verified": True}
                elif rk == "restore_doze_whitelist":
                    pkg = _validate_pkg(target, "undo_transaction")
                    out = adb_prov.run_shell_argv(
                        device_id,
                        ["dumpsys", "deviceidle", "whitelist", f"+{pkg}"],
                        operation="undo_transaction",
                        check_cli_error=True,
                    )
                    res = {"package_id": pkg, "output": out.strip(), "verified": True}
                elif rk == "grant_permission":
                    perm = str(rp.get("permission", (raw.get("parameters") or {}).get("permission", "")))
                    res = adb_prov.grant_permission(device_id, target, perm)
                elif rk == "revoke_permission":
                    perm = str(rp.get("permission", (raw.get("parameters") or {}).get("permission", "")))
                    res = adb_prov.revoke_permission(device_id, target, perm)
                else:
                    continue
            elif os_kind == DeviceOS.IOS:
                assert ios_prov is not None
                if rk == "remove_ios_profile":
                    pid = str(rp.get("profile_id", target))
                    res = ios_prov.remove_profile(device_id, pid)
                else:
                    continue
            elif os_kind == DeviceOS.IOS_JB:
                assert ssh_prov is not None
                id_file = rp.get("identity_file")
                prefix = str(rp.get("prefix", "/var/jb"))
                if ".." in prefix or not re.match(
                    r"^(?:|/var/jb|/var/containers/Bundle/Application/\.jbroot-[A-Za-z0-9._-]{4,64})\Z", prefix
                ):
                    raise SuperPhreakError(ErrorCategory.PATH_SAFETY_VIOLATION, "undo_transaction", f"Unsafe jailbreak prefix '{prefix!r}'.")
                path_env = (
                    f"{prefix}/usr/bin:{prefix}/bin:{prefix}/usr/sbin:/usr/bin:/bin:/usr/sbin:/sbin"
                    if prefix
                    else "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
                )
                p_export = f"PATH={posix_sh_quote(path_env)}"
                if rk == "jb_toggle_tweak":
                    dylib_dir = str(rp.get("dylib_dir", "/var/jb/Library/MobileSubstrate/DynamicLibraries"))
                    en = bool(rp.get("enabled", True))
                    if (
                        not re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z", target)
                        or ".." in target
                        or ".." in dylib_dir
                        or not re.match(
                            r"^(?:/var/jb|/var/containers/Bundle/Application/\.jbroot-[A-Za-z0-9._-]{4,64})?/(?:Library/MobileSubstrate/DynamicLibraries|usr/lib/TweakInject)\Z",
                            dylib_dir,
                        )
                    ):
                        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "undo_transaction", f"Unsafe tweak revert '{target!r}'.")
                    src = f"{dylib_dir}/{target}.dylib.disabled" if en else f"{dylib_dir}/{target}.dylib"
                    dst = f"{dylib_dir}/{target}.dylib" if en else f"{dylib_dir}/{target}.dylib.disabled"
                    _, out, _ = ssh_prov.run_remote(
                        device_id,
                        f"{p_export} mv -f {posix_sh_quote(src)} {posix_sh_quote(dst)} && test -f {posix_sh_quote(dst)} && echo OK",
                        operation="undo_transaction",
                        identity_file=id_file,
                    )
                    res = {"tweak": target, "enabled": en, "verified": "OK" in out}
                elif rk == "jb_toggle_daemon":
                    en = bool(rp.get("enabled", True))
                    if not re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,127}\Z", target) or ".." in target:
                        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "undo_transaction", f"Unsafe daemon revert '{target!r}'.")
                    sub = "enable" if en else "disable"
                    _, out, _ = ssh_prov.run_remote(
                        device_id,
                        f"{p_export} launchctl {sub} {posix_sh_quote(f'system/{target}')}",
                        operation="undo_transaction",
                        identity_file=id_file,
                    )
                    res = {"daemon": target, "action": sub, "output": out.strip(), "verified": True}
                elif rk == "jb_install_dpkg":
                    if not re.match(r"^[a-z0-9][a-z0-9+.-]{1,127}\Z", target) or ".." in target:
                        raise SuperPhreakError(ErrorCategory.INVALID_REQUEST, "undo_transaction", f"Unsafe dpkg revert '{target!r}'.")
                    _, out, _ = ssh_prov.run_remote(
                        device_id,
                        f"DEBIAN_FRONTEND=noninteractive {p_export} apt-get install -y {posix_sh_quote(target)}",
                        operation="undo_transaction",
                        identity_file=id_file,
                        timeout_s=120.0,
                    )
                    res = {"package": target, "output_tail": out[-300:], "verified": True}
                elif rk == "jb_restore_hosts":
                    hpath = str(rp.get("hosts_path", "/etc/hosts"))
                    if ".." in hpath or not re.match(
                        r"^(?:/|/var/jb/|/var/containers/Bundle/Application/\.jbroot-[A-Za-z0-9._-]{4,64}/)etc/hosts\Z",
                        hpath,
                    ):
                        raise SuperPhreakError(ErrorCategory.PATH_SAFETY_VIOLATION, "undo_transaction", f"Unsafe hosts path '{hpath!r}'.")
                    q = posix_sh_quote(hpath)
                    qt = posix_sh_quote(hpath + ".superphreak.undo")
                    _, out, _ = ssh_prov.run_remote(
                        device_id,
                        f"{p_export} sed '/^# >>> SUPERPHREAK BLOCKLIST START$/,/^# <<< SUPERPHREAK BLOCKLIST END$/d' {q} > {qt} && {p_export} chmod 644 {qt} && {p_export} mv -f {qt} {q} && echo OK",
                        operation="undo_transaction",
                        identity_file=id_file,
                    )
                    res = {"hosts_path": hpath, "verified": "OK" in out}
                elif rk == "jb_restore_choicy":
                    q_dst = posix_sh_quote("/var/mobile/Library/Preferences/com.opa334.choicyprefs.plist")
                    existed_before = bool(rp.get("existed_before", True))
                    if not existed_before:
                        _, out, _ = ssh_prov.run_remote(
                            device_id,
                            f"{p_export} rm -f {q_dst} && test ! -f {q_dst} && echo OK",
                            operation="undo_transaction",
                            identity_file=id_file,
                        )
                        res = {"bundle_id": target, "removed_created_plist": True, "verified": "OK" in out}
                    else:
                        bak = str(rp.get("backup_path", "/var/mobile/Library/Preferences/com.opa334.choicyprefs.plist.superphreak.bak"))
                        if ".." in bak or not re.match(
                            r"^/var/mobile/Library/Preferences/com\.opa334\.choicyprefs\.plist\.superphreak(?:\.[A-Za-z0-9_-]{3,64})?\.bak\Z",
                            bak,
                        ):
                            raise SuperPhreakError(ErrorCategory.PATH_SAFETY_VIOLATION, "undo_transaction", f"Unsafe Choicy backup '{bak!r}'.")
                        q_src = posix_sh_quote(bak)
                        _, out, _ = ssh_prov.run_remote(
                            device_id,
                            f"if [ -f {q_src} ]; then {p_export} mv -f {q_src} {q_dst} && echo OK; else echo NO_BACKUP; fi",
                            operation="undo_transaction",
                            identity_file=id_file,
                        )
                        res = {"bundle_id": target, "output": out.strip(), "verified": "OK" in out}
                else:
                    continue
            else:
                continue
            verified = bool(res.get("verified"))
            if not verified:
                unverified_count += 1
            else:
                already_restored.add(str(raw["action_id"]))
            st_lbl = "reverted" if verified else "unverified"
            rollback_results.append(
                {
                    "action_id": raw["action_id"],
                    "revert_kind": rk,
                    "target": target,
                    "status": st_lbl,
                    "verified": verified,
                    "result": res,
                }
            )
            if progress_cb is not None:
                progress_cb(idx, total_to_revert, target, st_lbl)
        except SuperPhreakError as exc:
            failures += 1
            rollback_results.append(
                {
                    "action_id": raw["action_id"],
                    "revert_kind": rk,
                    "target": target,
                    "status": "failed",
                    "verified": False,
                    "error": exc.message,
                }
            )
            if progress_cb is not None:
                progress_cb(idx, total_to_revert, target, "failed")

    if already_restored:
        plan["restored_action_ids"] = sorted(already_restored)

    if failures > 0 or unverified_count > 0:
        new_status = "rollback_partial"
    elif all_revertible_ids and all_revertible_ids <= already_restored:
        new_status = "rolled_back"
    elif requested_ids is not None:
        new_status = "partially_restored" if already_restored else str(tx.get("status") or "completed")
    else:
        new_status = "rolled_back"

    store.save_transaction(
        tx_id=tx_id,
        device_id=device_id,
        os_name=os_kind.value,
        status=new_status,
        undo_dir=Path(tx["undo_dir"]),
        plan=plan,
        results=tx["results"],
    )
    rec = make_evidence(
        operation="undo_transaction",
        subject={"kind": f"{os_kind.value}_device", "device_id": device_id, "tx_id": tx_id},
        normalized_result={
            "tx_id": tx_id,
            "device_id": device_id,
            "os": os_kind.value,
            "status": new_status,
            "partial_restore": requested_ids is not None,
            "remaining_count": len(all_revertible_ids - already_restored),
            "reverted_count": sum(1 for r in rollback_results if r["status"] == "reverted"),
            "unverified_count": unverified_count,
            "failed_count": failures,
            "results": rollback_results,
        },
        provider=f"superphreak-{os_kind.value}",
        claim_basis=ClaimBasis.OBSERVED,
        coverage=CoverageStatus.COMPLETE if failures == 0 and unverified_count == 0 else CoverageStatus.PARTIAL,
        mutates_target=bool(rollback_results),
    )
    store.save_evidence(rec)
    return rec
