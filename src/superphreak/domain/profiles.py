"""Declarative Device Sovereignty Manifests (TOML/JSON) and OTA Drift Detection."""

from __future__ import annotations

import json
import tomllib
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .errors import ErrorCategory, SuperPhreakError
from .models import DeviceOS, DriftDelta, PlannedAction
from .recipes import get_recipe


@dataclass(frozen=True)
class DeviceManifest:
    """Declarative desired state for an Android or iOS handset."""

    name: str
    os: DeviceOS
    schema_version: str = "superphreak.manifest/v1"
    description: str = ""
    declared_capabilities: list[str] = field(default_factory=list)
    protected_packages: list[str] = field(default_factory=list)
    recipes: list[str] = field(default_factory=list)
    disable_packages: list[str] = field(default_factory=list)
    uninstall_user0_packages: list[str] = field(default_factory=list)
    settings: dict[str, dict[str, str]] = field(default_factory=dict)  # namespace -> {key: val}
    appops_ignore: dict[str, list[str]] = field(default_factory=dict)  # pkg -> [op, ...]
    ios_profiles: list[str] = field(default_factory=list)  # expected profile identifiers
    baseline_packages: list[str] = field(default_factory=list)  # known packages for new-app drift

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["os"] = self.os.value
        return data

    def expand_actions(self, *, installed_packages: set[str] | None = None) -> list[PlannedAction]:
        """Expand manifest recipes and explicit package/setting/appop declarations into PlannedActions."""
        actions: list[PlannedAction] = []
        seen_keys: set[tuple[str, str]] = set()

        for rid in self.recipes:
            recipe = get_recipe(rid)
            if recipe is None:
                raise SuperPhreakError(
                    category=ErrorCategory.INVALID_REQUEST,
                    operation="manifest.expand_actions",
                    message=f"Unknown recipe '{rid}' referenced by manifest '{self.name}'.",
                    remediation="Run `superphreak recipes` to list valid built-in recipe IDs.",
                )
            if recipe.os != self.os:
                raise SuperPhreakError(
                    category=ErrorCategory.INVALID_REQUEST,
                    operation="manifest.expand_actions",
                    message=f"Recipe '{rid}' targets {recipe.os.value}, but manifest '{self.name}' targets {self.os.value}.",
                )
            for act in recipe.expand_actions(installed_packages=installed_packages):
                key = (
                    (act.kind, str(act.parameters.get("namespace", "")), str(act.parameters.get("key", act.target)))
                    if act.kind == "set_setting"
                    else (act.kind, act.target, "")
                )
                if key not in seen_keys:
                    seen_keys.add(key)
                    actions.append(act)

        for idx, pkg in enumerate(self.disable_packages, start=1):
            if installed_packages is not None and pkg not in installed_packages:
                continue
            key = ("disable_package", pkg, "")
            if key not in seen_keys:
                seen_keys.add(key)
                actions.append(
                    PlannedAction(
                        action_id=f"manifest.disable#{idx}",
                        os=self.os,
                        kind="disable_package",
                        target=pkg,
                        parameters={"user": 0},
                        revert_kind="enable_package",
                        revert_parameters={"user": 0},
                        reason=f"Declared disabled in manifest '{self.name}'",
                    )
                )

        for idx, pkg in enumerate(self.uninstall_user0_packages, start=1):
            if installed_packages is not None and pkg not in installed_packages:
                continue
            key = ("uninstall_user0", pkg, "")
            if key not in seen_keys:
                seen_keys.add(key)
                actions.append(
                    PlannedAction(
                        action_id=f"manifest.uninstall_user0#{idx}",
                        os=self.os,
                        kind="uninstall_user0",
                        target=pkg,
                        parameters={"user": 0},
                        revert_kind="install_existing",
                        revert_parameters={"user": 0},
                        reason=f"Declared uninstalled (--user 0) in manifest '{self.name}'",
                    )
                )

        setting_idx = 0
        for ns, pairs in sorted(self.settings.items()):
            for skey, sval in sorted(pairs.items()):
                setting_idx += 1
                key = ("set_setting", ns, skey)
                new_action = PlannedAction(
                    action_id=f"manifest.setting#{setting_idx}",
                    os=self.os,
                    kind="set_setting",
                    target=skey,
                    parameters={"namespace": ns, "key": skey, "value": str(sval)},
                    revert_kind="delete_or_restore_setting",
                    revert_parameters={"namespace": ns, "key": skey},
                    reason=f"Declared setting {ns}/{skey}={sval} in manifest '{self.name}'",
                )
                if key in seen_keys:
                    # Explicit manifest [settings] override recipe default values for the same (ns, key).
                    actions = [
                        new_action
                        if (
                            a.kind == "set_setting"
                            and str(a.parameters.get("namespace", "")) == ns
                            and str(a.parameters.get("key", a.target)) == skey
                        )
                        else a
                        for a in actions
                    ]
                else:
                    seen_keys.add(key)
                    actions.append(new_action)

        op_idx = 0
        for pkg, ops in sorted(self.appops_ignore.items()):
            if installed_packages is not None and pkg not in installed_packages:
                continue
            for op in ops:
                op_idx += 1
                actions.append(
                    PlannedAction(
                        action_id=f"manifest.appop#{op_idx}",
                        os=self.os,
                        kind="set_appop",
                        target=pkg,
                        parameters={"op": op, "mode": "ignore"},
                        revert_kind="set_appop",
                        revert_parameters={"op": op, "mode": "allow"},
                        reason=f"Restrict AppOp {op} on {pkg}",
                    )
                )

        return actions


BUILTIN_PRESETS: dict[str, DeviceManifest] = {
    "android-everyday-clean": DeviceManifest(
        name="android-everyday-clean",
        os=DeviceOS.ANDROID,
        description="Safe everyday Android cleanup: carrier bloat installers, Facebook stubs, snappy 0.5x UI, passive scanning off, Quad9 encrypted DNS.",
        declared_capabilities=[
            "android_auto",
            "banking_play_integrity",
            "google_play_store",
            "rcs_messaging",
            "find_my_device",
            "biometrics_passkeys",
        ],
        recipes=[
            "android.ui.snappy_animations",
            "android.privacy.disable_background_scanning",
            "android.privacy.disable_usage_diagnostics",
            "android.network.private_dns_quad9",
            "android.bloat.carrier_app_installers",
            "android.bloat.facebook_preinstall_stubs",
        ],
    ),
    "android-privacy-hardened": DeviceManifest(
        name="android-privacy-hardened",
        os=DeviceOS.ANDROID,
        description="Privacy-first Android baseline: Mullvad ad/tracker-blocking Private DNS, carrier/Meta/Samsung promo debloat, telemetry off, snappy UI.",
        declared_capabilities=[
            "banking_play_integrity",
            "google_play_store",
            "rcs_messaging",
            "find_my_device",
            "biometrics_passkeys",
            "work_profile",
        ],
        recipes=[
            "android.ui.snappy_animations",
            "android.privacy.disable_background_scanning",
            "android.privacy.disable_usage_diagnostics",
            "android.network.private_dns_mullvad",
            "android.bloat.carrier_app_installers",
            "android.bloat.facebook_preinstall_stubs",
            "android.bloat.samsung_promos_and_telemetry",
            "android.bloat.google_optional_telemetry",
        ],
    ),
    "android-calm-phone": DeviceManifest(
        name="android-calm-phone",
        os=DeviceOS.ANDROID,
        description="Anti-dopamine Android setup: grayscale display, instant animations, tracker-blocking DNS, carrier bloat stripped.",
        declared_capabilities=[
            "banking_play_integrity",
            "google_play_store",
            "rcs_messaging",
            "find_my_device",
            "biometrics_passkeys",
        ],
        recipes=[
            "android.ui.instant_animations",
            "android.ux.calm_grayscale",
            "android.privacy.disable_background_scanning",
            "android.network.private_dns_mullvad",
            "android.bloat.carrier_app_installers",
            "android.bloat.facebook_preinstall_stubs",
        ],
    ),
    "ios-everyday-clean": DeviceManifest(
        name="ios-everyday-clean",
        os=DeviceOS.IOS,
        description="Everyday stock iPhone sovereignty: Quad9 encrypted DoH profile + Day-1 privacy settings checklist.",
        declared_capabilities=[
            "find_my_iphone",
            "icloud_sync",
            "carplay",
            "apple_pay",
            "imessage_facetime",
        ],
        recipes=[
            "ios.network.dns_quad9_profile",
            "ios.hardening.day1_privacy",
        ],
        ios_profiles=["com.superphreak.dns.quad9"],
    ),
    "ios-privacy-hardened": DeviceManifest(
        name="ios-privacy-hardened",
        os=DeviceOS.IOS,
        description="Privacy-hardened stock iPhone: Mullvad Adblock encrypted DoH profile + Day-1 privacy lockdown + Calm Focus checklist.",
        declared_capabilities=[
            "find_my_iphone",
            "apple_pay",
            "imessage_facetime",
        ],
        recipes=[
            "ios.network.dns_mullvad_profile",
            "ios.hardening.day1_privacy",
            "ios.ux.calm_phone_focus",
        ],
        ios_profiles=["com.superphreak.dns.mullvad_adblock"],
    ),
}


def list_presets(os_filter: str | None = None) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for preset in BUILTIN_PRESETS.values():
        if os_filter and preset.os.value != os_filter:
            continue
        out.append(
            {
                "name": preset.name,
                "os": preset.os.value,
                "description": preset.description,
                "recipes": list(preset.recipes),
                "declared_capabilities": list(preset.declared_capabilities),
            }
        )
    return sorted(out, key=lambda x: (x["os"], x["name"]))


def get_preset_manifest(name: str) -> DeviceManifest | None:
    return BUILTIN_PRESETS.get(name)


def load_manifest(path: Path) -> DeviceManifest:
    """Load a DeviceManifest from .toml or .json."""
    if not path.exists() or not path.is_file():
        raise SuperPhreakError(
            category=ErrorCategory.INVALID_REQUEST,
            operation="manifest.load",
            message=f"Manifest file does not exist: {path}",
        )
    suffix = path.suffix.lower()
    raw_bytes = path.read_bytes()
    try:
        if suffix == ".toml":
            data = tomllib.loads(raw_bytes.decode("utf-8"))
        elif suffix == ".json":
            data = json.loads(raw_bytes.decode("utf-8"))
        else:
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="manifest.load",
                message=f"Unsupported manifest extension '{suffix}'; expected .toml or .json.",
            )
    except SuperPhreakError:
        raise
    except Exception as exc:
        raise SuperPhreakError(
            category=ErrorCategory.UNREADABLE_OUTPUT,
            operation="manifest.load",
            message=f"Could not parse manifest '{path}': {exc}",
        ) from exc

    if not isinstance(data, dict):
        raise SuperPhreakError(
            category=ErrorCategory.INVALID_REQUEST,
            operation="manifest.load",
            message="Manifest root must be a table/object.",
        )

    raw_os = str(data.get("os", "")).lower().strip()
    if raw_os not in {"android", "ios"}:
        raise SuperPhreakError(
            category=ErrorCategory.INVALID_REQUEST,
            operation="manifest.load",
            message=f"Manifest 'os' must be 'android' or 'ios', got '{raw_os}'.",
        )

    return DeviceManifest(
        name=str(data.get("name", path.stem)),
        os=DeviceOS(raw_os),
        schema_version=str(data.get("schema_version", "superphreak.manifest/v1")),
        description=str(data.get("description", "")),
        declared_capabilities=[str(x) for x in data.get("declared_capabilities", [])],
        protected_packages=[str(x) for x in data.get("protected_packages", [])],
        recipes=[str(x) for x in data.get("recipes", [])],
        disable_packages=[str(x) for x in data.get("disable_packages", [])],
        uninstall_user0_packages=[str(x) for x in data.get("uninstall_user0_packages", [])],
        settings={
            str(ns): {str(k): str(v) for k, v in vals.items()}
            for ns, vals in (data.get("settings") or {}).items()
            if isinstance(vals, dict)
        },
        appops_ignore={
            str(pkg): [str(op) for op in ops]
            for pkg, ops in (data.get("appops_ignore") or {}).items()
            if isinstance(ops, list)
        },
        ios_profiles=[str(x) for x in data.get("ios_profiles", [])],
        baseline_packages=[str(x) for x in data.get("baseline_packages", [])],
    )


def _toml_quote(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def render_manifest_toml(manifest: DeviceManifest) -> str:
    """Serialize a DeviceManifest into clean, human-editable TOML."""
    lines = [
        f"schema_version = {_toml_quote(manifest.schema_version)}",
        f"name = {_toml_quote(manifest.name)}",
        f"os = {_toml_quote(manifest.os.value)}",
        f"description = {_toml_quote(manifest.description)}",
        "",
        f"declared_capabilities = [{', '.join(_toml_quote(x) for x in manifest.declared_capabilities)}]",
        f"protected_packages = [{', '.join(_toml_quote(x) for x in manifest.protected_packages)}]",
        f"recipes = [{', '.join(_toml_quote(x) for x in manifest.recipes)}]",
    ]
    if manifest.disable_packages:
        lines.append(
            f"disable_packages = [{', '.join(_toml_quote(x) for x in manifest.disable_packages)}]"
        )
    if manifest.uninstall_user0_packages:
        lines.append(
            f"uninstall_user0_packages = [{', '.join(_toml_quote(x) for x in manifest.uninstall_user0_packages)}]"
        )
    if manifest.ios_profiles:
        lines.append(
            f"ios_profiles = [{', '.join(_toml_quote(x) for x in manifest.ios_profiles)}]"
        )
    if manifest.baseline_packages:
        lines.append(
            f"baseline_packages = [{', '.join(_toml_quote(x) for x in manifest.baseline_packages)}]"
        )
    for ns, kv in sorted(manifest.settings.items()):
        lines.append("")
        lines.append(f"[settings.{ns}]")
        for k, v in sorted(kv.items()):
            lines.append(f"{_toml_quote(k)} = {_toml_quote(v)}")
    if manifest.appops_ignore:
        lines.append("")
        lines.append("[appops_ignore]")
        for pkg, ops in sorted(manifest.appops_ignore.items()):
            lines.append(f"{_toml_quote(pkg)} = [{', '.join(_toml_quote(o) for o in ops)}]")
    lines.append("")
    return "\n".join(lines)


def compute_drift(
    manifest: DeviceManifest,
    observed: dict[str, Any],
) -> list[DriftDelta]:
    """Compare a declarative manifest against observed live device state (catches OTA regressions)."""
    deltas: list[DriftDelta] = []
    actions = manifest.expand_actions()

    enabled_pkgs = set(observed.get("enabled_packages", []))
    installed_pkgs = set(observed.get("installed_packages", [])) | enabled_pkgs
    observed_settings: dict[str, dict[str, Any]] = observed.get("settings", {})
    observed_profiles = set(observed.get("ios_profiles", []))

    for act in actions:
        if act.kind == "disable_package" and act.target in enabled_pkgs:
            deltas.append(
                DriftDelta(
                    kind="re_enabled_bloat",
                    target=act.target,
                    expected="disabled",
                    observed="enabled",
                    severity="high",
                    remediation_hint=f"Disable '{act.target}' (recipe: {act.recipe_id or 'manifest'}).",
                )
            )
        elif act.kind == "uninstall_user0" and act.target in installed_pkgs:
            deltas.append(
                DriftDelta(
                    kind="re_enabled_bloat",
                    target=act.target,
                    expected="uninstalled_user0",
                    observed="installed",
                    severity="high",
                    remediation_hint=f"Re-apply --user 0 uninstall on '{act.target}'.",
                )
            )
        elif act.kind == "set_setting":
            ns = str(act.parameters.get("namespace", "global"))
            key = str(act.parameters.get("key", act.target))
            expected_val = str(act.parameters.get("value", ""))
            ns_map = observed_settings.get(ns, {})
            if key in ns_map:
                actual_val = None if ns_map[key] is None else str(ns_map[key])
                if actual_val != expected_val:
                    kind = "dns_changed" if "private_dns" in key else "setting_drifted"
                    deltas.append(
                        DriftDelta(
                            kind=kind,
                            target=f"{ns}/{key}",
                            expected=expected_val,
                            observed=actual_val,
                            severity="high" if kind == "dns_changed" else "medium",
                            remediation_hint=f"Restore {ns}/{key} to '{expected_val}'.",
                        )
                    )

    expected_profiles = set(manifest.ios_profiles)
    for act in actions:
        if act.kind == "install_ios_profile":
            expected_profiles.add(act.target)
    if manifest.os == DeviceOS.IOS and expected_profiles:
        for pid in sorted(expected_profiles):
            if pid not in observed_profiles:
                deltas.append(
                    DriftDelta(
                        kind="profile_missing",
                        target=pid,
                        expected="installed",
                        observed="absent",
                        severity="high",
                        remediation_hint=f"Re-install iOS configuration profile '{pid}'.",
                    )
                )

    if manifest.baseline_packages:
        baseline = set(manifest.baseline_packages)
        for pkg in sorted(installed_pkgs - baseline):
            deltas.append(
                DriftDelta(
                    kind="new_unreviewed_app",
                    target=pkg,
                    expected="absent_in_baseline",
                    observed="installed",
                    severity="low",
                    remediation_hint=f"Review newly installed package '{pkg}' for trackers/permissions and refresh baseline.",
                )
            )

    return deltas
