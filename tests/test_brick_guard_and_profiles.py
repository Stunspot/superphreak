"""Adversarial tests for Brick Guard dependency closures, manifests, and OTA drift detection."""

from __future__ import annotations

from pathlib import Path

from superphreak.domain.brick_guard import evaluate_actions, list_capabilities
from superphreak.domain.models import DeviceOS, PlannedAction
from superphreak.domain.profiles import (
    DeviceManifest,
    compute_drift,
    get_preset_manifest,
    load_manifest,
    render_manifest_toml,
)


def _act(kind: str, target: str, *, os_kind: DeviceOS = DeviceOS.ANDROID, revert: str | None = "enable_package", params: dict | None = None) -> PlannedAction:
    return PlannedAction(
        action_id=f"test:{kind}:{target}",
        os=os_kind,
        kind=kind,
        target=target,
        parameters=params or {},
        revert_kind=revert,
        mutates_target=True,
    )


def test_brick_guard_blocks_boot_critical_and_xiaomi_traps() -> None:
    actions = [
        _act("disable_package", "com.android.systemui"),
        _act("uninstall_user0", "com.miui.securitycenter", revert="install_existing"),
        _act("uninstall_user0", "com.xiaomi.finddevice", revert="install_existing"),
        _act("uninstall_user0", "com.facebook.system", revert="install_existing"),
    ]
    verdict = evaluate_actions(actions)
    assert not verdict.passed
    assert len(verdict.safe_actions) == 1
    assert verdict.safe_actions[0].target == "com.facebook.system"
    codes = {f.target: f.reason_code for f in verdict.findings}
    assert codes["com.android.systemui"] == "HARD_BOOT_CRITICAL"
    assert codes["com.miui.securitycenter"] == "XIAOMI_BOOTLOOP_TRAP"
    assert codes["com.xiaomi.finddevice"] == "XIAOMI_BOOTLOOP_TRAP"


def test_brick_guard_enforces_capability_closures_android_and_ios() -> None:
    android_actions = [
        _act("disable_package", "com.google.android.projection.gearhead"),
        _act("disable_package", "com.samsung.android.app.watchmanager"),
        _act("uninstall_user0", "com.aura.oobe.samsung", revert="install_existing"),
    ]
    v_android = evaluate_actions(
        android_actions,
        declared_capabilities=["android_auto", "galaxy_watch"],
    )
    assert not v_android.passed
    assert {a.target for a in v_android.blocked_actions} == {
        "com.google.android.projection.gearhead",
        "com.samsung.android.app.watchmanager",
    }
    assert [a.target for a in v_android.safe_actions] == ["com.aura.oobe.samsung"]

    ios_actions = [
        _act("uninstall_ios_app", "com.apple.findmy", os_kind=DeviceOS.IOS, revert="manual"),
    ]
    v_ios = evaluate_actions(ios_actions, declared_capabilities=["find_my_iphone"])
    assert not v_ios.passed
    assert v_ios.findings[0].reason_code == "CAPABILITY_DEPENDENCY"
    assert v_ios.findings[0].capability == "find_my_iphone"


def test_brick_guard_last_launcher_trap_allows_only_with_alternative() -> None:
    launcher_action = [_act("disable_package", "com.sec.android.app.launcher")]
    blocked = evaluate_actions(launcher_action, installed_packages={"com.sec.android.app.launcher"})
    assert not blocked.passed
    assert blocked.findings[0].reason_code == "LAST_LAUNCHER_TRAP"

    allowed = evaluate_actions(
        launcher_action,
        installed_packages={"com.sec.android.app.launcher", "bitpit.launcher"},
    )
    assert allowed.passed


def test_brick_guard_rejects_unreversible_out_of_range_and_bad_dns() -> None:
    actions = [
        _act("disable_package", "com.example.unreversible", revert=None),
        _act("set_setting", "animator_duration_scale", revert="set_setting", params={"namespace": "global", "key": "animator_duration_scale", "value": "9.5"}),
        _act("set_setting", "private_dns_specifier", revert="set_setting", params={"namespace": "global", "key": "private_dns_specifier", "value": "http://bad host!"}),
        _act("set_display_density", "display", revert="set_display_density", params={"density": 90}),
        _act("install_ios_profile", "com.superphreak.dns.bad", os_kind=DeviceOS.IOS, revert="remove_ios_profile", params={"doh_url": "http://insecure.example/dns-query"}),
    ]
    verdict = evaluate_actions(actions)
    assert not verdict.passed
    assert len(verdict.blocked_actions) == 5
    codes = {f.reason_code for f in verdict.findings}
    assert {
        "UNREVERSIBLE_MUTATION",
        "INVALID_SETTING_RANGE",
        "INVALID_DNS_HOSTNAME",
        "INSECURE_DNS_URL",
    }.issubset(codes)


def test_manifest_toml_roundtrip_and_ota_drift(tmp_path: Path) -> None:
    preset = get_preset_manifest("android-everyday-clean")
    assert preset is not None
    toml_path = tmp_path / "my-phone.toml"
    toml_path.write_text(render_manifest_toml(preset), encoding="utf-8")
    loaded = load_manifest(toml_path)
    assert loaded.name == preset.name
    assert loaded.os == DeviceOS.ANDROID
    assert loaded.recipes == preset.recipes
    assert loaded.declared_capabilities == preset.declared_capabilities

    # Simulate an OS update that re-enabled AppCloud and reset Private DNS & animation scale.
    observed = {
        "installed_packages": ["com.aura.oobe.samsung", "com.example.newspy"],
        "enabled_packages": ["com.aura.oobe.samsung", "com.example.newspy"],
        "settings": {
            "global": {
                "private_dns_mode": "opportunistic",
                "private_dns_specifier": "",
                "window_animation_scale": "1.0",
            }
        },
    }
    with_baseline = DeviceManifest(
        **{**loaded.to_dict(), "os": DeviceOS.ANDROID, "baseline_packages": ["com.aura.oobe.samsung"]}
    )
    deltas = compute_drift(with_baseline, observed)
    kinds = {d.kind for d in deltas}
    assert "re_enabled_bloat" in kinds
    assert "dns_changed" in kinds
    assert "setting_drifted" in kinds
    assert "new_unreviewed_app" in kinds

    # Verify capability listing covers both OSes.
    assert any(c["os"] == "android" for c in list_capabilities())
    assert any(c["os"] == "ios" for c in list_capabilities())
