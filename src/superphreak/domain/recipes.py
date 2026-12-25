"""Clean-room MITNC-1.1 paired Apply/Revert sovereignty recipe catalog for Android and iOS."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

from .models import DeviceOS, PlannedAction


@dataclass(frozen=True)
class Recipe:
    """Declarative sovereignty recipe with paired apply/revert operations and verification."""

    recipe_id: str
    title: str
    os: DeviceOS
    category: str  # bloat | privacy | network | ui_ux | storage | battery | quarantine | lifecycle
    risk_tier: str  # safe | recommended | advanced
    reversibility: str  # fully_reversible | reversible_via_profile | guided_manual
    description: str
    breaks_if_you_use: list[str] = field(default_factory=list)
    operations: list[dict[str, Any]] = field(default_factory=list)
    manual_steps: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["os"] = self.os.value
        return data

    def expand_actions(self, *, installed_packages: set[str] | None = None) -> list[PlannedAction]:
        """Materialize concrete PlannedActions, optionally filtering to installed packages."""
        actions: list[PlannedAction] = []
        for idx, op in enumerate(self.operations, start=1):
            kind = op["kind"]
            target = op["target"]
            if (
                installed_packages is not None
                and kind in {"disable_package", "uninstall_user0", "uninstall_ios_app"}
                and target not in installed_packages
            ):
                continue
            actions.append(
                PlannedAction(
                    action_id=f"{self.recipe_id}#{idx}",
                    os=self.os,
                    kind=kind,
                    target=target,
                    parameters=dict(op.get("parameters", {})),
                    revert_kind=op.get("revert_kind"),
                    revert_parameters=dict(op.get("revert_parameters", {})),
                    recipe_id=self.recipe_id,
                    risk_tier=self.risk_tier,
                    reason=op.get("reason", self.title),
                    mutates_target=bool(op.get("mutates_target", kind != "manual_guided")),
                )
            )
        return actions


def _pkg_disable_op(package_id: str, reason: str) -> dict[str, Any]:
    return {
        "kind": "disable_package",
        "target": package_id,
        "parameters": {"user": 0},
        "revert_kind": "enable_package",
        "revert_parameters": {"user": 0},
        "reason": reason,
        "mutates_target": True,
    }


def _pkg_uninstall_user0_op(package_id: str, reason: str) -> dict[str, Any]:
    return {
        "kind": "uninstall_user0",
        "target": package_id,
        "parameters": {"user": 0},
        "revert_kind": "install_existing",
        "revert_parameters": {"user": 0},
        "reason": reason,
        "mutates_target": True,
    }


def _setting_op(
    namespace: str, key: str, value: str, revert_value: str, reason: str
) -> dict[str, Any]:
    return {
        "kind": "set_setting",
        "target": key,
        "parameters": {"namespace": namespace, "key": key, "value": value},
        "revert_kind": "set_setting",
        "revert_parameters": {"namespace": namespace, "key": key, "value": revert_value},
        "reason": reason,
        "mutates_target": True,
    }


BUILTIN_RECIPES: dict[str, Recipe] = {
    # ---------------- ANDROID UI / UX ----------------
    "android.ui.snappy_animations": Recipe(
        recipe_id="android.ui.snappy_animations",
        title="Snappy 0.5x UI animations",
        os=DeviceOS.ANDROID,
        category="ui_ux",
        risk_tier="safe",
        reversibility="fully_reversible",
        description="Halve window, transition, and animator durations so navigation feels immediately crisper without disabling motion cues.",
        operations=[
            _setting_op("global", "window_animation_scale", "0.5", "1.0", "Set window animation scale to 0.5x"),
            _setting_op("global", "transition_animation_scale", "0.5", "1.0", "Set transition animation scale to 0.5x"),
            _setting_op("global", "animator_duration_scale", "0.5", "1.0", "Set animator duration scale to 0.5x"),
        ],
        manual_steps=[
            "Settings -> Developer options -> Window / Transition / Animator duration scale -> 0.5x.",
        ],
    ),
    "android.ui.instant_animations": Recipe(
        recipe_id="android.ui.instant_animations",
        title="Instant 0.0x UI animations",
        os=DeviceOS.ANDROID,
        category="ui_ux",
        risk_tier="safe",
        reversibility="fully_reversible",
        description="Disable window and transition animations completely for zero-lag UI response.",
        operations=[
            _setting_op("global", "window_animation_scale", "0.0", "1.0", "Disable window animation"),
            _setting_op("global", "transition_animation_scale", "0.0", "1.0", "Disable transition animation"),
            _setting_op("global", "animator_duration_scale", "0.0", "1.0", "Disable animator duration"),
        ],
        manual_steps=[
            "Settings -> Developer options -> set all three animation scales to Animation off.",
        ],
    ),
    "android.ux.calm_grayscale": Recipe(
        recipe_id="android.ux.calm_grayscale",
        title="Calm Phone grayscale display mode",
        os=DeviceOS.ANDROID,
        category="ui_ux",
        risk_tier="safe",
        reversibility="fully_reversible",
        description="Enable monochrome display simulation to reduce visual dopamine hooks.",
        operations=[
            _setting_op("secure", "accessibility_display_daltonizer_enabled", "1", "0", "Enable display color filter"),
            _setting_op("secure", "accessibility_display_daltonizer", "0", "-1", "Select monochromacy filter"),
        ],
        manual_steps=[
            "Settings -> Digital Wellbeing -> Bedtime mode -> Grayscale.",
        ],
    ),
    # ---------------- ANDROID PRIVACY & TELEMETRY ----------------
    "android.privacy.disable_background_scanning": Recipe(
        recipe_id="android.privacy.disable_background_scanning",
        title="Disable passive Wi-Fi & Bluetooth location scanning",
        os=DeviceOS.ANDROID,
        category="privacy",
        risk_tier="safe",
        reversibility="fully_reversible",
        description="Stop apps and location services from scanning nearby Wi-Fi/BLE beacons even when Wi-Fi or Bluetooth is off.",
        operations=[
            _setting_op("global", "wifi_scan_always_enabled", "0", "1", "Disable always-on Wi-Fi location scanning"),
            _setting_op("global", "ble_scan_always_enabled", "0", "1", "Disable always-on Bluetooth LE location scanning"),
        ],
        manual_steps=[
            "Settings -> Location -> Location services -> turn off Wi-Fi scanning and Bluetooth scanning.",
        ],
    ),
    "android.privacy.disable_usage_diagnostics": Recipe(
        recipe_id="android.privacy.disable_usage_diagnostics",
        title="Disable OS diagnostic telemetry & personalized ads flag",
        os=DeviceOS.ANDROID,
        category="privacy",
        risk_tier="safe",
        reversibility="fully_reversible",
        description="Opt out of usage/diagnostics reporting and limit ad personalization flags exposed in Android settings.",
        operations=[
            _setting_op("global", "multi_cb", "0", "1", "Disable diagnostic check-in consent flag"),
            _setting_op("secure", "send_action_app_error", "0", "1", "Disable automatic app error telemetry"),
            _setting_op("secure", "limit_ad_tracking", "1", "0", "Signal limit ad tracking preference"),
        ],
        manual_steps=[
            "Settings -> Privacy -> Ads -> Delete advertising ID.",
            "Settings -> Privacy -> Usage & diagnostics -> Off.",
        ],
    ),
    # ---------------- ANDROID NETWORK / PRIVATE DNS ----------------
    "android.network.private_dns_quad9": Recipe(
        recipe_id="android.network.private_dns_quad9",
        title="Encrypted Private DNS: Quad9 (malware-blocking, no-log)",
        os=DeviceOS.ANDROID,
        category="network",
        risk_tier="safe",
        reversibility="fully_reversible",
        description="Configure Android Private DNS (DoT) to dns.quad9.net for system-wide encrypted DNS with threat blocking.",
        operations=[
            _setting_op("global", "private_dns_mode", "hostname", "opportunistic", "Enable strict Private DNS hostname mode"),
            _setting_op("global", "private_dns_specifier", "dns.quad9.net", "", "Set Quad9 DoT resolver"),
        ],
        manual_steps=["Settings -> Network & internet -> Private DNS -> dns.quad9.net"],
    ),
    "android.network.private_dns_mullvad": Recipe(
        recipe_id="android.network.private_dns_mullvad",
        title="Encrypted Private DNS: Mullvad Adblock + Trackers",
        os=DeviceOS.ANDROID,
        category="network",
        risk_tier="safe",
        reversibility="fully_reversible",
        description="Configure Android Private DNS (DoT) to adblock.dns.mullvad.net to block ad and tracker domains system-wide without a VPN slot.",
        operations=[
            _setting_op("global", "private_dns_mode", "hostname", "opportunistic", "Enable strict Private DNS hostname mode"),
            _setting_op("global", "private_dns_specifier", "adblock.dns.mullvad.net", "", "Set Mullvad Adblock DoT resolver"),
        ],
        manual_steps=["Settings -> Network & internet -> Private DNS -> adblock.dns.mullvad.net"],
    ),
    "android.network.private_dns_adguard": Recipe(
        recipe_id="android.network.private_dns_adguard",
        title="Encrypted Private DNS: AdGuard DNS (ads & trackers)",
        os=DeviceOS.ANDROID,
        category="network",
        risk_tier="safe",
        reversibility="fully_reversible",
        description="Configure Android Private DNS (DoT) to dns.adguard-dns.com to block in-app ad and tracker domains.",
        operations=[
            _setting_op("global", "private_dns_mode", "hostname", "opportunistic", "Enable strict Private DNS hostname mode"),
            _setting_op("global", "private_dns_specifier", "dns.adguard-dns.com", "", "Set AdGuard DoT resolver"),
        ],
        manual_steps=["Settings -> Network & internet -> Private DNS -> dns.adguard-dns.com"],
    ),
    # ---------------- ANDROID BLOATWARE (CLEAN-ROOM CORE) ----------------
    "android.bloat.carrier_app_installers": Recipe(
        recipe_id="android.bloat.carrier_app_installers",
        title="Neutralize silent carrier bloatware installers (AppCloud / DT Ignite)",
        os=DeviceOS.ANDROID,
        category="bloat",
        risk_tier="recommended",
        reversibility="fully_reversible",
        description="Reversibly uninstall-for-user-0 known carrier pre-install/ad-installer agents (AppCloud, IronSource Aura, Digital Turbine Ignite, carrier hub promos) that silently push unwanted games and sponsored apps.",
        operations=[
            _pkg_uninstall_user0_op("com.aura.oobe.samsung", "IronSource/AppCloud carrier app-push agent"),
            _pkg_uninstall_user0_op("com.aura.oobe.samsung.gl", "IronSource/AppCloud global carrier app-push agent"),
            _pkg_uninstall_user0_op("com.dti.folderlauncher", "Digital Turbine Ignite sponsored app installer"),
            _pkg_uninstall_user0_op("com.dti.samsung", "Digital Turbine Samsung carrier installer"),
            _pkg_uninstall_user0_op("com.dti.att", "Digital Turbine AT&T carrier installer"),
            _pkg_uninstall_user0_op("com.dti.tracfone", "Digital Turbine TracFone carrier installer"),
            _pkg_uninstall_user0_op("com.ironsrc.aura.tmo", "T-Mobile IronSource Aura app installer"),
            _pkg_uninstall_user0_op("com.tmobile.pr.adapt", "T-Mobile AppSelector / Adapt sponsored installer"),
            _pkg_uninstall_user0_op("com.LogiaGroup.LogiaDeck", "Carrier sponsored news/app deck"),
            _pkg_uninstall_user0_op("com.verizon.mips.services", "Verizon Mobile Services Manager bloat installer"),
            _pkg_uninstall_user0_op("com.att.dh", "AT&T Device Help promotional hub"),
        ],
        manual_steps=[
            "Settings -> Apps -> Show system apps -> search 'AppCloud', 'Mobile Services Manager', or 'AppSelector' -> Disable.",
        ],
    ),
    "android.bloat.facebook_preinstall_stubs": Recipe(
        recipe_id="android.bloat.facebook_preinstall_stubs",
        title="Remove pre-installed Meta/Facebook background stubs",
        os=DeviceOS.ANDROID,
        category="bloat",
        risk_tier="recommended",
        reversibility="fully_reversible",
        description="Reversibly disable/uninstall pre-installed Facebook App Installer, App Manager, and Services stubs that run even if you never install Facebook.",
        operations=[
            _pkg_uninstall_user0_op("com.facebook.system", "Pre-installed Meta App Installer stub"),
            _pkg_uninstall_user0_op("com.facebook.appmanager", "Pre-installed Meta App Manager updater stub"),
            _pkg_uninstall_user0_op("com.facebook.services", "Pre-installed Meta background services stub"),
        ],
        manual_steps=[
            "Settings -> Apps -> Show system apps -> Disable 'Meta App Installer', 'Meta App Manager', and 'Meta Services'.",
        ],
    ),
    "android.bloat.samsung_promos_and_telemetry": Recipe(
        recipe_id="android.bloat.samsung_promos_and_telemetry",
        title="Strip Samsung promotional feeds & behavioral telemetry",
        os=DeviceOS.ANDROID,
        category="bloat",
        risk_tier="recommended",
        reversibility="fully_reversible",
        description="Disable Samsung Customization Service (behavioral profiling), Samsung Free/Discover feed, AR Emoji/Doodle bloat, and Global Goals promo app without touching Knox, Wallet, or Watch dependencies.",
        operations=[
            _pkg_disable_op("com.samsung.android.rubin.app", "Samsung Customization Service behavioral profiling"),
            _pkg_uninstall_user0_op("com.samsung.android.app.spage", "Samsung Free / Discover promotional feed"),
            _pkg_uninstall_user0_op("com.samsung.android.aremoji", "Samsung AR Emoji pre-install"),
            _pkg_uninstall_user0_op("com.samsung.android.ardrawing", "Samsung AR Doodle pre-install"),
            _pkg_uninstall_user0_op("com.samsung.sree", "Samsung Global Goals promotional app"),
            _pkg_uninstall_user0_op("com.samsung.android.app.tips", "Samsung Tips promotional nag app"),
        ],
        manual_steps=[
            "Samsung Settings -> Security & privacy -> Customization Service -> Off.",
        ],
    ),
    "android.bloat.google_optional_telemetry": Recipe(
        recipe_id="android.bloat.google_optional_telemetry",
        title="Trim optional Google telemetry & voice-hotword stubs",
        os=DeviceOS.ANDROID,
        category="bloat",
        risk_tier="advanced",
        reversibility="fully_reversible",
        description="Disable Google Feedback, Partner Bookmarks, and background OK-Google hotword listeners (protected automatically if voice_assistant capability is declared).",
        breaks_if_you_use=["voice_assistant"],
        operations=[
            _pkg_disable_op("com.google.android.feedback", "Google Market Feedback Agent telemetry"),
            _pkg_uninstall_user0_op("com.android.providers.partnerbookmarks", "OEM/carrier injected browser bookmarks"),
            _pkg_disable_op("com.android.hotwordenrollment.okgoogle", "Always-listening OK Google hotword stub"),
            _pkg_disable_op("com.android.hotwordenrollment.xgoogle", "Always-listening X Google hotword stub"),
        ],
        manual_steps=[
            "Settings -> Google -> All services -> Personalize using shared data -> Off.",
        ],
    ),
    "android.storage.trim_app_caches": Recipe(
        recipe_id="android.storage.trim_app_caches",
        title="Safe OS-native app cache trim (no fake RAM killing)",
        os=DeviceOS.ANDROID,
        category="storage",
        risk_tier="safe",
        reversibility="fully_reversible",
        description="Ask Android's PackageManager to reclaim disposable app cache space safely via `pm trim-caches` without killing active processes or wiping app login data.",
        operations=[
            {
                "kind": "trim_caches",
                "target": "internal_storage",
                "parameters": {"target_free_bytes": "10G"},
                "revert_kind": None,
                "reason": "Ask Android PackageManager to trim disposable caches",
                "mutates_target": True,
            }
        ],
        manual_steps=["Settings -> Storage -> Apps -> clear Cache only (never 'Clear storage') on bloated media/social apps."],
    ),
    # ---------------- iOS NETWORK / .mobileconfig PROFILES ----------------
    "ios.network.dns_quad9_profile": Recipe(
        recipe_id="ios.network.dns_quad9_profile",
        title="iOS Encrypted DNS Profile: Quad9 DoH (malware-blocking, no-log)",
        os=DeviceOS.IOS,
        category="network",
        risk_tier="safe",
        reversibility="reversible_via_profile",
        description="Generate (and optionally install over USB) an inspectable Apple .mobileconfig DNS-over-HTTPS profile using Quad9.",
        operations=[
            {
                "kind": "install_ios_profile",
                "target": "com.superphreak.dns.quad9",
                "parameters": {
                    "preset": "quad9",
                    "doh_url": "https://dns.quad9.net/dns-query",
                    "dot_hostname": "dns.quad9.net",
                },
                "revert_kind": "remove_ios_profile",
                "revert_parameters": {"profile_id": "com.superphreak.dns.quad9"},
                "reason": "Install Quad9 encrypted DoH DNS configuration profile on iOS",
                "mutates_target": True,
            }
        ],
        manual_steps=[
            "AirDrop or open the generated .mobileconfig on your iPhone -> Settings -> General -> VPN & Device Management -> Install.",
        ],
    ),
    "ios.network.dns_mullvad_profile": Recipe(
        recipe_id="ios.network.dns_mullvad_profile",
        title="iOS Encrypted DNS Profile: Mullvad Adblock & Trackers DoH",
        os=DeviceOS.IOS,
        category="network",
        risk_tier="safe",
        reversibility="reversible_via_profile",
        description="Generate (and optionally install over USB) an Apple .mobileconfig DNS-over-HTTPS profile blocking ads and trackers natively without draining battery via a fake VPN.",
        operations=[
            {
                "kind": "install_ios_profile",
                "target": "com.superphreak.dns.mullvad_adblock",
                "parameters": {
                    "preset": "mullvad-adblock",
                    "doh_url": "https://adblock.dns.mullvad.net/dns-query",
                    "dot_hostname": "adblock.dns.mullvad.net",
                },
                "revert_kind": "remove_ios_profile",
                "revert_parameters": {"profile_id": "com.superphreak.dns.mullvad_adblock"},
                "reason": "Install Mullvad Adblock encrypted DoH DNS profile on iOS",
                "mutates_target": True,
            }
        ],
        manual_steps=[
            "Open the generated .mobileconfig on your iPhone -> Settings -> General -> VPN & Device Management -> Install.",
        ],
    ),
    "ios.network.dns_adguard_profile": Recipe(
        recipe_id="ios.network.dns_adguard_profile",
        title="iOS Encrypted DNS Profile: AdGuard DNS DoH",
        os=DeviceOS.IOS,
        category="network",
        risk_tier="safe",
        reversibility="reversible_via_profile",
        description="Generate (and optionally install over USB) an Apple .mobileconfig DNS-over-HTTPS profile for AdGuard DNS tracker & ad filtering.",
        operations=[
            {
                "kind": "install_ios_profile",
                "target": "com.superphreak.dns.adguard",
                "parameters": {
                    "preset": "adguard",
                    "doh_url": "https://dns.adguard-dns.com/dns-query",
                    "dot_hostname": "dns.adguard-dns.com",
                },
                "revert_kind": "remove_ios_profile",
                "revert_parameters": {"profile_id": "com.superphreak.dns.adguard"},
                "reason": "Install AdGuard encrypted DoH DNS profile on iOS",
                "mutates_target": True,
            }
        ],
        manual_steps=[
            "Open the generated .mobileconfig on your iPhone -> Settings -> General -> VPN & Device Management -> Install.",
        ],
    ),
    # ---------------- iOS GUIDED HARDENING & LIFECYCLE ----------------
    "ios.hardening.day1_privacy": Recipe(
        recipe_id="ios.hardening.day1_privacy",
        title="iOS Day-1 Privacy & Telemetry Hardening Checklist",
        os=DeviceOS.IOS,
        category="privacy",
        risk_tier="safe",
        reversibility="guided_manual",
        description="Comprehensive non-jailbreak iOS privacy lockdown covering tracking, analytics, Apple Ads, Significant Locations, Mail, and Safari.",
        operations=[
            {
                "kind": "manual_guided",
                "target": "ios_settings_privacy",
                "parameters": {},
                "reason": "Apply native iOS Settings privacy toggles that Apple restricts from USB writes",
                "mutates_target": False,
            }
        ],
        manual_steps=[
            "Settings -> Privacy & Security -> Tracking -> toggle OFF 'Allow Apps to Request to Track'.",
            "Settings -> Privacy & Security -> Apple Advertising -> toggle OFF 'Personalized Ads'.",
            "Settings -> Privacy & Security -> Analytics & Improvements -> toggle OFF 'Share iPhone Analytics' and 'Improve Siri & Dictation'.",
            "Settings -> Privacy & Security -> Location Services -> System Services -> turn OFF 'Significant Locations', 'iPhone Analytics', 'Routing & Traffic', and 'Improve Maps'.",
            "Settings -> Privacy & Security -> App Privacy Report -> Turn ON so SuperPhreak can audit real tracker & sensor logs.",
            "Settings -> Apps -> Safari -> enable 'Prevent Cross-Site Tracking', 'Hide IP Address from Trackers', and 'Advanced Tracking and Fingerprinting Protection'.",
            "Settings -> Apps -> Mail -> Privacy Protection -> enable 'Protect Mail Activity'.",
        ],
    ),
    "ios.ux.calm_phone_focus": Recipe(
        recipe_id="ios.ux.calm_phone_focus",
        title="iOS Calm Phone & Notification Bankruptcy Recipe",
        os=DeviceOS.IOS,
        category="ui_ux",
        risk_tier="safe",
        reversibility="guided_manual",
        description="Reclaim attention on iOS using Scheduled Summary, Reduce Motion, Color Filters grayscale shortcut, and badge triage.",
        operations=[
            {
                "kind": "manual_guided",
                "target": "ios_calm_focus",
                "parameters": {},
                "reason": "Configure iOS Focus, Scheduled Summary, and triple-click Grayscale",
                "mutates_target": False,
            }
        ],
        manual_steps=[
            "Settings -> Notifications -> Scheduled Summary -> ON (move all non-human/non-urgent apps into 2 daily digests).",
            "Settings -> Accessibility -> Motion -> toggle ON 'Reduce Motion' for snappy transitions.",
            "Settings -> Accessibility -> Display & Text Size -> Color Filters -> Grayscale, then bind to Accessibility Shortcut (triple-click Side button).",
            "Settings -> General -> Background App Refresh -> Off or Wi-Fi only for non-essential apps.",
        ],
    ),
    "ios.lifecycle.resale_wipe_checklist": Recipe(
        recipe_id="ios.lifecycle.resale_wipe_checklist",
        title="Pre-Sale / Trade-In Safe Wipe & Anti-Lockout Checklist",
        os=DeviceOS.IOS,
        category="lifecycle",
        risk_tier="safe",
        reversibility="guided_manual",
        description="Ensure 2FA tokens, eSIM transfer, encrypted local backup, and Find My / Activation Lock sign-out are completed before erasing a phone.",
        operations=[
            {
                "kind": "manual_guided",
                "target": "device_resale_handoff",
                "parameters": {},
                "reason": "Prevent Activation Lock or 2FA lockout during resale or trade-in",
                "mutates_target": False,
            }
        ],
        manual_steps=[
            "Export/transfer TOTP/authenticator keys, passkeys, and banking app activations to your new device FIRST.",
            "Create a verified encrypted local backup via Finder/iTunes or `pymobiledevice3 backup2 backup`, then inspect with `superphreak ios-backup <dir>`.",
            "Unpair Apple Watch (forces final watch backup and releases Activation Lock).",
            "Sign out of Apple Account (Settings -> [Your Name] -> Sign Out) to disable Find My / Activation Lock.",
            "Settings -> General -> Transfer or Reset iPhone -> Erase All Content and Settings (choose whether to keep or delete eSIM).",
        ],
    ),
    "android.lifecycle.resale_wipe_checklist": Recipe(
        recipe_id="android.lifecycle.resale_wipe_checklist",
        title="Android Pre-Sale / Trade-In Safe Wipe & FRP Checklist",
        os=DeviceOS.ANDROID,
        category="lifecycle",
        risk_tier="safe",
        reversibility="guided_manual",
        description="Prevent Factory Reset Protection (FRP) lockout and 2FA loss before selling or handing down an Android device.",
        operations=[
            {
                "kind": "manual_guided",
                "target": "android_resale_handoff",
                "parameters": {},
                "reason": "Prevent FRP lockout and data loss during Android resale",
                "mutates_target": False,
            }
        ],
        manual_steps=[
            "Export/migrate 2FA authenticators, Signal/WhatsApp local backups, and SuperPhreak manifest FIRST.",
            "Remove Google Account and Samsung/Xiaomi Account in Settings -> Accounts BEFORE factory reset to clear Factory Reset Protection (FRP).",
            "Remove screen lock PIN/pattern and eject physical SIM / delete eSIM.",
            "Settings -> System -> Reset options -> Erase all data (factory reset).",
        ],
    ),
}


def list_recipes(
    *, os_filter: str | None = None, category: str | None = None, risk_tier: str | None = None
) -> list[Recipe]:
    results: list[Recipe] = []
    for recipe in BUILTIN_RECIPES.values():
        if os_filter and recipe.os.value != os_filter:
            continue
        if category and recipe.category != category:
            continue
        if risk_tier and recipe.risk_tier != risk_tier:
            continue
        results.append(recipe)
    return sorted(results, key=lambda r: (r.os.value, r.category, r.recipe_id))


def get_recipe(recipe_id: str) -> Recipe | None:
    return BUILTIN_RECIPES.get(recipe_id)
