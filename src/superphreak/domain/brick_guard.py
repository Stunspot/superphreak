"""Capability-Graph Brick Guard — prevents bootloops, dependency breakage, injection, and unsafe ranges."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from typing import Any

from .models import DeviceOS, PlannedAction

# Boot-critical, telephony, UI, and OEM bootloop-trap packages that SuperPhreak
# refuses to disable, uninstall, or AppOps-restrict under any circumstance.
HARD_PROTECTED_PACKAGES: dict[str, str] = {
    "android": "Core Android framework; disabling causes immediate bootloop.",
    "com.android.systemui": "System UI shell, lock screen, and status bar; disabling renders device unusable.",
    "com.android.settings": "System Settings app; required for recovery and device administration.",
    "com.android.phone": "Core telephony and cellular radio service.",
    "com.android.server.telecom": "Emergency calling and call routing subsystem.",
    "com.android.emergency": "Emergency call and SOS handler.",
    "com.android.providers.telephony": "SMS/MMS/APN telephony provider.",
    "com.android.providers.settings": "Core settings database provider; disabling causes bootloop.",
    "com.android.keychain": "System credential and TLS certificate keystore.",
    "com.android.packageinstaller": "Package installer required for recovery and app management.",
    "com.google.android.packageinstaller": "Google Package Installer required for app management.",
    "com.android.permissioncontroller": "Runtime permission controller; disabling breaks all permission grants.",
    "com.google.android.permissioncontroller": "Google Runtime Permission Controller; disabling breaks permission dialogs.",
    "com.android.shell": "ADB shell UID component; disabling locks out ADB recovery.",
    "com.android.networkstack": "Core IP/DHCP/DNS network stack.",
    "com.google.android.networkstack": "Google mainline network stack.",
    "com.android.resolv": "Core DNS resolver daemon.",
    "com.android.se": "Secure Element hardware service.",
    "com.android.webview": "Android System WebView; disabling crashes web-backed apps and login flows.",
    "com.google.android.webview": "Google System WebView; disabling breaks login flows and system apps.",
    "com.android.bluetooth": "Core Bluetooth stack.",
    "com.android.providers.media": "MediaStore provider required for storage access.",
    "com.android.providers.media.module": "Mainline MediaStore provider.",
    "com.android.externalstorage": "External storage document provider.",
    "com.android.documentsui": "System file picker; disabling breaks file selection across apps.",
    "com.google.android.documentsui": "Google Files system document picker.",
    "com.miui.securitycenter": "Xiaomi MIUI/HyperOS bootloop trap: removing triggers recovery bootloop.",
    "com.xiaomi.finddevice": "Xiaomi Find Device bootloop trap: removing triggers immediate bootloop on MIUI/HyperOS.",
    "com.xiaomi.xmsf": "Xiaomi Service Framework bootloop dependency on many HyperOS builds.",
    "com.samsung.android.knox.containercore": "Samsung Knox core runtime; disabling can break secure folder and system boot.",
    "com.samsung.android.biometrics.app.setting": "Samsung biometric enrollment and unlock handler.",
}

# Boot-critical Apple & SSH LaunchDaemons on jailbroken iOS that SuperPhreak refuses to disable.
HARD_PROTECTED_JB_DAEMONS: dict[str, str] = {
    "com.apple.SpringBoard": "iOS Home Screen and window manager; disabling renders device unusable.",
    "com.apple.backboardd": "Core touch, display, and event routing daemon; disabling locks out input.",
    "com.apple.CommCenter": "Cellular radio, SIM, telephony, and emergency calling subsystem.",
    "com.apple.securityd": "iOS Keychain, TLS trust, and code-signing verification daemon.",
    "com.apple.lockdownd": "USB pairing, usbmux, and device activation daemon.",
    "com.apple.mobileactivationd": "iOS device activation service.",
    "com.apple.mobile.installd": "App installation and bundle registration daemon.",
    "com.apple.cfprefsd": "System preferences daemon; disabling breaks all apps and settings.",
    "com.apple.configd": "Core network interface and DNS configuration daemon.",
    "com.apple.mDNSResponder": "Core DNS/mDNS resolver; disabling breaks all network resolution.",
    "com.apple.runningboardd": "Process lifecycle and assertion daemon; disabling causes bootloop.",
    "com.apple.assertiond": "Process assertion manager.",
    "com.apple.tccd": "Transparency, Consent, and Control (TCC) privacy permission daemon.",
    "com.apple.keybagd": "Data protection encryption keybag daemon; disabling breaks unlock.",
    "com.apple.MobileFileIntegrity": "AMFI code integrity daemon.",
    "com.apple.lsd": "Launch Services database daemon.",
    "com.apple.UserEventAgent": "System event dispatcher required for boot and hardware events.",
    "com.apple.powerd": "Power, sleep, and charging controller.",
    "com.apple.thermalmonitord": "Hardware thermal protection daemon; disabling risks hardware damage.",
    "com.apple.fseventsd": "Filesystem event subsystem.",
    "com.apple.fairplayd": "Core FairPlay DRM/signing daemon.",
    "com.apple.usbmuxd": "USB multiplexing daemon required for cable recovery.",
    "com.apple.trustd": "TLS certificate trust evaluation daemon.",
    "com.apple.containermanagerd": "App sandbox container manager; disabling breaks all apps.",
    "com.apple.launchd": "PID 1 init process.",
    "com.apple.apsd": "Apple Push Notification service daemon; disabling breaks push & iMessage.",
    "com.openssh.sshd": "OpenSSH daemon; disabling locks out remote SSH recovery.",
    "org.openssh.sshd": "OpenSSH daemon; disabling locks out remote SSH recovery.",
    "openssh-server": "OpenSSH server daemon; disabling locks out remote SSH recovery.",
}

# Core jailbreak bootstrap, package manager, tweak-loader, and SSH recovery dpkg packages.
HARD_PROTECTED_JB_DPKG: dict[str, str] = {
    "base": "Core jailbreak base filesystem layout package.",
    "dpkg": "Debian package manager; removing breaks all package management.",
    "apt": "APT package manager; removing breaks updates and recovery.",
    "apt-utils": "Core APT utilities.",
    "coreutils": "Essential POSIX core utilities.",
    "bash": "Primary login shell.",
    "zsh": "Primary login shell on modern Procursus bootstraps.",
    "dash": "POSIX /bin/sh shell.",
    "sh": "POSIX system shell.",
    "darwintools": "Essential Darwin system tools.",
    "essential": "Core bootstrap metapackage.",
    "firmware": "iOS firmware virtual dependency package.",
    "firmware-sbin": "Core sbin virtual dependency package.",
    "openssh": "OpenSSH remote recovery suite.",
    "openssh-server": "OpenSSH server; removing locks out SSH recovery.",
    "openssh-client": "OpenSSH client utilities.",
    "openssh-sftp-server": "OpenSSH SFTP subsystem.",
    "ellekit": "Rootless tweak injection engine (Dopamine/palera1n).",
    "mobilesubstrate": "Core Substrate tweak injection runtime.",
    "com.ex.substitute": "Core Substitute tweak injection runtime.",
    "org.coolstar.libhooker": "Core libhooker tweak injection runtime.",
    "org.coolstar.sileo": "Primary package manager UI (Sileo).",
    "sileo": "Primary package manager UI (Sileo).",
    "xyz.willy.zebra": "Primary package manager UI (Zebra).",
    "cydia": "Primary package manager UI (Cydia).",
    "procursus-keyring": "Procursus APT signature keyring.",
    "chariz-keyring": "Chariz APT signature keyring.",
    "havoc-keyring": "Havoc APT signature keyring.",
    "sudo": "Privilege escalation utility required for mobile->root maintenance.",
    "uikittools": "Core UIKit maintenance utilities (sbreload, uicache).",
    "launchctl": "LaunchDaemon management binary.",
    "libiosexec1": "Core jailbreak exec compatibility library.",
    "libintl8": "Core gettext runtime required by dpkg/apt.",
    "ca-certificates": "TLS root certificate store required for HTTPS APT repos.",
    "com.opa334.dopamine": "Dopamine jailbreak environment package.",
    "libssl3": "OpenSSL runtime required by OpenSSH and APT.",
    "libcrypto3": "OpenSSL crypto runtime required by OpenSSH and APT.",
    "tar": "Archive utility required by dpkg.",
    "gzip": "Compression utility required by dpkg.",
    "findutils": "Core find/xargs utilities.",
    "grep": "Core grep utility.",
    "sed": "Core sed utility.",
}

HARD_PROTECTED_JB_TWEAKS: set[str] = {
    "substrateloader",
    "ellekit",
    "libhooker",
    "tweakinject",
    "substitute",
    "mobilesubstrate",
    "substratebootstrap",
}

KNOWN_OEM_LAUNCHERS: set[str] = {
    "com.sec.android.app.launcher",
    "com.google.android.apps.nexuslauncher",
    "com.miui.home",
    "com.mi.android.globallauncher",
    "com.oneplus.launcher",
    "com.oplus.launcher",
    "com.motorola.launcher3",
    "com.android.launcher3",
}

KNOWN_ALT_LAUNCHERS: set[str] = {
    "bitpit.launcher",  # Niagara
    "com.teslacoilsw.launcher",  # Nova Launcher
    "app.lawnchair",
    "ch.deletescape.lawnchair.plah",
    "com.microsoft.launcher",
    "com.actionlauncher.playstore",
    "ginlemon.flowerfree",  # Smart Launcher
    "com.kustom.launcher",
    "app.olauncher",
    "org.fossify.launcher",
    "com.kiss.launcher",
    "fr.neamar.kiss",
}

ALL_KNOWN_LAUNCHERS: set[str] = KNOWN_OEM_LAUNCHERS | KNOWN_ALT_LAUNCHERS

# User-declared capabilities mapped to package/setting dependency closures.
CAPABILITY_DEPENDENCY_GRAPH: dict[str, dict[str, Any]] = {
    "android_auto": {
        "os": "android",
        "description": "Wired or wireless Android Auto in-car projection.",
        "protected_packages": [
            "com.google.android.projection.gearhead",
            "com.google.android.gms",
            "com.google.android.gsf",
            "com.google.android.apps.maps",
            "com.google.android.googlequicksearchbox",
            "com.google.android.tts",
        ],
    },
    "banking_play_integrity": {
        "os": "android",
        "description": "Banking apps, tap-to-pay, and Google Play Integrity / SafetyNet attestation.",
        "protected_packages": [
            "com.google.android.gms",
            "com.google.android.gsf",
            "com.android.vending",
            "com.google.android.apps.walletnfcrel",
            "com.samsung.android.spay",
            "com.samsung.android.spayfw",
        ],
    },
    "google_play_store": {
        "os": "android",
        "description": "Google Play Store app installs, updates, and in-app billing.",
        "protected_packages": [
            "com.android.vending",
            "com.google.android.gms",
            "com.google.android.gsf",
            "com.google.android.partnersetup",
        ],
    },
    "rcs_messaging": {
        "os": "android",
        "description": "Google Messages RCS / Carrier Services encrypted chat.",
        "protected_packages": [
            "com.google.android.apps.messaging",
            "com.google.android.ims",
            "com.google.android.gms",
        ],
    },
    "galaxy_watch": {
        "os": "android",
        "description": "Samsung Galaxy Watch / Buds companion pairing and notifications.",
        "protected_packages": [
            "com.samsung.android.app.watchmanager",
            "com.samsung.android.app.watchmanagerstub",
            "com.samsung.android.waterplugin",
            "com.samsung.android.gearoplugin",
            "com.samsung.accessory",
            "com.samsung.android.mobileservice",
            "com.osp.app.signin",
        ],
    },
    "wear_os": {
        "os": "android",
        "description": "Wear OS smartwatch sync and notifications.",
        "protected_packages": [
            "com.google.android.wearable.app",
            "com.google.android.gms",
        ],
    },
    "samsung_pay": {
        "os": "android",
        "description": "Samsung Wallet / Samsung Pay NFC payments.",
        "protected_packages": [
            "com.samsung.android.spay",
            "com.samsung.android.spayfw",
            "com.samsung.android.authfw",
            "com.samsung.android.samsungpass",
            "com.osp.app.signin",
        ],
    },
    "samsung_dex": {
        "os": "android",
        "description": "Samsung DeX external desktop mode.",
        "protected_packages": [
            "com.sec.android.desktopmode.uiservice",
            "com.sec.android.app.desktoplauncher",
            "com.samsung.desktopsystemui",
        ],
    },
    "samsung_cloud": {
        "os": "android",
        "description": "Samsung Account, Find My Mobile, and Samsung Cloud sync.",
        "protected_packages": [
            "com.osp.app.signin",
            "com.samsung.android.scloud",
            "com.samsung.android.fmm",
            "com.samsung.android.mobileservice",
        ],
    },
    "work_profile": {
        "os": "android",
        "description": "Android Work Profile / Shelter / Insular app quarantine.",
        "protected_packages": [
            "com.android.managedprovisioning",
            "com.google.android.apps.work.clouddpc",
        ],
    },
    "voice_assistant": {
        "os": "android",
        "description": "Hands-free Google Assistant / Gemini / Bixby wake words.",
        "protected_packages": [
            "com.google.android.googlequicksearchbox",
            "com.android.hotwordenrollment.okgoogle",
            "com.android.hotwordenrollment.xgoogle",
            "com.samsung.android.bixby.agent",
        ],
    },
    "find_my_device": {
        "os": "android",
        "description": "Google Find My Device / Samsung Find My Mobile anti-theft location.",
        "protected_packages": [
            "com.google.android.gms",
            "com.google.android.apps.adm",
            "com.samsung.android.fmm",
        ],
    },
    "biometrics_passkeys": {
        "os": "android",
        "description": "Fingerprint/face unlock, Android Keystore, and FIDO2 passkeys.",
        "protected_packages": [
            "com.google.android.gms",
            "com.android.keychain",
            "com.samsung.android.biometrics.app.setting",
        ],
    },
    "find_my_iphone": {
        "os": "ios",
        "description": "Apple Find My iPhone and Activation Lock protection.",
        "protected_bundle_ids": ["com.apple.findmy"],
        "protected_daemons": ["com.apple.findmydeviced", "com.apple.fmfd", "com.apple.searchpartyd"],
    },
    "icloud_sync": {
        "os": "ios",
        "description": "iCloud Drive, Photos, Keychain, and backup sync.",
        "protected_bundle_ids": ["com.apple.DocumentsApp", "com.apple.mobileslideshow"],
        "protected_daemons": ["com.apple.cloudd", "com.apple.bird", "com.apple.cloudphotod"],
    },
    "carplay": {
        "os": "ios",
        "description": "Apple CarPlay navigation and media projection.",
        "protected_bundle_ids": ["com.apple.Maps", "com.apple.Music"],
        "protected_daemons": ["com.apple.CarPlayApp", "com.apple.iaptransportd"],
    },
    "apple_pay": {
        "os": "ios",
        "description": "Apple Wallet & Apple Pay NFC payments.",
        "protected_bundle_ids": ["com.apple.Passbook"],
        "protected_daemons": ["com.apple.passd", "com.apple.nfcd"],
    },
    "imessage_facetime": {
        "os": "ios",
        "description": "Apple iMessage and FaceTime encrypted messaging/calling.",
        "protected_bundle_ids": ["com.apple.MobileSMS", "com.apple.facetime"],
        "protected_daemons": ["com.apple.identityservicesd", "com.apple.imagent"],
    },
    "jailbreak_recovery": {
        "os": "ios_jb",
        "description": "Jailbroken iOS SSH recovery, package manager, and tweak loader integrity.",
        "protected_packages": ["openssh-server", "dpkg", "apt", "ellekit", "uikittools"],
        "protected_daemons": ["com.openssh.sshd", "org.openssh.sshd", "com.apple.SpringBoard"],
    },
}

_FQDN_RE = re.compile(
    r"^(?=.{1,253}\Z)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+\Z"
)
_ANDROID_PKG_RE = re.compile(r"^[A-Za-z0-9_]+(\.[A-Za-z0-9_]+)+\Z")
_IOS_BUNDLE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]*(\.[A-Za-z0-9-]+)+\Z")
_IOS_PROFILE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,127}\Z")
_JB_DPKG_RE = re.compile(r"^[a-z0-9][a-z0-9+.-]{1,127}\Z")
_JB_DAEMON_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,127}\Z")
_JB_TWEAK_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
_SETTING_KEY_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}\Z")
_SHELL_UNSAFE_RE = re.compile(r"[;&|`$<>\\\r\n\x00]")
_APPOP_RE = re.compile(r"^[A-Z0-9_:]{2,64}\Z")
_PERM_RE = re.compile(r"^android\.permission\.[A-Z0-9_]{2,80}\Z")
_CACHE_SIZE_RE = re.compile(r"^[0-9]{1,4}[KMG]?\Z")
_VALID_SETTINGS_NAMESPACES = {"global", "secure", "system"}
_VALID_PRIVATE_DNS_MODES = {"off", "opportunistic", "hostname"}
_VALID_APPOP_MODES = {"allow", "ignore", "deny", "default", "foreground"}
_MUTATING_REMOVAL_KINDS = {"disable_package", "uninstall_user0", "uninstall_user_app", "uninstall_ios_app"}


@dataclass(frozen=True)
class BrickGuardFinding:
    action_id: str
    target: str
    severity: str  # block | warn
    reason_code: str
    message: str
    capability: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class BrickGuardVerdict:
    passed: bool
    declared_capabilities: list[str]
    safe_actions: list[PlannedAction] = field(default_factory=list)
    blocked_actions: list[PlannedAction] = field(default_factory=list)
    findings: list[BrickGuardFinding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "declared_capabilities": list(self.declared_capabilities),
            "safe_count": len(self.safe_actions),
            "blocked_count": len(self.blocked_actions),
            "safe_actions": [a.to_dict() for a in self.safe_actions],
            "blocked_actions": [a.to_dict() for a in self.blocked_actions],
            "findings": [f.to_dict() for f in self.findings],
        }


def list_capabilities(os_filter: str | None = None) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for name, meta in sorted(CAPABILITY_DEPENDENCY_GRAPH.items()):
        if os_filter and meta["os"] != os_filter:
            continue
        rows.append(
            {
                "capability": name,
                "os": meta["os"],
                "description": meta["description"],
                "protected_count": len(meta.get("protected_packages", []))
                + len(meta.get("protected_bundle_ids", []))
                + len(meta.get("protected_daemons", [])),
            }
        )
    return rows


def evaluate_actions(
    actions: list[PlannedAction],
    *,
    declared_capabilities: list[str] | None = None,
    installed_packages: set[str] | None = None,
    enabled_packages: set[str] | None = None,
    custom_protected: set[str] | None = None,
) -> BrickGuardVerdict:
    """Validate every planned action against boot safety, capability closures, injection safety, and bounds."""
    caps = sorted(set(declared_capabilities or []))
    custom = set(custom_protected or set())
    installed = set(installed_packages) if installed_packages is not None else None
    enabled = set(enabled_packages) if enabled_packages is not None else None

    # Build active capability protection map: package/daemon -> list[capability]
    cap_protected: dict[str, list[str]] = {}
    cap_protected_daemons: dict[str, list[str]] = {}
    hard_daemons_lower = {k.lower(): v for k, v in HARD_PROTECTED_JB_DAEMONS.items()}
    custom_lower = {c.lower() for c in custom}
    for cap in caps:
        meta = CAPABILITY_DEPENDENCY_GRAPH.get(cap)
        if not meta:
            continue
        for pkg in meta.get("protected_packages", []):
            cap_protected.setdefault(pkg, []).append(cap)
        for bid in meta.get("protected_bundle_ids", []):
            cap_protected.setdefault(bid, []).append(cap)
        for dmn in meta.get("protected_daemons", []):
            cap_protected_daemons.setdefault(dmn.lower(), []).append(cap)

    # Pre-compute full set of packages removed in this plan (prevents multi-launcher simultaneous removal).
    planned_removals: set[str] = {
        a.target
        for a in actions
        if a.os == DeviceOS.ANDROID and a.kind in {"disable_package", "uninstall_user0", "uninstall_user_app"}
    }
    planned_dns_specifiers: list[str] = [
        str(a.parameters.get("value", ""))
        for a in actions
        if a.kind == "set_setting"
        and str(a.parameters.get("namespace", "")) == "global"
        and str(a.parameters.get("key", a.target)) == "private_dns_specifier"
    ]

    safe_actions: list[PlannedAction] = []
    blocked_actions: list[PlannedAction] = []
    findings: list[BrickGuardFinding] = []

    for action in actions:
        action_blocks: list[BrickGuardFinding] = []

        # 1. Require explicit reversibility for automated device mutations (except cache trim & user-confirmed 3p uninstall).
        if (
            action.mutates_target
            and action.kind not in {"trim_caches", "manual_guided", "uninstall_user_app"}
            and not action.revert_kind
        ):
            action_blocks.append(
                BrickGuardFinding(
                    action_id=action.action_id,
                    target=action.target,
                    severity="block",
                    reason_code="UNREVERSIBLE_MUTATION",
                    message="Mutating action has no paired revert operation; SuperPhreak requires reversible plans.",
                )
            )

        # 2. Package removal/disable safety rules (do NOT strip away control/newline bytes before checking!).
        if action.kind in _MUTATING_REMOVAL_KINDS:
            pkg = action.target
            pkg_re = _IOS_BUNDLE_RE if action.os == DeviceOS.IOS else _ANDROID_PKG_RE
            if not pkg_re.match(pkg):
                action_blocks.append(
                    BrickGuardFinding(
                        action_id=action.action_id,
                        target=pkg,
                        severity="block",
                        reason_code="INVALID_PACKAGE_IDENTIFIER",
                        message=f"Refusing non-canonical package identifier '{pkg!r}'.",
                    )
                )
            if pkg in HARD_PROTECTED_PACKAGES:
                code = (
                    "XIAOMI_BOOTLOOP_TRAP"
                    if pkg.startswith(("com.miui.", "com.xiaomi."))
                    else "HARD_BOOT_CRITICAL"
                )
                action_blocks.append(
                    BrickGuardFinding(
                        action_id=action.action_id,
                        target=pkg,
                        severity="block",
                        reason_code=code,
                        message=HARD_PROTECTED_PACKAGES[pkg],
                    )
                )
            if pkg in custom:
                action_blocks.append(
                    BrickGuardFinding(
                        action_id=action.action_id,
                        target=pkg,
                        severity="block",
                        reason_code="CUSTOM_PROTECTED_PACKAGE",
                        message=f"Package '{pkg}' is explicitly pinned in your manifest protected list.",
                    )
                )
            if pkg in cap_protected:
                for cap in cap_protected[pkg]:
                    action_blocks.append(
                        BrickGuardFinding(
                            action_id=action.action_id,
                            target=pkg,
                            severity="block",
                            reason_code="CAPABILITY_DEPENDENCY",
                            capability=cap,
                            message=(
                                f"Package '{pkg}' is required by declared capability '{cap}' "
                                f"({CAPABILITY_DEPENDENCY_GRAPH[cap]['description']})."
                            ),
                        )
                    )
            if action.os == DeviceOS.ANDROID and pkg in ALL_KNOWN_LAUNCHERS:
                # Disabled launchers do NOT count as usable surviving launchers!
                active_pool = enabled if enabled is not None else (installed or set())
                remaining_launchers = (active_pool & ALL_KNOWN_LAUNCHERS) - planned_removals
                if not remaining_launchers:
                    action_blocks.append(
                        BrickGuardFinding(
                            action_id=action.action_id,
                            target=pkg,
                            severity="block",
                            reason_code="LAST_LAUNCHER_TRAP",
                            message=(
                                f"Refusing to remove launcher '{pkg}': no verified enabled alternative launcher "
                                "would survive this plan on the device."
                            ),
                        )
                    )

        # 3. Android AppOps safety rules.
        if action.kind == "set_appop":
            pkg = action.target
            op = str(action.parameters.get("op", ""))
            mode = str(action.parameters.get("mode", ""))
            if not _ANDROID_PKG_RE.match(pkg):
                action_blocks.append(
                    BrickGuardFinding(
                        action_id=action.action_id,
                        target=pkg,
                        severity="block",
                        reason_code="INVALID_PACKAGE_IDENTIFIER",
                        message=f"Invalid Android package identifier '{pkg}' for AppOp.",
                    )
                )
            if pkg in HARD_PROTECTED_PACKAGES:
                action_blocks.append(
                    BrickGuardFinding(
                        action_id=action.action_id,
                        target=pkg,
                        severity="block",
                        reason_code="HARD_BOOT_CRITICAL",
                        message=f"Refusing to restrict AppOps on boot-critical package '{pkg}'.",
                    )
                )
            if pkg in custom:
                action_blocks.append(
                    BrickGuardFinding(
                        action_id=action.action_id,
                        target=pkg,
                        severity="block",
                        reason_code="CUSTOM_PROTECTED_PACKAGE",
                        message=f"Package '{pkg}' is protected in your manifest.",
                    )
                )
            if pkg in cap_protected:
                for cap in cap_protected[pkg]:
                    action_blocks.append(
                        BrickGuardFinding(
                            action_id=action.action_id,
                            target=pkg,
                            severity="block",
                            reason_code="CAPABILITY_DEPENDENCY",
                            capability=cap,
                            message=f"Refusing AppOp restriction on '{pkg}' required by declared capability '{cap}'.",
                        )
                    )
            if not _APPOP_RE.match(op) or mode not in _VALID_APPOP_MODES:
                action_blocks.append(
                    BrickGuardFinding(
                        action_id=action.action_id,
                        target=pkg,
                        severity="block",
                        reason_code="INVALID_APPOP",
                        message=f"Invalid AppOp '{op}' or mode '{mode}'.",
                    )
                )

        # 3b. Android runtime permission revocation safety rules (never strip hard/capability-protected core apps).
        if action.kind == "revoke_permission":
            pkg = action.target
            perm = str(action.parameters.get("permission", ""))
            if not _ANDROID_PKG_RE.match(pkg):
                action_blocks.append(
                    BrickGuardFinding(
                        action_id=action.action_id,
                        target=pkg,
                        severity="block",
                        reason_code="INVALID_PACKAGE_IDENTIFIER",
                        message=f"Invalid Android package identifier '{pkg!r}' for permission revoke.",
                    )
                )
            if not _PERM_RE.match(perm):
                action_blocks.append(
                    BrickGuardFinding(
                        action_id=action.action_id,
                        target=pkg,
                        severity="block",
                        reason_code="INVALID_PERMISSION",
                        message=f"Invalid Android permission identifier '{perm!r}'.",
                    )
                )
            if pkg in HARD_PROTECTED_PACKAGES:
                action_blocks.append(
                    BrickGuardFinding(
                        action_id=action.action_id,
                        target=pkg,
                        severity="block",
                        reason_code="HARD_BOOT_CRITICAL",
                        message=f"Refusing to revoke permissions on boot-critical package '{pkg}'.",
                    )
                )
            if pkg in custom:
                action_blocks.append(
                    BrickGuardFinding(
                        action_id=action.action_id,
                        target=pkg,
                        severity="block",
                        reason_code="CUSTOM_PROTECTED_PACKAGE",
                        message=f"Package '{pkg}' is protected in your manifest.",
                    )
                )
            if pkg in cap_protected:
                for cap in cap_protected[pkg]:
                    action_blocks.append(
                        BrickGuardFinding(
                            action_id=action.action_id,
                            target=pkg,
                            severity="block",
                            reason_code="CAPABILITY_DEPENDENCY",
                            capability=cap,
                            message=f"Refusing permission revoke on '{pkg}' required by declared capability '{cap}'.",
                        )
                    )

        # 4. Android Settings bounds, namespace, and remote-shell injection safety (no pre-stripping!).
        if action.kind == "set_setting":
            ns = str(action.parameters.get("namespace", ""))
            key = str(action.parameters.get("key", action.target))
            val = str(action.parameters.get("value", ""))
            if ns not in _VALID_SETTINGS_NAMESPACES:
                action_blocks.append(
                    BrickGuardFinding(
                        action_id=action.action_id,
                        target=key,
                        severity="block",
                        reason_code="INVALID_SETTING_NAMESPACE",
                        message=f"Unsupported Android settings namespace '{ns}'.",
                    )
                )
            if not _SETTING_KEY_RE.match(key):
                action_blocks.append(
                    BrickGuardFinding(
                        action_id=action.action_id,
                        target=key,
                        severity="block",
                        reason_code="INVALID_SETTING_KEY",
                        message=f"Unsafe or malformed Android setting key '{key}'.",
                    )
                )
            if _SHELL_UNSAFE_RE.search(val):
                action_blocks.append(
                    BrickGuardFinding(
                        action_id=action.action_id,
                        target=key,
                        severity="block",
                        reason_code="UNSAFE_SETTING_VALUE",
                        message=f"Refusing setting value containing shell metacharacters or control bytes for '{ns}/{key}'.",
                    )
                )
            if key in {
                "window_animation_scale",
                "transition_animation_scale",
                "animator_duration_scale",
            }:
                try:
                    fval = float(val)
                except ValueError:
                    fval = -1.0
                if not (0.0 <= fval <= 2.0):
                    action_blocks.append(
                        BrickGuardFinding(
                            action_id=action.action_id,
                            target=key,
                            severity="block",
                            reason_code="INVALID_SETTING_RANGE",
                            message=f"Animation scale '{val}' outside safe range [0.0, 2.0].",
                        )
                    )
            if key == "private_dns_mode":
                if val not in _VALID_PRIVATE_DNS_MODES:
                    action_blocks.append(
                        BrickGuardFinding(
                            action_id=action.action_id,
                            target=key,
                            severity="block",
                            reason_code="INVALID_DNS_MODE",
                            message=f"Invalid private_dns_mode '{val}'; expected off, opportunistic, or hostname.",
                        )
                    )
                elif val == "hostname" and not any(_FQDN_RE.match(s) for s in planned_dns_specifiers):
                    action_blocks.append(
                        BrickGuardFinding(
                            action_id=action.action_id,
                            target=key,
                            severity="block",
                            reason_code="MISSING_DNS_HOSTNAME",
                            message="Setting private_dns_mode=hostname without a valid private_dns_specifier FQDN in the plan can break connectivity.",
                        )
                    )
            if key == "private_dns_specifier" and val and not _FQDN_RE.match(val):
                action_blocks.append(
                    BrickGuardFinding(
                        action_id=action.action_id,
                        target=key,
                        severity="block",
                        reason_code="INVALID_DNS_HOSTNAME",
                        message=f"Private DNS hostname '{val}' is not a valid FQDN; setting it could break internet access.",
                    )
                )

        # 5. Display density safety bounds.
        if action.kind == "set_display_density":
            raw_dpi = action.parameters.get("density")
            try:
                dpi = int(raw_dpi) if raw_dpi != "reset" else 400
            except (TypeError, ValueError):
                dpi = -1
            if raw_dpi != "reset" and not (160 <= dpi <= 720):
                action_blocks.append(
                    BrickGuardFinding(
                        action_id=action.action_id,
                        target=action.target,
                        severity="block",
                        reason_code="INVALID_SETTING_RANGE",
                        message=f"Display density '{raw_dpi}' outside safe readable range [160, 720] DPI.",
                    )
                )

        # 6. iOS profile safety checks (including path traversal and newline protection on target ID).
        if action.kind in {"install_ios_profile", "remove_ios_profile"}:
            pid = action.target
            if not _IOS_PROFILE_ID_RE.match(pid) or ".." in pid:
                action_blocks.append(
                    BrickGuardFinding(
                        action_id=action.action_id,
                        target=pid,
                        severity="block",
                        reason_code="INVALID_PROFILE_IDENTIFIER",
                        message=f"Refusing unsafe iOS profile identifier '{pid!r}'.",
                    )
                )
        if action.kind == "install_ios_profile":
            doh_url = action.parameters.get("doh_url")
            dot_host = action.parameters.get("dot_hostname")
            if doh_url and (not str(doh_url).startswith("https://") or _SHELL_UNSAFE_RE.search(str(doh_url))):
                action_blocks.append(
                    BrickGuardFinding(
                        action_id=action.action_id,
                        target=action.target,
                        severity="block",
                        reason_code="INSECURE_DNS_URL",
                        message="iOS encrypted DNS DoH URL must use https:// without control/shell characters.",
                    )
                )
            if dot_host and not _FQDN_RE.match(str(dot_host)):
                action_blocks.append(
                    BrickGuardFinding(
                        action_id=action.action_id,
                        target=action.target,
                        severity="block",
                        reason_code="INVALID_DNS_HOSTNAME",
                        message=f"iOS DoT hostname '{dot_host!r}' is not a valid FQDN.",
                    )
                )

        # 7. Cache trim bounds & revert_parameters sanity checks.
        if action.kind == "trim_caches":
            sz = str(action.parameters.get("target_free_bytes", "10G"))
            if not _CACHE_SIZE_RE.match(sz):
                action_blocks.append(
                    BrickGuardFinding(
                        action_id=action.action_id,
                        target=action.target,
                        severity="block",
                        reason_code="INVALID_SETTING_RANGE",
                        message=f"Invalid cache trim size '{sz!r}'.",
                    )
                )
        if action.revert_kind in {"set_setting", "delete_or_restore_setting"} and action.revert_parameters:
            rns = str(action.revert_parameters.get("namespace", action.parameters.get("namespace", "")))
            rkey = str(action.revert_parameters.get("key", action.target))
            rval = action.revert_parameters.get("value")
            if rns not in _VALID_SETTINGS_NAMESPACES or not _SETTING_KEY_RE.match(rkey):
                action_blocks.append(
                    BrickGuardFinding(
                        action_id=action.action_id,
                        target=rkey,
                        severity="block",
                        reason_code="INVALID_REVERT_PARAMETERS",
                        message=f"Unsafe revert setting selector '{rns}/{rkey!r}'.",
                    )
                )
            if rval is not None and _SHELL_UNSAFE_RE.search(str(rval)):
                action_blocks.append(
                    BrickGuardFinding(
                        action_id=action.action_id,
                        target=rkey,
                        severity="block",
                        reason_code="INVALID_REVERT_PARAMETERS",
                        message="Unsafe shell/control character inside revert setting value.",
                    )
                )
        if action.revert_kind == "remove_ios_profile" and action.revert_parameters:
            rpid = str(action.revert_parameters.get("profile_id", action.target))
            if not _IOS_PROFILE_ID_RE.match(rpid) or ".." in rpid:
                action_blocks.append(
                    BrickGuardFinding(
                        action_id=action.action_id,
                        target=rpid,
                        severity="block",
                        reason_code="INVALID_REVERT_PARAMETERS",
                        message=f"Unsafe revert iOS profile identifier '{rpid!r}'.",
                    )
                )

        # 8. Jailbroken iOS (ios_jb) safety rules: dpkg packages, LaunchDaemons, tweaks, hosts & Choicy.
        if action.kind == "jb_remove_dpkg":
            dpkg = action.target
            if not _JB_DPKG_RE.match(dpkg) or ".." in dpkg:
                action_blocks.append(
                    BrickGuardFinding(
                        action_id=action.action_id,
                        target=dpkg,
                        severity="block",
                        reason_code="INVALID_PACKAGE_IDENTIFIER",
                        message=f"Refusing invalid dpkg package identifier '{dpkg!r}'.",
                    )
                )
            if dpkg in HARD_PROTECTED_JB_DPKG:
                action_blocks.append(
                    BrickGuardFinding(
                        action_id=action.action_id,
                        target=dpkg,
                        severity="block",
                        reason_code="JB_BOOTSTRAP_CRITICAL",
                        message=HARD_PROTECTED_JB_DPKG[dpkg],
                    )
                )
            if dpkg in custom:
                action_blocks.append(
                    BrickGuardFinding(
                        action_id=action.action_id,
                        target=dpkg,
                        severity="block",
                        reason_code="CUSTOM_PROTECTED_PACKAGE",
                        message=f"Package '{dpkg}' is pinned in your protected list.",
                    )
                )
            if dpkg in cap_protected:
                for cap in cap_protected[dpkg]:
                    action_blocks.append(
                        BrickGuardFinding(
                            action_id=action.action_id,
                            target=dpkg,
                            severity="block",
                            reason_code="CAPABILITY_DEPENDENCY",
                            capability=cap,
                            message=f"Package '{dpkg}' is protected by declared capability '{cap}'.",
                        )
                    )

        if action.kind in {"jb_disable_daemon", "jb_enable_daemon"}:
            label = action.target
            if not _JB_DAEMON_RE.match(label) or ".." in label:
                action_blocks.append(
                    BrickGuardFinding(
                        action_id=action.action_id,
                        target=label,
                        severity="block",
                        reason_code="INVALID_DAEMON_LABEL",
                        message=f"Refusing invalid LaunchDaemon label '{label!r}'.",
                    )
                )
            if action.kind == "jb_disable_daemon":
                lbl_low = label.lower()
                if lbl_low in hard_daemons_lower:
                    action_blocks.append(
                        BrickGuardFinding(
                            action_id=action.action_id,
                            target=label,
                            severity="block",
                            reason_code="JB_DAEMON_BOOT_CRITICAL",
                            message=hard_daemons_lower[lbl_low],
                        )
                    )
                if lbl_low in custom_lower:
                    action_blocks.append(
                        BrickGuardFinding(
                            action_id=action.action_id,
                            target=label,
                            severity="block",
                            reason_code="CUSTOM_PROTECTED_DAEMON",
                            message=f"LaunchDaemon '{label}' is pinned in your protected list.",
                        )
                    )
                if lbl_low in cap_protected_daemons:
                    for cap in cap_protected_daemons[lbl_low]:
                        action_blocks.append(
                            BrickGuardFinding(
                                action_id=action.action_id,
                                target=label,
                                severity="block",
                                reason_code="CAPABILITY_DEPENDENCY",
                                capability=cap,
                                message=(
                                    f"LaunchDaemon '{label}' is required by declared capability '{cap}' "
                                    f"({CAPABILITY_DEPENDENCY_GRAPH[cap]['description']})."
                                ),
                            )
                        )

        if action.kind == "jb_toggle_tweak":
            base = action.target
            if base.endswith(".dylib.disabled"):
                base = base[:-15]
            elif base.endswith(".dylib"):
                base = base[:-6]
            if not _JB_TWEAK_RE.match(base) or ".." in base:
                action_blocks.append(
                    BrickGuardFinding(
                        action_id=action.action_id,
                        target=action.target,
                        severity="block",
                        reason_code="INVALID_TWEAK_NAME",
                        message=f"Refusing unsafe tweak dylib name '{action.target!r}'.",
                    )
                )
            if not bool(action.parameters.get("enabled", True)) and base.lower() in HARD_PROTECTED_JB_TWEAKS:
                action_blocks.append(
                    BrickGuardFinding(
                        action_id=action.action_id,
                        target=action.target,
                        severity="block",
                        reason_code="JB_INJECTOR_CRITICAL",
                        message=f"Refusing to disable core tweak loader library '{action.target}'.",
                    )
                )

        if action.kind == "jb_choicy_toggle":
            bid = action.target
            if not _IOS_BUNDLE_RE.match(bid) or ".." in bid:
                action_blocks.append(
                    BrickGuardFinding(
                        action_id=action.action_id,
                        target=bid,
                        severity="block",
                        reason_code="INVALID_BUNDLE_IDENTIFIER",
                        message=f"Refusing invalid iOS bundle identifier '{bid!r}' for Choicy toggle.",
                    )
                )

        if action_blocks:
            blocked_actions.append(action)
            findings.extend(action_blocks)
        else:
            safe_actions.append(action)

    return BrickGuardVerdict(
        passed=len(blocked_actions) == 0,
        declared_capabilities=caps,
        safe_actions=safe_actions,
        blocked_actions=blocked_actions,
        findings=findings,
    )
