"""Clean-room built-in intelligence + pluggable user-synced community feeds (UAD-NG, Exodus, DNS lists)."""

from __future__ import annotations

import json
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from superphreak import __version__
from superphreak.domain.errors import ErrorCategory, SuperPhreakError
from superphreak.domain.evidence import compute_sha256_bytes

# Clean-room built-in tracker SDK DEX class prefixes (MITNC-1.1 original compilation).
BUILTIN_TRACKER_SDK_SIGNATURES: list[dict[str, str]] = [
    {"prefix": "com.appsflyer.", "name": "AppsFlyer", "category": "attribution"},
    {"prefix": "com.adjust.sdk.", "name": "Adjust", "category": "attribution"},
    {"prefix": "com.facebook.appevents.", "name": "Meta App Events", "category": "analytics"},
    {"prefix": "com.facebook.ads.", "name": "Meta Audience Network", "category": "advertising"},
    {"prefix": "com.google.firebase.analytics.", "name": "Google Firebase Analytics", "category": "analytics"},
    {"prefix": "com.google.android.gms.ads.", "name": "Google AdMob / Ads", "category": "advertising"},
    {"prefix": "com.google.firebase.crashlytics.", "name": "Firebase Crashlytics", "category": "crash_telemetry"},
    {"prefix": "com.braze.", "name": "Braze", "category": "marketing_analytics"},
    {"prefix": "com.appboy.", "name": "Braze (Appboy)", "category": "marketing_analytics"},
    {"prefix": "com.kochava.", "name": "Kochava", "category": "attribution"},
    {"prefix": "io.branch.referral.", "name": "Branch Metrics", "category": "attribution"},
    {"prefix": "com.mixpanel.", "name": "Mixpanel", "category": "analytics"},
    {"prefix": "com.amplitude.", "name": "Amplitude", "category": "analytics"},
    {"prefix": "com.segment.analytics.", "name": "Segment", "category": "analytics"},
    {"prefix": "com.onesignal.", "name": "OneSignal", "category": "push_analytics"},
    {"prefix": "com.ironsource.", "name": "ironSource", "category": "advertising"},
    {"prefix": "com.unity3d.ads.", "name": "Unity Ads", "category": "advertising"},
    {"prefix": "com.bytedance.sdk.openadsdk.", "name": "Pangle / ByteDance Ads", "category": "advertising"},
    {"prefix": "com.applovin.", "name": "AppLovin", "category": "advertising"},
    {"prefix": "com.chartboost.", "name": "Chartboost", "category": "advertising"},
    {"prefix": "com.flurry.", "name": "Flurry Analytics", "category": "analytics"},
    {"prefix": "com.singular.sdk.", "name": "Singular", "category": "attribution"},
    {"prefix": "com.clevertap.", "name": "CleverTap", "category": "marketing_analytics"},
    {"prefix": "com.datadog.", "name": "Datadog RUM", "category": "telemetry"},
    {"prefix": "com.newrelic.", "name": "New Relic Mobile", "category": "telemetry"},
    {"prefix": "com.urbanairship.", "name": "Airship", "category": "push_analytics"},
    {"prefix": "com.moengage.", "name": "MoEngage", "category": "marketing_analytics"},
    {"prefix": "com.vungle.", "name": "Liftoff / Vungle", "category": "advertising"},
    {"prefix": "com.inmobi.", "name": "InMobi", "category": "advertising"},
    {"prefix": "com.taboola.", "name": "Taboola", "category": "advertising"},
    {"prefix": "io.sentry.", "name": "Sentry", "category": "crash_telemetry"},
    {"prefix": "com.bugsnag.", "name": "Bugsnag", "category": "crash_telemetry"},
]

# Clean-room built-in tracker & telemetry domain suffix catalog.
BUILTIN_TRACKER_DOMAINS: dict[str, dict[str, str]] = {
    "appsflyer.com": {"name": "AppsFlyer", "category": "attribution"},
    "appsflyersdk.com": {"name": "AppsFlyer", "category": "attribution"},
    "adjust.com": {"name": "Adjust", "category": "attribution"},
    "adjust.io": {"name": "Adjust", "category": "attribution"},
    "app-measurement.com": {"name": "Google App Measurement", "category": "analytics"},
    "crashlytics.com": {"name": "Firebase Crashlytics", "category": "crash_telemetry"},
    "doubleclick.net": {"name": "Google DoubleClick", "category": "advertising"},
    "googlesyndication.com": {"name": "Google AdSense/AdMob", "category": "advertising"},
    "googleadservices.com": {"name": "Google Ads", "category": "advertising"},
    "graph.facebook.com": {"name": "Meta Graph Telemetry", "category": "analytics"},
    "graph.instagram.com": {"name": "Meta/Instagram Telemetry", "category": "analytics"},
    "braze.com": {"name": "Braze", "category": "marketing_analytics"},
    "appboy.com": {"name": "Braze", "category": "marketing_analytics"},
    "branch.io": {"name": "Branch Metrics", "category": "attribution"},
    "mixpanel.com": {"name": "Mixpanel", "category": "analytics"},
    "amplitude.com": {"name": "Amplitude", "category": "analytics"},
    "segment.io": {"name": "Segment", "category": "analytics"},
    "segment.com": {"name": "Segment", "category": "analytics"},
    "onesignal.com": {"name": "OneSignal", "category": "push_analytics"},
    "kochava.com": {"name": "Kochava", "category": "attribution"},
    "singular.net": {"name": "Singular", "category": "attribution"},
    "applovin.com": {"name": "AppLovin", "category": "advertising"},
    "unityads.unity3d.com": {"name": "Unity Ads", "category": "advertising"},
    "supersonicads.com": {"name": "ironSource", "category": "advertising"},
    "is.com": {"name": "ironSource", "category": "advertising"},
    "scorecardresearch.com": {"name": "Comscore", "category": "analytics"},
    "demdex.net": {"name": "Adobe Audience Manager", "category": "advertising"},
    "omtrdc.net": {"name": "Adobe Analytics", "category": "analytics"},
    "taboola.com": {"name": "Taboola", "category": "advertising"},
    "outbrain.com": {"name": "Outbrain", "category": "advertising"},
    "criteo.com": {"name": "Criteo", "category": "advertising"},
    "adsrvr.org": {"name": "The Trade Desk", "category": "advertising"},
    "adnxs.com": {"name": "Xandr / AppNexus", "category": "advertising"},
    "pubmatic.com": {"name": "PubMatic", "category": "advertising"},
    "rubiconproject.com": {"name": "Magnite / Rubicon", "category": "advertising"},
    "vungle.com": {"name": "Liftoff / Vungle", "category": "advertising"},
    "inmobi.com": {"name": "InMobi", "category": "advertising"},
    "flurry.com": {"name": "Flurry", "category": "analytics"},
    "pangle-global.com": {"name": "ByteDance Pangle", "category": "advertising"},
    "byteoversea.com": {"name": "ByteDance Telemetry", "category": "analytics"},
    "tiktokv.com": {"name": "TikTok Telemetry", "category": "analytics"},
    "sentry.io": {"name": "Sentry", "category": "crash_telemetry"},
    "bugsnag.com": {"name": "Bugsnag", "category": "crash_telemetry"},
    "datadoghq.com": {"name": "Datadog", "category": "telemetry"},
    "newrelic.com": {"name": "New Relic", "category": "telemetry"},
    "urbanairship.com": {"name": "Airship", "category": "push_analytics"},
    "clevertap-prod.com": {"name": "CleverTap", "category": "marketing_analytics"},
    "tapjoy.com": {"name": "Tapjoy", "category": "advertising"},
    "chartboost.com": {"name": "Chartboost", "category": "advertising"},
}

# Clean-room multi-OEM Android bloatware classification table (MITNC-1.1 original compilation).
# Supplemented at runtime when user syncs UAD-NG (`superphreak feeds sync uad-ng`).
BUILTIN_BLOAT_PACKAGES: dict[str, dict[str, str]] = {
    # --- Carrier Bloatware & Silent App Installers (AppCloud / DT Ignite / Carrier Hubs) ---
    "com.aura.oobe.samsung": {"tier": "recommended", "oem": "carrier", "notes": "IronSource/AppCloud carrier app-push agent."},
    "com.aura.oobe.samsung.gl": {"tier": "recommended", "oem": "carrier", "notes": "Global AppCloud carrier app-push agent."},
    "com.aura.oobe.vodafone": {"tier": "recommended", "oem": "carrier", "notes": "Vodafone AppCloud silent app installer."},
    "com.aura.oobe.att": {"tier": "recommended", "oem": "carrier", "notes": "AT&T AppCloud silent app installer."},
    "com.dti.folderlauncher": {"tier": "recommended", "oem": "carrier", "notes": "Digital Turbine Ignite sponsored app installer."},
    "com.dti.samsung": {"tier": "recommended", "oem": "carrier", "notes": "Digital Turbine Samsung carrier installer."},
    "com.dti.att": {"tier": "recommended", "oem": "carrier", "notes": "Digital Turbine AT&T carrier installer."},
    "com.dti.tracfone": {"tier": "recommended", "oem": "carrier", "notes": "Digital Turbine TracFone carrier installer."},
    "com.dti.motorola": {"tier": "recommended", "oem": "carrier", "notes": "Digital Turbine Motorola carrier installer."},
    "com.ironsrc.aura.tmo": {"tier": "recommended", "oem": "carrier", "notes": "T-Mobile IronSource Aura bloat installer."},
    "com.tmobile.pr.adapt": {"tier": "recommended", "oem": "carrier", "notes": "T-Mobile AppSelector sponsored installer."},
    "com.tmobile.echolocate": {"tier": "recommended", "oem": "carrier", "notes": "T-Mobile background diagnostic telemetry agent."},
    "com.LogiaGroup.LogiaDeck": {"tier": "recommended", "oem": "carrier", "notes": "Carrier sponsored news/app deck."},
    "com.verizon.mips.services": {"tier": "recommended", "oem": "carrier", "notes": "Verizon Mobile Services Manager bloat installer."},
    "com.verizon.llkagent": {"tier": "recommended", "oem": "carrier", "notes": "Verizon demo/telemetry agent."},
    "com.vzw.hss.myverizon": {"tier": "advanced", "oem": "carrier", "notes": "My Verizon account app (uninstall if unused)."},
    "com.att.dh": {"tier": "recommended", "oem": "carrier", "notes": "AT&T Device Help promotional hub."},
    "com.att.mobile.android.vvm": {"tier": "advanced", "oem": "carrier", "notes": "AT&T Visual Voicemail (keep if you use it)."},
    "com.sprint.ms.smf.services": {"tier": "recommended", "oem": "carrier", "notes": "Legacy Sprint/T-Mobile carrier bloat agent."},
    "com.orange.aura.oobe": {"tier": "recommended", "oem": "carrier", "notes": "Orange AppCloud silent installer."},
    # --- Meta / Facebook / Partner Pre-Install Stubs ---
    "com.facebook.system": {"tier": "recommended", "oem": "meta", "notes": "Pre-installed Meta App Installer stub."},
    "com.facebook.appmanager": {"tier": "recommended", "oem": "meta", "notes": "Pre-installed Meta App Manager updater stub."},
    "com.facebook.services": {"tier": "recommended", "oem": "meta", "notes": "Pre-installed Meta background services stub."},
    "com.facebook.katana": {"tier": "advanced", "oem": "meta", "notes": "Pre-installed Facebook app."},
    "com.netflix.partner.activation": {"tier": "recommended", "oem": "partner", "notes": "Pre-installed Netflix promo activation stub."},
    "com.amazon.appmanager": {"tier": "recommended", "oem": "partner", "notes": "Pre-installed Amazon App Manager stub."},
    "com.amazon.mShop.android.shopping": {"tier": "advanced", "oem": "partner", "notes": "Pre-installed Amazon Shopping bloat."},
    "com.microsoft.skydrive": {"tier": "advanced", "oem": "microsoft", "notes": "Pre-installed OneDrive (keep if you sync OneDrive)."},
    "com.microsoft.office.officehubrow": {"tier": "advanced", "oem": "microsoft", "notes": "Pre-installed Microsoft 365 stub."},
    "com.microsoft.appmanager": {"tier": "advanced", "oem": "microsoft", "notes": "Link to Windows / Phone Link companion."},
    "com.linkedin.android": {"tier": "recommended", "oem": "microsoft", "notes": "Pre-installed LinkedIn bloat."},
    "com.spotify.music": {"tier": "advanced", "oem": "partner", "notes": "Pre-installed Spotify (uninstall if unused)."},
    "com.zhiliaoapp.musically": {"tier": "recommended", "oem": "partner", "notes": "Pre-installed TikTok bloat."},
    # --- Samsung One UI Telemetry, Promos, AR & Bixby Bloat ---
    "com.samsung.android.rubin.app": {"tier": "recommended", "oem": "samsung", "notes": "Samsung Customization Service behavioral profiling."},
    "com.samsung.android.app.spage": {"tier": "recommended", "oem": "samsung", "notes": "Samsung Free / Discover promotional feed."},
    "com.samsung.android.aremoji": {"tier": "recommended", "oem": "samsung", "notes": "Samsung AR Emoji pre-install."},
    "com.samsung.android.aremojieditor": {"tier": "recommended", "oem": "samsung", "notes": "Samsung AR Emoji Editor pre-install."},
    "com.samsung.android.ardrawing": {"tier": "recommended", "oem": "samsung", "notes": "Samsung AR Doodle pre-install."},
    "com.samsung.android.arzone": {"tier": "recommended", "oem": "samsung", "notes": "Samsung AR Zone hub."},
    "com.samsung.sree": {"tier": "recommended", "oem": "samsung", "notes": "Samsung Global Goals ad-supported promo app."},
    "com.samsung.android.app.tips": {"tier": "recommended", "oem": "samsung", "notes": "Samsung Tips promotional nag app."},
    "com.samsung.android.app.sbrowseredge": {"tier": "recommended", "oem": "samsung", "notes": "Samsung Internet Edge panel."},
    "com.samsung.android.game.gamehome": {"tier": "recommended", "oem": "samsung", "notes": "Samsung Gaming Hub / ad-heavy launcher."},
    "com.samsung.android.game.gametools": {"tier": "advanced", "oem": "samsung", "notes": "Samsung Game Booster overlay."},
    "com.samsung.android.bixby.agent": {"tier": "advanced", "oem": "samsung", "notes": "Bixby voice assistant (protected if voice_assistant declared)."},
    "com.samsung.android.bixby.wakeup": {"tier": "recommended", "oem": "samsung", "notes": "Bixby always-listening wake word stub."},
    "com.samsung.android.visionintelligence": {"tier": "recommended", "oem": "samsung", "notes": "Bixby Vision promotional scanner."},
    "com.samsung.android.bixbyvision.framework": {"tier": "recommended", "oem": "samsung", "notes": "Bixby Vision background framework."},
    "com.samsung.android.app.routines": {"tier": "advanced", "oem": "samsung", "notes": "Samsung Modes and Routines (keep if you use Routines)."},
    "com.samsung.android.kidsinstaller": {"tier": "recommended", "oem": "samsung", "notes": "Samsung Kids stub installer."},
    "com.samsung.android.app.omcagent": {"tier": "recommended", "oem": "samsung", "notes": "Samsung OMC carrier app recommendation pusher."},
    "com.samsung.android.mapsagent": {"tier": "recommended", "oem": "samsung", "notes": "Samsung carrier/partner app recommendation agent."},
    "com.samsung.android.beaconmanager": {"tier": "recommended", "oem": "samsung", "notes": "Nearby BLE beacon scanner."},
    "com.samsung.android.scloud": {"tier": "advanced", "oem": "samsung", "notes": "Samsung Cloud (protected if samsung_cloud declared)."},
    "com.samsung.android.mateagent": {"tier": "recommended", "oem": "samsung", "notes": "Samsung Galaxy Friends accessory promo agent."},
    "com.samsung.android.smartsuggestions": {"tier": "recommended", "oem": "samsung", "notes": "Samsung Smart Suggestions behavioral widget."},
    "com.sec.android.app.samsungapps": {"tier": "advanced", "oem": "samsung", "notes": "Galaxy Store (keep if updating Samsung system apps)."},
    "com.sec.android.diagmonagent": {"tier": "recommended", "oem": "samsung", "notes": "Samsung diagnostic telemetry uploader."},
    "com.sec.spp.push": {"tier": "recommended", "oem": "samsung", "notes": "Samsung Push Service (used mostly for Galaxy Store promos)."},
    "com.samsung.android.tvplus": {"tier": "recommended", "oem": "samsung", "notes": "Samsung TV Plus pre-install."},
    "com.samsung.android.voc": {"tier": "recommended", "oem": "samsung", "notes": "Samsung Members promotional hub."},
    "com.glance.internet": {"tier": "recommended", "oem": "oem", "notes": "Glance lock-screen ad/news carousel."},
    # --- Xiaomi MIUI / HyperOS Telemetry & Ad Daemons (strictly avoiding bootloop traps!) ---
    "com.miui.msa.global": {"tier": "recommended", "oem": "xiaomi", "notes": "MIUI System Ads (MSA) ad-injection daemon."},
    "com.miui.analytics": {"tier": "recommended", "oem": "xiaomi", "notes": "Xiaomi background usage analytics tracker."},
    "com.miui.daemon": {"tier": "recommended", "oem": "xiaomi", "notes": "Xiaomi background telemetry collector daemon."},
    "com.miui.bugreport": {"tier": "recommended", "oem": "xiaomi", "notes": "Xiaomi diagnostic bug report uploader."},
    "com.miui.miservice": {"tier": "recommended", "oem": "xiaomi", "notes": "Xiaomi Services & Feedback nag app."},
    "com.miui.hybrid": {"tier": "recommended", "oem": "xiaomi", "notes": "Xiaomi Quick Apps ad-heavy instant app engine."},
    "com.miui.hybrid.accessory": {"tier": "recommended", "oem": "xiaomi", "notes": "Xiaomi Quick Apps accessory stub."},
    "com.miui.yellowpage": {"tier": "recommended", "oem": "xiaomi", "notes": "Xiaomi Yellow Pages caller spam/promo module."},
    "com.miui.player": {"tier": "recommended", "oem": "xiaomi", "notes": "Ad-heavy Mi Music player."},
    "com.miui.videoplayer": {"tier": "recommended", "oem": "xiaomi", "notes": "Ad-heavy Mi Video player."},
    "com.mi.globalbrowser": {"tier": "recommended", "oem": "xiaomi", "notes": "Mi Browser with push ad notifications."},
    "com.mi.android.globalFileexplorer": {"tier": "advanced", "oem": "xiaomi", "notes": "Ad-supported Mi File Manager."},
    "com.xiaomi.mipicks": {"tier": "recommended", "oem": "xiaomi", "notes": "Xiaomi GetApps promotional app store."},
    "com.xiaomi.glgm": {"tier": "recommended", "oem": "xiaomi", "notes": "Xiaomi Game Center promo hub."},
    "com.xiaomi.joyose": {"tier": "recommended", "oem": "xiaomi", "notes": "Xiaomi ad/cloud telemetry & game throttle service."},
    "com.xiaomi.payment": {"tier": "recommended", "oem": "xiaomi", "notes": "Mi Coin / Xiaomi Payment promo module."},
    "com.miui.android.fashiongallery": {"tier": "recommended", "oem": "xiaomi", "notes": "Wallpaper Carousel lock-screen ad feed."},
    # --- Google / Pixel Optional Bloat & Telemetry ---
    "com.google.android.feedback": {"tier": "recommended", "oem": "google", "notes": "Google Market Feedback Agent telemetry."},
    "com.google.android.partnersetup": {"tier": "advanced", "oem": "google", "notes": "Google Partner Setup (protected if google_play_store declared)."},
    "com.android.providers.partnerbookmarks": {"tier": "recommended", "oem": "google", "notes": "Carrier/OEM pre-loaded browser bookmarks."},
    "com.android.hotwordenrollment.okgoogle": {"tier": "advanced", "oem": "google", "notes": "Always-listening OK Google hotword stub."},
    "com.android.hotwordenrollment.xgoogle": {"tier": "advanced", "oem": "google", "notes": "Always-listening X Google hotword stub."},
    "com.google.android.apps.turbo": {"tier": "advanced", "oem": "google", "notes": "Device Health Services adaptive battery estimator."},
    "com.google.android.apps.wellbeing": {"tier": "advanced", "oem": "google", "notes": "Digital Wellbeing usage tracker."},
    "com.google.android.apps.youtube.music": {"tier": "advanced", "oem": "google", "notes": "Pre-installed YouTube Music."},
    "com.google.android.videos": {"tier": "recommended", "oem": "google", "notes": "Pre-installed Google TV / Movies promo app."},
    "com.google.android.apps.magazines": {"tier": "recommended", "oem": "google", "notes": "Pre-installed Google News."},
    "com.google.android.apps.podcasts": {"tier": "recommended", "oem": "google", "notes": "Deprecated Google Podcasts stub."},
    "com.google.android.apps.tachyon": {"tier": "recommended", "oem": "google", "notes": "Pre-installed Google Meet/Duo."},
    "com.google.android.apps.subscriptions.red": {"tier": "recommended", "oem": "google", "notes": "Google One upsell app."},
    "com.google.android.adservices.api": {"tier": "advanced", "oem": "google", "notes": "Android Privacy Sandbox AdServices framework."},
    "com.google.android.ondevicepersonalization.services": {"tier": "recommended", "oem": "google", "notes": "On-device ad personalization telemetry service."},
    "com.google.mainline.telemetry": {"tier": "recommended", "oem": "google", "notes": "Mainline module diagnostic telemetry."},
    # --- Motorola Bloat & Telemetry ---
    "com.motorola.ccc.notification": {"tier": "recommended", "oem": "motorola", "notes": "Motorola marketing & tips notification pusher."},
    "com.motorola.genie": {"tier": "recommended", "oem": "motorola", "notes": "Moto Help promotional app."},
    "com.motorola.brapps": {"tier": "recommended", "oem": "motorola", "notes": "Motorola regional bloat app box."},
    "com.motorola.livewallpaper3": {"tier": "recommended", "oem": "motorola", "notes": "Moto Live Wallpaper promo feed."},
    "com.motorola.spaces": {"tier": "recommended", "oem": "motorola", "notes": "Moto Family Space promo hub."},
    "com.inmobi.installer": {"tier": "recommended", "oem": "motorola", "notes": "InMobi/AppBox sponsored app installer."},
    # --- OnePlus / Oppo / ColorOS / HeyTap Telemetry ---
    "com.heytap.market": {"tier": "recommended", "oem": "oneplus", "notes": "HeyTap App Market promo store."},
    "com.heytap.cloud": {"tier": "advanced", "oem": "oneplus", "notes": "HeyTap Cloud sync."},
    "com.heytap.mcs": {"tier": "recommended", "oem": "oneplus", "notes": "HeyTap push notification telemetry."},
    "com.oplus.games": {"tier": "recommended", "oem": "oneplus", "notes": "OnePlus/Oppo Games promotional hub."},
    "com.oplus.romupdate": {"tier": "advanced", "oem": "oneplus", "notes": "Oplus OTA updater (keep if you want system updates)."},
    "com.oneplus.brickmode": {"tier": "recommended", "oem": "oneplus", "notes": "OnePlus Zen Space pre-install."},
    "net.oneplus.odm": {"tier": "recommended", "oem": "oneplus", "notes": "OnePlus Device Manager analytics uploader."},
    "net.oneplus.odm.provider": {"tier": "recommended", "oem": "oneplus", "notes": "OnePlus ODM analytics provider."},
    "com.nearme.statistics.rom": {"tier": "recommended", "oem": "oneplus", "notes": "Oppo/OnePlus User Experience Program telemetry."},
}

# High-risk Android permissions catalog.
HIGH_RISK_ANDROID_PERMISSIONS: dict[str, tuple[str, str]] = {
    "android.permission.BIND_ACCESSIBILITY_SERVICE": (
        "high",
        "Full screen reading and UI interaction capability; prime stalkerware/accessibility abuse vector.",
    ),
    "android.permission.BIND_DEVICE_ADMIN": (
        "high",
        "Device administrator control (remote lock/wipe/policy enforcement).",
    ),
    "android.permission.SYSTEM_ALERT_WINDOW": (
        "high",
        "Can draw overlays over other apps (tapjacking / credential overlay risk).",
    ),
    "android.permission.PACKAGE_USAGE_STATS": (
        "high",
        "Can observe which apps you open and for how long.",
    ),
    "android.permission.REQUEST_INSTALL_PACKAGES": (
        "high",
        "Can initiate APK sideload installations.",
    ),
    "android.permission.ACCESS_BACKGROUND_LOCATION": (
        "high",
        "Continuous location tracking even while the app is closed.",
    ),
    "android.permission.READ_SMS": (
        "high",
        "Reads SMS messages including one-time 2FA codes.",
    ),
    "android.permission.RECEIVE_SMS": (
        "high",
        "Intercepts incoming SMS messages in real time.",
    ),
    "android.permission.READ_CALL_LOG": (
        "high",
        "Reads full phone call history.",
    ),
    "android.permission.RECORD_AUDIO": (
        "medium",
        "Microphone access.",
    ),
    "android.permission.CAMERA": (
        "medium",
        "Camera access.",
    ),
    "android.permission.READ_CONTACTS": (
        "medium",
        "Reads full address book / social graph.",
    ),
    "android.permission.ACCESS_FINE_LOCATION": (
        "medium",
        "Precise GPS location access.",
    ),
    "android.permission.QUERY_ALL_PACKAGES": (
        "medium",
        "Enumerates every app installed on the phone (fingerprinting surface).",
    ),
    "android.permission.WRITE_SETTINGS": (
        "medium",
        "Can modify global system settings.",
    ),
}

# Known optional community feed descriptors (never fetched silently; explicit user sync only).
KNOWN_COMMUNITY_FEEDS: dict[str, dict[str, str]] = {
    "uad-ng": {
        "kind": "uad_json",
        "url": "https://raw.githubusercontent.com/Universal-Debloater-Alliance/universal-android-debloater-next-generation/main/resources/assets/uad_lists.json",
        "upstream_license": "GPL-3.0",
        "description": "Universal Android Debloater Next Generation community package safety list.",
    },
    "hagezi-light-domains": {
        "kind": "domain_list",
        "url": "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/light.txt",
        "upstream_license": "GPL-3.0",
        "description": "HaGeZi Light DNS tracker & ad blocklist.",
    },
    "hagezi-pro-domains": {
        "kind": "domain_list",
        "url": "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/pro.txt",
        "upstream_license": "GPL-3.0",
        "description": "HaGeZi Pro DNS ad, tracker, and telemetry blocklist.",
    },
    "stevenblack-hosts": {
        "kind": "domain_list",
        "url": "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
        "upstream_license": "MIT",
        "description": "StevenBlack unified adware + malware hosts blocklist.",
    },
    "peter-lowe-domains": {
        "kind": "domain_list",
        "url": "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=nohtml&showintro=0&mimetype=plaintext",
        "upstream_license": "Attribution / Public Blocklist",
        "description": "Peter Lowe's classic ad and tracking server list.",
    },
}


@dataclass
class FeedRegistry:
    """Combines clean-room built-in rules with any user-mounted external community feeds."""

    feeds_dir: Path | None = None
    tracker_sdks: list[dict[str, str]] = field(
        default_factory=lambda: [dict(x, source="superphreak-builtin") for x in BUILTIN_TRACKER_SDK_SIGNATURES]
    )
    tracker_domains: dict[str, dict[str, str]] = field(
        default_factory=lambda: {
            k: dict(v, source="superphreak-builtin") for k, v in BUILTIN_TRACKER_DOMAINS.items()
        }
    )
    bloat_packages: dict[str, dict[str, str]] = field(
        default_factory=lambda: {
            k: dict(v, source="superphreak-builtin") for k, v in BUILTIN_BLOAT_PACKAGES.items()
        }
    )
    loaded_feeds: list[dict[str, Any]] = field(default_factory=list)
    feed_errors: list[dict[str, str]] = field(default_factory=list)

    def load_external_feeds(self) -> list[dict[str, Any]]:
        """Load any user-installed feeds from feeds_dir/index.json without letting one bad feed crash audits."""
        if not self.feeds_dir:
            return []
        index_path = self.feeds_dir / "index.json"
        if not index_path.exists():
            return []
        try:
            index = json.loads(index_path.read_text(encoding="utf-8"))
        except Exception as exc:
            self.feed_errors.append({"feed": "index.json", "error": str(exc)})
            return []
        for entry in index.get("feeds", []):
            fpath = self.feeds_dir / str(entry.get("filename", ""))
            if not fpath.exists():
                continue
            kind = entry.get("kind", "")
            name = str(entry.get("name", fpath.stem))
            try:
                if kind == "uad_json":
                    self._ingest_uad_json(fpath, name)
                elif kind == "exodus_json":
                    self._ingest_exodus_json(fpath, name)
                elif kind == "domain_list":
                    self._ingest_domain_list(fpath, name)
                self.loaded_feeds.append(entry)
            except Exception as exc:
                self.feed_errors.append({"feed": name, "error": str(exc)})
        return list(self.loaded_feeds)

    def _ingest_uad_json(self, path: Path, feed_name: str) -> None:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            for pkg, meta in raw.items():
                if not isinstance(meta, dict):
                    continue
                self.bloat_packages[str(pkg)] = {
                    "tier": str(meta.get("removal", "unknown")).lower(),
                    "notes": str(meta.get("description", ""))[:240],
                    "source": feed_name,
                }
        elif isinstance(raw, list):
            for meta in raw:
                if not isinstance(meta, dict):
                    continue
                pkg = str(meta.get("id") or meta.get("package") or "").strip()
                if not pkg:
                    continue
                self.bloat_packages[pkg] = {
                    "tier": str(meta.get("removal", "unknown")).lower(),
                    "notes": str(meta.get("description", ""))[:240],
                    "source": feed_name,
                }

    def _ingest_exodus_json(self, path: Path, feed_name: str) -> None:
        raw = json.loads(path.read_text(encoding="utf-8"))
        trackers = raw.get("trackers", raw) if isinstance(raw, dict) else {}
        iterable = trackers.values() if isinstance(trackers, dict) else trackers
        for item in iterable:
            if not isinstance(item, dict):
                continue
            tname = str(item.get("name", "Unknown Tracker"))
            cats = item.get("categories") or []
            cat = str(cats[0]).lower() if cats else "tracker"
            sig = str(item.get("code_signature", ""))
            for token in sig.split("|"):
                tok = (
                    token.strip()
                    .replace("\\/", "/")
                    .replace("\\.", ".")
                    .replace("/", ".")
                    .strip(".")
                )
                if len(tok) >= 4:
                    prefix = tok + "."
                    self.tracker_sdks.append(
                        {"prefix": prefix, "name": tname, "category": cat, "source": feed_name}
                    )

    def _ingest_domain_list(self, path: Path, feed_name: str) -> None:
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            s = line.strip().lower()
            if not s or s.startswith("#") or s.startswith("!"):
                continue
            parts = s.split()
            dom = parts[1] if len(parts) >= 2 and parts[0] in {"0.0.0.0", "127.0.0.1"} else parts[0]
            dom = dom.strip(".")
            if "." in dom and dom not in self.tracker_domains:
                self.tracker_domains[dom] = {
                    "name": dom,
                    "category": "blocklist",
                    "source": feed_name,
                }

    def match_domain(self, domain: str) -> dict[str, str] | None:
        """Match exact domain or parent domain suffix against known tracker domains."""
        d = domain.strip().lower().rstrip(".")
        if not d:
            return None
        parts = d.split(".")
        for i in range(len(parts) - 1):
            candidate = ".".join(parts[i:])
            hit = self.tracker_domains.get(candidate)
            if hit is not None:
                return dict(hit, matched_domain=candidate)
        return None

    def match_dex_class(self, class_name: str) -> dict[str, str] | None:
        for sig in self.tracker_sdks:
            if class_name.startswith(sig["prefix"]):
                return sig
        return None

    def classify_bloat(self, package_id: str) -> dict[str, str] | None:
        return self.bloat_packages.get(package_id)

    def import_local_feed(
        self,
        *,
        name: str,
        kind: str,
        source_path: Path,
        upstream_license: str = "user-supplied",
    ) -> dict[str, Any]:
        """Copy and SHA-256-pin a local community feed file into feeds_dir."""
        if kind not in {"uad_json", "exodus_json", "domain_list"}:
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="feeds.import",
                message=f"Unsupported feed kind '{kind}'; expected uad_json, exodus_json, or domain_list.",
            )
        if not source_path.exists() or not source_path.is_file():
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="feeds.import",
                message=f"Feed file not found: {source_path}",
            )
        if not self.feeds_dir:
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="feeds.import",
                message="FeedRegistry has no writable feeds_dir configured.",
            )
        self.feeds_dir.mkdir(parents=True, exist_ok=True)
        raw = source_path.read_bytes()
        sha = compute_sha256_bytes(raw)
        ext = ".json" if kind.endswith("_json") else ".txt"
        safe_name = "".join(c if c.isalnum() or c in "-_" else "_" for c in name).strip("_")
        if not safe_name:
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="feeds.import",
                message=f"Feed name '{name}' must contain at least one alphanumeric character.",
            )
        dest = self.feeds_dir / f"{safe_name}{ext}"
        dest.write_bytes(raw)
        return self._record_feed_index(
            name=safe_name,
            kind=kind,
            filename=dest.name,
            sha256=sha,
            bytes_size=len(raw),
            source=str(source_path),
            upstream_license=upstream_license,
        )

    def sync_named_feed(self, feed_name: str, *, timeout_s: int = 20) -> dict[str, Any]:
        """Explicitly fetch a known community feed over HTTPS, SHA-256-pin it, and record license provenance."""
        spec = KNOWN_COMMUNITY_FEEDS.get(feed_name)
        if not spec:
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="feeds.sync",
                message=f"Unknown feed '{feed_name}'. Known feeds: {', '.join(sorted(KNOWN_COMMUNITY_FEEDS))}",
            )
        if not self.feeds_dir:
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="feeds.sync",
                message="FeedRegistry has no writable feeds_dir configured.",
            )
        req = urllib.request.Request(
            spec["url"],
            headers={"User-Agent": f"SuperPhreak/{__version__} (local-user-requested-feed-sync)"},
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout_s) as resp:
                raw = resp.read(25 * 1024 * 1024)
        except Exception as exc:
            raise SuperPhreakError(
                category=ErrorCategory.EXTERNAL_FEED_ERROR,
                operation="feeds.sync",
                message=f"Failed to download feed '{feed_name}': {exc}",
                retryable=True,
            ) from exc

        self.feeds_dir.mkdir(parents=True, exist_ok=True)
        ext = ".json" if spec["kind"].endswith("_json") else ".txt"
        dest = self.feeds_dir / f"{feed_name}{ext}"
        dest.write_bytes(raw)
        return self._record_feed_index(
            name=feed_name,
            kind=spec["kind"],
            filename=dest.name,
            sha256=compute_sha256_bytes(raw),
            bytes_size=len(raw),
            source=spec["url"],
            upstream_license=spec["upstream_license"],
        )

    def _record_feed_index(
        self,
        *,
        name: str,
        kind: str,
        filename: str,
        sha256: str,
        bytes_size: int,
        source: str,
        upstream_license: str,
    ) -> dict[str, Any]:
        assert self.feeds_dir is not None
        index_path = self.feeds_dir / "index.json"
        existing = {"feeds": []}
        if index_path.exists():
            try:
                existing = json.loads(index_path.read_text(encoding="utf-8"))
            except Exception:
                existing = {"feeds": []}
        entry = {
            "name": name,
            "kind": kind,
            "filename": filename,
            "sha256": sha256,
            "size_bytes": bytes_size,
            "source": source,
            "upstream_license": upstream_license,
            "synced_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }
        feeds = [f for f in existing.get("feeds", []) if f.get("name") != name]
        feeds.append(entry)
        index_path.write_text(json.dumps({"feeds": feeds}, indent=2) + "\n", encoding="utf-8")
        return entry


def default_feed_registry(feeds_dir: Path | None = None) -> FeedRegistry:
    reg = FeedRegistry(feeds_dir=feeds_dir)
    reg.load_external_feeds()
    return reg
