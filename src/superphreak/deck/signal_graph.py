"""Deterministic SignalGraph builder and thread-safe SSE broker for the SuperPhreak Signal Desk UI.

Maps real observed device telemetry, APK tracker SDKs, OEM bloat clusters, Brick Guard interlocks,
and offline Tier-0 artifacts into a plain-English mission cockpit + interactive patchbay graph.
"""

from __future__ import annotations

import queue
import threading
from datetime import datetime, timezone
from typing import Any

from superphreak.engines.android_muscle import COMMON_ANDROID_GLITCHES
from superphreak.engines.tools_manager import match_clean_swap
from superphreak.parsers.feeds import BUILTIN_BLOAT_PACKAGES, FeedRegistry

# Human-friendly plain-English titles for common packages so non-technical users instantly understand what they see.
_FRIENDLY_PKG_NAMES: dict[str, str] = {
    "com.bittorrent.client": "BitTorrent",
    "com.ace.ex.file.manager": "EX File Manager",
    "com.alphainventor.filemanager": "File Manager+",
    "com.azurinteractive.pinball": "Pinball Arcade",
    "ai.x.grok": "Grok",
    "com.amazon.kindle": "Kindle",
    "com.amazon.mShop.android.shopping": "Amazon Shopping",
    "com.azure.authenticator": "Microsoft Authenticator",
    "app.organicmaps": "Organic Maps (FOSS)",
    "com.bitchat.droid": "Bitchat (FOSS)",
    "org.briarproject.briar.android": "Briar Messenger (FOSS)",
    "com.facebook.appmanager": "Meta Hidden App Manager",
    "com.facebook.services": "Meta Background Services",
    "com.facebook.system": "Meta Hidden Installer",
    "com.facebook.katana": "Facebook",
    "com.instagram.android": "Instagram",
    "com.linkedin.android": "LinkedIn",
    "com.netflix.partner.activation": "Netflix Promo Stub",
    "com.samsung.android.rubin.app": "Samsung Behavior Tracker",
    "com.sec.android.diagmonagent": "Samsung Diagnostic Uploader",
    "com.samsung.android.app.omcagent": "Samsung Carrier Ad Pusher",
    "com.samsung.android.mapsagent": "Samsung Partner App Pusher",
    "com.samsung.android.bixby.wakeup": "Bixby Always-Listening Stub",
    "com.samsung.android.bixbyvision.framework": "Bixby Vision Framework",
    "com.samsung.android.game.gamehome": "Samsung Gaming Hub",
    "com.samsung.android.aremoji": "Samsung AR Emoji",
    "com.samsung.android.aremojieditor": "Samsung AR Emoji Editor",
    "com.samsung.android.ardrawing": "Samsung AR Doodle",
    "com.samsung.android.app.tips": "Samsung Promo Tips",
    "com.samsung.android.smartsuggestions": "Samsung Smart Suggestions",
    "com.samsung.android.beaconmanager": "Nearby BLE Beacon Scanner",
    "com.samsung.android.kidsinstaller": "Samsung Kids Promo Stub",
    "com.samsung.android.voc": "Samsung Members Hub",
    "com.sec.spp.push": "Samsung Promo Push Service",
    "com.google.android.ondevicepersonalization.services": "Google Ad Personalization",
    "com.google.mainline.telemetry": "Google Diagnostic Telemetry",
    "com.google.android.feedback": "Google Feedback Telemetry",
    "com.google.android.apps.magazines": "Google News",
    "com.google.android.apps.tachyon": "Google Meet",
    "com.google.android.videos": "Google TV / Movies",
    "com.google.android.apps.podcasts": "Google Podcasts",
    "com.google.android.apps.subscriptions.red": "Google One",
    "com.openai.chatgpt": "ChatGPT",
    "com.twitter.android": "X / Twitter",
    "com.ubercab": "Uber",
    "com.android.providers.partnerbookmarks": "Carrier Preloaded Bookmarks",
    "ak.alizandro.smartaudiobookplayer": "Smart Audiobook Player",
    "com.aospstudio.notifilter": "NotiFilter",
    "com.g8invoicing.app": "G8 Invoicing",
    "com.apptap.appfinder.tracfone": "TracFone AppFinder",
    "android": "Core Android Framework",
    "com.android.systemui": "System UI & Lock Screen",
    "com.android.settings": "Android Settings",
    "com.android.phone": "Cellular Radio & Calls",
    "com.android.server.telecom": "Emergency & Telecom Routing",
    "com.android.emergency": "Emergency SOS Handler",
    "com.android.providers.telephony": "SMS / MMS / APN Provider",
    "com.android.providers.settings": "System Settings Database",
    "com.android.keychain": "System Keychain & TLS Store",
    "com.android.packageinstaller": "Android Package Installer",
    "com.google.android.packageinstaller": "Google Package Installer",
    "com.android.permissioncontroller": "Permission Controller",
    "com.google.android.permissioncontroller": "Google Permission Controller",
    "com.android.shell": "ADB Shell Recovery",
    "com.android.networkstack": "Core IP / DHCP / DNS Stack",
    "com.google.android.networkstack": "Google Mainline Network Stack",
    "com.android.resolv": "Core DNS Resolver",
    "com.android.se": "Secure Element Hardware",
    "com.android.webview": "Android System WebView",
    "com.google.android.webview": "Google System WebView",
    "com.android.bluetooth": "Core Bluetooth Stack",
    "com.android.providers.media": "MediaStore Storage Provider",
    "com.android.providers.media.module": "Mainline MediaStore Provider",
    "com.android.externalstorage": "External Storage Provider",
    "com.android.documentsui": "System File Picker",
    "com.google.android.documentsui": "Google Files Picker",
    "com.samsung.android.knox.containercore": "Samsung Knox Core",
    "com.samsung.android.biometrics.app.setting": "Samsung Biometrics & Unlock",
    "com.google.android.gms": "Google Play Services",
    "com.google.android.gsf": "Google Services Framework",
    "com.android.vending": "Google Play Store",
    "com.google.android.apps.messaging": "Google Messages (RCS)",
    "com.google.android.ims": "Carrier Services (RCS)",
    "com.google.android.apps.walletnfcrel": "Google Wallet",
    "com.samsung.android.spay": "Samsung Wallet / Pay",
    "com.samsung.android.spayfw": "Samsung Pay Framework",
    "com.samsung.android.fmm": "Samsung Find My Mobile",
    "com.google.android.apps.adm": "Google Find My Device",
    "com.google.android.projection.gearhead": "Android Auto",
    "com.sec.android.app.launcher": "Samsung One UI Home",
    "com.google.android.apps.nexuslauncher": "Pixel Launcher",
    "com.android.launcher3": "Android Default Launcher",
}

# Group raw tracker SDK names into clear, recognizable ad/broker destinations on the right side of the patchbay.
def _sdk_destination(sdk_name: str) -> tuple[str, str]:
    low = sdk_name.lower()
    if any(k in low for k in ("bytedance", "pangle", "tiktok")):
        return "dest-bytedance", "ByteDance / Pangle Ads"
    if any(k in low for k in ("meta", "facebook")):
        return "dest-meta", "Meta Ad Network"
    if any(k in low for k in ("google", "admob", "firebase", "crashlytics", "doubleclick")):
        return "dest-google", "Google Ads & Firebase"
    if any(k in low for k in ("applovin", "ironsource", "unity", "vungle", "liftoff", "inmobi", "chartboost")):
        return "dest-adtech", "Mobile Ad-Mediation Brokers"
    if any(k in low for k in ("appsflyer", "adjust", "branch", "kochava", "amplitude", "mixpanel", "braze", "segment", "bugsnag")):
        return "dest-attribution", "Analytics & Attribution Brokers"
    return "dest-other-trackers", "Third-Party Tracking SDKs"


def humanize_package(package_id: str) -> str:
    """Convert an Android/iOS reverse-DNS identifier into a clean, readable app label."""
    if package_id in _FRIENDLY_PKG_NAMES:
        return _FRIENDLY_PKG_NAMES[package_id]
    parts = [p for p in package_id.split(".") if p and p not in {"com", "org", "net", "io", "app", "android", "client", "droid", "mobile"}]
    if not parts:
        return package_id
    tail = parts[-1] if len(parts[-1]) > 2 else " ".join(parts[-2:])
    return tail.replace("_", " ").replace("-", " ").title()


class SignalEventBroker:
    """Thread-safe fan-out queue for live Server-Sent Events (SSE) on the local Deck."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._subscribers: set[queue.Queue[dict[str, Any]]] = set()
        self._shutdown = threading.Event()
        self._recent_traces: list[dict[str, Any]] = []
        self._latest_graph: dict[str, Any] | None = None

    def subscribe(self) -> queue.Queue[dict[str, Any]]:
        q: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=128)
        with self._lock:
            self._subscribers.add(q)
        return q

    def unsubscribe(self, q: queue.Queue[dict[str, Any]]) -> None:
        with self._lock:
            self._subscribers.discard(q)

    def publish(self, event_type: str, payload: dict[str, Any]) -> None:
        ev = {
            "type": event_type,
            "ts": datetime.now().astimezone().strftime("%H:%M:%S"),
            "data": payload,
        }
        with self._lock:
            if event_type == "trace":
                self._recent_traces.append(ev)
                if len(self._recent_traces) > 80:
                    self._recent_traces = self._recent_traces[-80:]
            subs = list(self._subscribers)
        for q in subs:
            try:
                q.put_nowait(ev)
            except queue.Full:
                try:
                    q.get_nowait()
                    q.put_nowait(ev)
                except (queue.Empty, queue.Full):
                    pass

    def set_latest_graph(self, graph: dict[str, Any]) -> None:
        with self._lock:
            self._latest_graph = graph
        self.publish("graph", {"mode": graph.get("mode"), "device_label": graph.get("device", {}).get("label")})

    def get_latest_graph(self) -> dict[str, Any] | None:
        with self._lock:
            return self._latest_graph

    def recent_traces(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._recent_traces)

    def close(self) -> None:
        self._shutdown.set()
        with self._lock:
            subs = list(self._subscribers)
        for q in subs:
            try:
                q.put_nowait({"type": "shutdown", "ts": "", "data": {}})
            except queue.Full:
                try:
                    q.get_nowait()
                    q.put_nowait({"type": "shutdown", "ts": "", "data": {}})
                except (queue.Empty, queue.Full):
                    pass

    @property
    def is_closed(self) -> bool:
        return self._shutdown.is_set()


def _describe_bloat_packages(packages: list[str], feeds: FeedRegistry | None = None) -> list[dict[str, str]]:
    """Return human-readable titles and plain-English UAD/SuperPhreak descriptions for each bloat package."""
    items: list[dict[str, str]] = []
    for pkg in packages:
        info = feeds.classify_bloat(pkg) if feeds is not None else BUILTIN_BLOAT_PACKAGES.get(pkg)
        if not info:
            info = BUILTIN_BLOAT_PACKAGES.get(pkg) or {}
        items.append(
            {
                "package_id": pkg,
                "title": humanize_package(pkg),
                "oem": str(info.get("oem") or "oem"),
                "tier": str(info.get("tier") or "recommended"),
                "notes": str(info.get("notes") or "Pre-installed manufacturer or carrier package safe to remove for user 0."),
            }
        )
    return items


def build_android_signal_graph(
    *,
    serial: str,
    audit: dict[str, Any],
    debloat_dry: dict[str, Any],
    clean_scan: dict[str, Any],
    battery_audit: dict[str, Any],
    dormant: dict[str, Any],
    supply_chain: dict[str, Any],
    trackers: dict[str, Any] | None = None,
    permissions: dict[str, Any] | None = None,
    core_vault: dict[str, Any] | None = None,
    media_audit: dict[str, Any] | None = None,
    sms_audit: dict[str, Any] | None = None,
    baseline: dict[str, Any] | None = None,
    feeds: FeedRegistry | None = None,
    tx_count: int = 0,
    latest_tx_id: str | None = None,
    severed_targets: set[str] | None = None,
    caged_targets: set[str] | None = None,
    mode: str = "live",
    banner_note: str | None = None,
) -> dict[str, Any]:
    """Assemble a canonical SignalGraph from real observed Android engine outputs."""
    severed = severed_targets or set()
    caged = caged_targets or set()
    ident = audit.get("identity") or {}
    model = str(ident.get("model") or serial)
    mfr = str(ident.get("manufacturer") or "").title()
    android_ver = str(ident.get("android_version") or "?")
    patch = str(ident.get("security_patch") or "unknown")
    label = f"{mfr} {model}".strip() if mfr and mfr.lower() not in model.lower() else model

    safe_bloat = [a["target"] for a in (debloat_dry.get("brick_guard") or {}).get("safe_actions", [])]
    active_bloat = [p for p in safe_bloat if p not in severed]
    meta_stubs = [p for p in safe_bloat if p.startswith("com.facebook.")]
    oem_telemetry = [
        p for p in safe_bloat
        if any(k in p for k in ("rubin", "diagmon", "omcagent", "mapsagent", "telemetry", "ondevicepersonalization", "feedback", "spp.push", "beacon"))
    ]
    oem_promo = [p for p in safe_bloat if p not in meta_stubs and p not in oem_telemetry]

    leaderboard = (trackers or {}).get("leaderboard") or []
    flagged_tracker_apps = [row for row in leaderboard if int(row.get("tracker_count") or 0) > 0]
    clean_apps = [row for row in leaderboard if int(row.get("tracker_count") or 0) == 0]

    settings_global = (audit.get("settings") or {}).get("global") or {}
    dns_mode = settings_global.get("private_dns_mode") or "unset"
    dns_spec = settings_global.get("private_dns_specifier")
    anim_scale = settings_global.get("window_animation_scale") or "1.0"
    bat = audit.get("battery") or {}
    corpses = clean_scan.get("corpses") or []
    huge_files = clean_scan.get("huge_files") or []
    folder_sizes = clean_scan.get("folder_sizes") or []
    top_folder = folder_sizes[0] if folder_sizes else {"path": "/sdcard", "size_mb": 0}

    left_nodes: list[dict[str, Any]] = []
    bus_pins_map: dict[str, dict[str, Any]] = {}
    right_nodes_map: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, Any]] = []

    def _add_bus(pin_id: str, title: str, tone: str, count: int = 1) -> None:
        if pin_id not in bus_pins_map:
            bus_pins_map[pin_id] = {"id": pin_id, "title": title, "tone": tone, "hits": count}
        else:
            bus_pins_map[pin_id]["hits"] += count

    def _add_right(node_id: str, title: str, subtitle: str, tone: str, kind: str, items: list[str] | None = None) -> None:
        if node_id not in right_nodes_map:
            right_nodes_map[node_id] = {
                "id": node_id,
                "title": title,
                "subtitle": subtitle,
                "tone": tone,
                "kind": kind,
                "items": list(items or []),
            }
        elif items:
            for it in items:
                if it not in right_nodes_map[node_id]["items"]:
                    right_nodes_map[node_id]["items"].append(it)

    # 1. Top tracker-heavy apps (each becomes an inspectable, cageable left node!)
    # Aggregate bus->dest edges globally across all apps so shared SDKs emit one canonical wire
    # that stays active if ANY connected app is active and severs only when ALL connected apps are caged/removed.
    bus_dest_links: dict[tuple[str, str], dict[str, Any]] = {}
    seen_app_pin_edges: set[str] = set()
    for row in flagged_tracker_apps[:12]:
        pkg = str(row["package_id"])
        sdks = [str(s) for s in (row.get("trackers") or [])]
        is_caged = pkg in caged
        is_removed = pkg in severed
        nid = f"app-{pkg}"
        app_tone = "crimson" if len(sdks) >= 6 else "amber"
        app_title = str(row.get("app_label") or "").strip() or humanize_package(pkg)
        swap = match_clean_swap(pkg, app_title)
        left_nodes.append(
            {
                "id": nid,
                "title": app_title,
                "subtitle": pkg,
                "badge": "CAGED" if is_caged else ("REMOVED" if is_removed else f"{len(sdks)} TRACKER{'S' if len(sdks) != 1 else ''}"),
                "tone": "emerald" if (is_caged or is_removed) else app_tone,
                "kind": "tracker_app",
                "package_id": pkg,
                "state": "caged" if is_caged else ("removed" if is_removed else "active"),
                "clean_swap": swap,
                "plain_why": (
                    f"{app_title} bundles {len(sdks)} ad/analytics tracking SDK{'s' if len(sdks) != 1 else ''} inside its APK bytecode: "
                    + ", ".join(sdks[:5])
                    + ("..." if len(sdks) > 5 else ".")
                ),
                "raw_detail": {"package_id": pkg, "app_label": row.get("app_label"), "tracker_count": len(sdks), "trackers": sdks, "clean_swap": swap},
            }
        )
        wire_state = "severed" if (is_caged or is_removed) else "active"
        for sdk in sdks[:5]:
            pin_id = "bus-sdk-" + "".join(ch if ch.isalnum() else "-" for ch in sdk.lower()).strip("-")
            _add_bus(pin_id, sdk, app_tone)
            dest_id, dest_title = _sdk_destination(sdk)
            _add_right(dest_id, dest_title, "External ad & tracking network", "crimson", "broker", [sdk])
            app_pin_eid = f"e-{nid}-{pin_id}"
            if app_pin_eid not in seen_app_pin_edges:
                seen_app_pin_edges.add(app_pin_eid)
                edges.append({"id": app_pin_eid, "from": nid, "to": pin_id, "tone": app_tone, "state": wire_state})
            link_key = (pin_id, dest_id)
            entry = bus_dest_links.setdefault(
                link_key,
                {"id": f"e-{pin_id}-{dest_id}", "from": pin_id, "to": dest_id, "tone": app_tone, "any_active": False},
            )
            if wire_state == "active":
                entry["any_active"] = True
            if app_tone == "crimson":
                entry["tone"] = "crimson"
    for entry in bus_dest_links.values():
        edges.append(
            {
                "id": entry["id"],
                "from": entry["from"],
                "to": entry["to"],
                "tone": entry["tone"],
                "state": "active" if entry["any_active"] else "severed",
            }
        )

    # 2. Hidden Meta & OEM Bloat Clusters (grouped in plain English so humans understand instantly!)
    if meta_stubs:
        all_cut = all(p in severed for p in meta_stubs)
        nid = "cluster-meta-stubs"
        left_nodes.append(
            {
                "id": nid,
                "title": f"Hidden Facebook Updaters (×{len(meta_stubs)})",
                "subtitle": ", ".join(meta_stubs[:2]) + (" ..." if len(meta_stubs) > 2 else ""),
                "badge": "REMOVED" if all_cut else "META STUB",
                "tone": "emerald" if all_cut else "crimson",
                "kind": "bloat_cluster",
                "packages": meta_stubs,
                "package_details": _describe_bloat_packages(meta_stubs, feeds),
                "state": "removed" if all_cut else "active",
                "plain_why": "Pre-installed background Meta updater & service stubs that run even if you never use Facebook. Safe to remove for your user profile with 1-click Undo.",
                "raw_detail": {"packages": meta_stubs, "mode": "uninstall_user0"},
            }
        )
        _add_bus("bus-oem-bg", "Hidden Background Updaters", "crimson", len(meta_stubs))
        _add_right("dest-meta", "Meta Ad Network", "Background app installer & telemetry", "crimson", "broker", meta_stubs)
        st = "severed" if all_cut else "active"
        edges.append({"id": f"e-{nid}-bg", "from": nid, "to": "bus-oem-bg", "tone": "crimson", "state": st})
        edges.append({"id": "e-bg-meta", "from": "bus-oem-bg", "to": "dest-meta", "tone": "crimson", "state": st})

    if oem_telemetry:
        all_cut = all(p in severed for p in oem_telemetry)
        nid = "cluster-oem-telemetry"
        left_nodes.append(
            {
                "id": nid,
                "title": f"Phone Telemetry & Ad Pushers (×{len(oem_telemetry)})",
                "subtitle": f"{oem_telemetry[0]} +{len(oem_telemetry)-1} more" if len(oem_telemetry) > 1 else oem_telemetry[0],
                "badge": "REMOVED" if all_cut else "TELEMETRY",
                "tone": "emerald" if all_cut else "amber",
                "kind": "bloat_cluster",
                "packages": oem_telemetry,
                "package_details": _describe_bloat_packages(oem_telemetry, feeds),
                "state": "removed" if all_cut else "active",
                "plain_why": "Manufacturer & carrier profiling agents (Samsung Customization Service, DiagMon, OMC promo push, Google ad personalization). Brick Guard confirmed safe to remove.",
                "raw_detail": {"packages": oem_telemetry, "mode": "uninstall_user0"},
            }
        )
        _add_bus("bus-oem-telem", "OEM Profiling & Push", "amber", len(oem_telemetry))
        _add_right("dest-oem", "Manufacturer Telemetry", "Usage profiling & promo nags", "amber", "telemetry", oem_telemetry[:6])
        st = "severed" if all_cut else "active"
        edges.append({"id": f"e-{nid}-telem", "from": nid, "to": "bus-oem-telem", "tone": "amber", "state": st})
        edges.append({"id": "e-telem-oem", "from": "bus-oem-telem", "to": "dest-oem", "tone": "amber", "state": st})

    if oem_promo:
        all_cut = all(p in severed for p in oem_promo)
        nid = "cluster-oem-promo"
        left_nodes.append(
            {
                "id": nid,
                "title": f"Promo & Bixby Junk (×{len(oem_promo)})",
                "subtitle": f"{oem_promo[0]} +{len(oem_promo)-1} more" if len(oem_promo) > 1 else oem_promo[0],
                "badge": "REMOVED" if all_cut else "BLOAT",
                "tone": "emerald" if all_cut else "amber",
                "kind": "bloat_cluster",
                "packages": oem_promo,
                "package_details": _describe_bloat_packages(oem_promo, feeds),
                "state": "removed" if all_cut else "active",
                "plain_why": "AR Emoji, Gaming Hub, Tips, Bixby wake-word, and carrier promo apps that clutter your phone and burn background cycles.",
                "raw_detail": {"packages": oem_promo, "mode": "uninstall_user0"},
            }
        )
        _add_bus("bus-bloat", "Pre-Loaded Promo Bloat", "amber", len(oem_promo))
        _add_right("dest-drain", "Battery & Storage Drag", f"{len(corpses)} dead app leftovers · {dormant.get('dormant_count', 0)} unused apps", "amber", "hygiene", oem_promo[:6])
        st = "severed" if all_cut else "active"
        edges.append({"id": f"e-{nid}-bloat", "from": nid, "to": "bus-bloat", "tone": "amber", "state": st})
        edges.append({"id": "e-bloat-drain", "from": "bus-bloat", "to": "dest-drain", "tone": "amber", "state": st})

    # 3. Clean FOSS / Verified Zero-Tracker Apps (positive proof!)
    if clean_apps:
        clean_pkgs = [str(r["package_id"]) for r in clean_apps[:8]]
        clean_titles = {str(r["package_id"]): (str(r.get("app_label") or "").strip() or humanize_package(str(r["package_id"]))) for r in clean_apps[:12]}
        nid = "cluster-clean-foss"
        left_nodes.append(
            {
                "id": nid,
                "title": f"Clean Zero-Tracker Apps (×{len(clean_apps)})",
                "subtitle": ", ".join(clean_titles.get(p, humanize_package(p)) for p in clean_pkgs[:3]),
                "badge": "0 TRACKERS",
                "tone": "emerald",
                "kind": "clean_group",
                "packages": clean_pkgs,
                "package_titles": clean_titles,
                "state": "clean",
                "plain_why": "Scanned APKs with zero embedded ad or behavioral tracking SDKs detected.",
                "raw_detail": {"packages": [str(r["package_id"]) for r in clean_apps], "package_titles": clean_titles},
            }
        )
        _add_bus("bus-clean", "Verified Clean Apps", "emerald", len(clean_apps))
        _add_right("dest-sovereign", "Clean Sovereignty Zone", "Zero trackers · Undo Vault armed", "emerald", "vault", clean_pkgs)
        edges.append({"id": f"e-{nid}-clean", "from": nid, "to": "bus-clean", "tone": "emerald", "state": "clean"})
        edges.append({"id": "e-clean-sov", "from": "bus-clean", "to": "dest-sovereign", "tone": "emerald", "state": "clean"})

    # 4. Brick Guard Shield Node (shows users WHY SuperPhreak won't brick their phone!)
    cv_hard_cnt = int((core_vault or {}).get("hard_locked_installed_count") or 0)
    cv_total_cnt = int((core_vault or {}).get("total_protected_unique_count") or 0)
    guard_sub = (
        f"{cv_hard_cnt} boot-locked · {cv_total_cnt} protected total · click to inspect"
        if cv_total_cnt > 0
        else "Banking · Passkeys · RCS · Camera · Play Store · Boot"
    )
    left_nodes.append(
        {
            "id": "guard-protected-core",
            "title": "Protected Phone Essentials",
            "subtitle": guard_sub,
            "badge": "LOCKED SAFE",
            "tone": "cyan",
            "kind": "brick_guard",
            "state": "protected",
            "plain_why": "Brick Guard physically blocks any action that would break banking apps, biometric passkeys, texting, phone calls, Find My Device, or booting. Click to inspect every locked package and capability shield.",
            "raw_detail": {"declared_capabilities": (debloat_dry.get("brick_guard") or {}).get("declared_capabilities", [])},
        }
    )
    _add_bus("bus-guard", "Brick Guard Interlock", "cyan", 6)
    _add_right(
        "dest-undo",
        "Brick Guard & Undo Vault",
        f"{tx_count} saved rollback{'s' if tx_count != 1 else ''} · standalone undo.sh/.ps1",
        "cyan",
        "guard",
        [latest_tx_id] if latest_tx_id else [],
    )
    edges.append({"id": "e-guard-bus", "from": "guard-protected-core", "to": "bus-guard", "tone": "cyan", "state": "protected"})
    edges.append({"id": "e-bus-undo", "from": "bus-guard", "to": "dest-undo", "tone": "cyan", "state": "protected"})

    # Top-level One-Click Mission Buttons (plain English, zero jargon!)
    worst_tracker = flagged_tracker_apps[0] if flagged_tracker_apps else None
    missions = [
        {
            "id": "strip_bloat",
            "title": "Strip Hidden Junk",
            "badge": f"{len(active_bloat)} SAFE",
            "tone": "amber" if active_bloat else "emerald",
            "plain_pitch": (
                f"Remove {len(active_bloat)} pre-installed Meta, Samsung & carrier promo apps. 0 essential features touched. 1-click Undo ready."
                if active_bloat
                else "All recommended pre-installed bloat is already cleared!"
            ),
            "action_route": "/api/action/android-debloat",
            "action_payload": {"serial": serial, "tier": "recommended", "mode": "uninstall_user0", "dry_run": False},
            "preview_payload": {"serial": serial, "tier": "recommended", "mode": "uninstall_user0", "dry_run": True},
            "affected_targets": active_bloat,
            "disabled": len(active_bloat) == 0,
        },
        {
            "id": "silence_trackers",
            "title": "Block Trackers & Ads",
            "badge": "DNS + CAGE" if dns_mode in {"unset", "off", "opportunistic"} else "ACTIVE",
            "tone": "crimson" if (dns_mode in {"unset", "off"} or worst_tracker) else "emerald",
            "plain_pitch": (
                f"Turn on system-wide Mullvad ad-blocking DNS"
                + (
                    f" and cage {humanize_package(worst_tracker['package_id'])} ({worst_tracker['tracker_count']} tracker{'s' if int(worst_tracker['tracker_count']) != 1 else ''}) so it can't spy in the background."
                    if worst_tracker
                    else "."
                )
            ),
            "action_route": "/api/action/android-ui",
            "action_payload": {"serial": serial, "private_dns": "mullvad"},
            "cage_target": worst_tracker["package_id"] if worst_tracker else None,
            "affected_targets": [worst_tracker["package_id"]] if worst_tracker else [],
            "disabled": False,
        },
        {
            "id": "make_snappy",
            "title": "Make Phone Feel Fast",
            "badge": f"{len(corpses)} CORPSES · 0.5×",
            "tone": "cyan",
            "plain_pitch": f"Make animations 2× snappier (0.5×), sweep {len(corpses)} uninstalled-app leftovers, and clear stale OS caches without touching personal files.",
            "action_route": "/api/action/android-ui",
            "action_payload": {"serial": serial, "animation_scale": 0.5},
            "clean_payload": {"serial": serial, "dry_run": False},
            "affected_targets": [c["path"] for c in corpses],
            "disabled": False,
        },
        {
            "id": "fix_glitches",
            "title": "Fix Weird Glitches",
            "badge": f"{len(COMMON_ANDROID_GLITCHES)} FIXES",
            "tone": "emerald",
            "plain_pitch": "Unstick frozen downloads, Play Store 'Pending...' loops, runaway notification spam, broken Private DNS, or missing Gallery photos.",
            "glitches": [
                {"id": gid, "title": info["title"], "plain_summary": info["plain_summary"]}
                for gid, info in COMMON_ANDROID_GLITCHES.items()
            ],
            "disabled": False,
        },
    ]

    stages = [
        {"id": "link", "num": "01", "name": "LINK", "pill": "LIVE" if mode == "live" else "SAMPLE", "tone": "cyan", "line1": f"{label} · Android {android_ver}", "line2": f"{audit.get('package_count', 0)} apps ({audit.get('third_party_count', 0)} yours)"},
        {"id": "bloodhound", "num": "02", "name": "BLOODHOUND", "pill": f"{len(flagged_tracker_apps)}/{len(leaderboard)}", "tone": "crimson" if flagged_tracker_apps else "emerald", "line1": "APK DEX tracker scanner", "line2": (f"Worst: {humanize_package(worst_tracker['package_id'])} ({worst_tracker['tracker_count']} SDKs)" if worst_tracker else "Run tracker scan to inspect APKs")},
        {"id": "sweep", "num": "03", "name": "OEM SWEEP", "pill": f"{len(active_bloat)} BLOAT", "tone": "amber" if active_bloat else "emerald", "line1": f"{len(active_bloat)} safe junk · {len(corpses)} corpses", "line2": f"{dormant.get('observed_active_count', 0)} active · {dormant.get('dormant_count', 0)} unused 90d+"},
        {"id": "guard", "num": "04", "name": "BRICK GUARD", "pill": "ARMED", "tone": "emerald", "line1": "0 essential features at risk", "line2": "Banking, Passkeys, RCS & Boot locked"},
        {"id": "scalpel", "num": "05", "name": "SCALPEL", "pill": "READY", "tone": "amber", "line1": "Human-confirmed reversible cuts", "line2": f"DNS: {dns_spec or dns_mode} · Anim: {anim_scale}×"},
        {"id": "undo", "num": "06", "name": "UNDO VAULT", "pill": f"{tx_count} TX", "tone": "cyan", "line1": "Writes undo.sh & undo.ps1 first", "line2": f"Latest: {latest_tx_id}" if latest_tx_id else "Zero changes made yet"},
    ]

    active_wires = sum(1 for e in edges if e["state"] == "active")
    severed_wires = sum(1 for e in edges if e["state"] == "severed")
    unique_sdks = sorted({str(s) for r in flagged_tracker_apps for s in (r.get("trackers") or [])})
    total_third_party = int(
        (trackers or {}).get("total_third_party_count")
        or audit.get("third_party_count")
        or len(leaderboard)
    )
    tracker_cached_hits = int((trackers or {}).get("cached_hits") or 0)
    tracker_remaining = max(0, total_third_party - len(leaderboard))
    dns_shield_active = dns_mode not in {"unset", "off", "opportunistic"} and bool(dns_spec or dns_mode == "hostname")

    # Build human-friendly Spy Sensors permission view for Board 1's dual lens.
    perm_sensors: list[dict[str, Any]] = []
    perm_by_app: list[dict[str, Any]] = []
    perm_grants_total = 0
    if isinstance(permissions, dict):
        for srow in permissions.get("sensors") or []:
            raw_apps = [str(p) for p in (srow.get("apps") or [])]
            perm_grants_total += len(raw_apps)
            perm_sensors.append(
                {
                    **srow,
                    "app_items": [{"package_id": p, "title": humanize_package(p)} for p in raw_apps],
                }
            )
        for arow in (permissions.get("by_app") or [])[:40]:
            pkg = str(arow.get("package_id") or "")
            perm_by_app.append({**arow, "title": humanize_package(pkg)})

    # Actionable Board 3 drill-downs (dormant apps, huge media files with real MB sizes, corpses).
    dormant_items = [
        {
            "package_id": str(d.get("package_id") or ""),
            "title": humanize_package(str(d.get("package_id") or "")),
            "last_used_days_ago": d.get("last_used_days_ago"),
            "last_used_iso": d.get("last_used_iso"),
            "status": str(d.get("status") or "dormant"),
        }
        for d in (dormant.get("dormant_apps") or [])[:120]
        if d.get("package_id")
    ]
    huge_file_items = [
        {
            "path": str(h.get("path") or ""),
            "name": str(h.get("name") or str(h.get("path") or "").rsplit("/", 1)[-1]),
            "size_mb": h.get("size_mb"),
        }
        for h in huge_files[:30]
        if h.get("path")
    ]

    # Enrich inspectable Core Vault payload with human-readable titles.
    enriched_vault: dict[str, Any] = {
        "active_capabilities": [],
        "hard_locked_installed_count": 0,
        "total_catalog_hard_locked": 0,
        "capability_protected_installed_count": 0,
        "launcher_installed_count": 0,
        "total_protected_unique_count": 0,
        "hard_locked": [],
        "capability_shields": [],
        "launchers": [],
    }
    if isinstance(core_vault, dict):
        enriched_vault = {
            **core_vault,
            "hard_locked": [
                {**item, "title": humanize_package(str(item.get("package_id") or ""))}
                for item in (core_vault.get("hard_locked") or [])
            ],
            "capability_shields": [
                {
                    **sh,
                    "installed_packages": [
                        {**p, "title": humanize_package(str(p.get("package_id") or ""))}
                        for p in (sh.get("installed_packages") or [])
                    ],
                }
                for sh in (core_vault.get("capability_shields") or [])
            ],
            "launchers": [
                {**ln, "title": humanize_package(str(ln.get("package_id") or ""))}
                for ln in (core_vault.get("launchers") or [])
            ],
        }

    media_section: dict[str, Any] = dict(media_audit) if isinstance(media_audit, dict) else {
        "total_files": 0,
        "image_count": 0,
        "video_count": 0,
        "screenshot_count": 0,
        "camera_count": 0,
        "total_mb": 0.0,
        "total_gb": 0.0,
        "backed_up_files_count": 0,
        "backed_up_mb": 0.0,
        "album_count": 0,
        "albums": [],
        "duplicate_group_count": 0,
        "duplicate_extra_files": 0,
        "duplicate_reclaimable_mb": 0.0,
        "duplicate_groups": [],
    }
    texts_section: dict[str, Any] = dict(sms_audit) if isinstance(sms_audit, dict) else {
        "total_sms": 0,
        "total_mms": 0,
        "mms_mb": 0.0,
        "thread_count": 0,
        "unread_count": 0,
        "otp_clutter_count": 0,
        "shortcode_message_count": 0,
        "automated_thread_count": 0,
        "top_threads": [],
        "automated_threads": [],
        "android_write_note": "Android restricts SMS deletion to your default Messaging app (ROLE_SMS). Search, triage 2FA clutter, and export clean HTML/JSON/CSV/Markdown archives locally.",
    }

    cur_snapshot = {
        "bloat_remaining": len(active_bloat),
        "tracker_apps_active": sum(1 for n in left_nodes if n["kind"] == "tracker_app" and n["state"] == "active"),
        "active_wires": active_wires,
        "caged_count": len(caged),
        "dns_status": dns_spec or dns_mode,
        "dns_shield_active": dns_shield_active,
        "perm_grants_total": perm_grants_total,
        "corpse_count": len(corpses),
    }
    before_snap = dict(baseline) if isinstance(baseline, dict) else dict(cur_snapshot)

    return {
        "mode": mode,
        "is_sample": mode == "sample",
        "banner_note": banner_note,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "device": {
            "os": "android",
            "serial": serial,
            "label": label,
            "model": model,
            "android_version": android_ver,
            "security_patch": patch,
        },
        "vitals": {
            "battery_pct": bat.get("level_percent"),
            "battery_temp_c": bat.get("temperature_c"),
            "top_folder_path": top_folder.get("path"),
            "top_folder_gb": round(float(top_folder.get("size_mb") or 0) / 1024.0, 1),
            "corpse_count": len(corpses),
            "huge_file_count": len(huge_files),
            "bloat_safe_count": len(active_bloat),
            "bloat_enabled_total": audit.get("enabled_bloat_count", len(safe_bloat)),
            "tracker_apps_flagged": len(flagged_tracker_apps),
            "tracker_apps_scanned": len(leaderboard),
            "tracker_apps_total": total_third_party,
            "tracker_cached_hits": tracker_cached_hits,
            "tracker_remaining": tracker_remaining,
            "unique_tracker_sdks": len(unique_sdks),
            "dormant_count": dormant.get("dormant_count", 0),
            "active_apps_count": dormant.get("observed_active_count", 0),
            "dns_status": dns_spec or dns_mode,
            "dns_shield_active": dns_shield_active,
            "animation_scale": anim_scale,
            "installer_summary": supply_chain.get("installer_summary") or {},
            "doze_user_exempt": battery_audit.get("user_doze_whitelist_count", 0),
            "perm_apps_flagged": len(perm_by_app),
            "perm_grants_total": perm_grants_total,
            "core_vault_total": int(enriched_vault.get("total_protected_unique_count") or 0),
            "core_hard_locked": int(enriched_vault.get("hard_locked_installed_count") or 0),
            "media_total_files": int(media_section.get("total_files") or 0),
            "media_total_gb": float(media_section.get("total_gb") or 0.0),
            "media_duplicates": int(media_section.get("duplicate_extra_files") or 0),
            "media_dup_mb": float(media_section.get("duplicate_reclaimable_mb") or 0.0),
            "sms_total": int(texts_section.get("total_sms") or 0),
            "mms_total": int(texts_section.get("total_mms") or 0),
            "sms_otp_clutter": int(texts_section.get("otp_clutter_count") or 0),
        },
        "permissions": {
            "apps_with_sensitive_perms": len(perm_by_app),
            "perm_grants_total": perm_grants_total,
            "sensors": perm_sensors,
            "by_app": perm_by_app,
        },
        "core_vault": enriched_vault,
        "media": media_section,
        "texts": texts_section,
        "drilldowns": {
            "dormant_apps": dormant_items,
            "huge_files": huge_file_items,
            "corpses": corpses[:40],
        },
        "missions": missions,
        "stages": stages,
        "nodes": {
            "left": left_nodes,
            "bus": list(bus_pins_map.values()),
            "right": list(right_nodes_map.values()),
        },
        "edges": edges,
        "stats": {
            "node_count": len(left_nodes) + len(bus_pins_map) + len(right_nodes_map),
            "edge_count": len(edges),
            "active_wires": active_wires,
            "severed_wires": severed_wires,
            "tx_count": tx_count,
            "latest_tx_id": latest_tx_id,
        },
        "scorecard": {
            "device_headline": f"{label} · Android {android_ver}",
            "bloat_found": len(safe_bloat),
            "bloat_removed": len(severed),
            "tracker_apps_found": len(flagged_tracker_apps),
            "tracker_apps_scanned": len(leaderboard),
            "tracker_apps_total": total_third_party,
            "unique_sdks": len(unique_sdks),
            "worst_app_name": (str(worst_tracker.get("app_label") or "").strip() or humanize_package(worst_tracker["package_id"])) if worst_tracker else None,
            "worst_app_sdks": worst_tracker["tracker_count"] if worst_tracker else 0,
            "caged_count": len(caged),
            "corpses_found": len(corpses),
            "brick_guard_broken": 0,
            "dns_status": dns_spec or dns_mode,
            "dns_shield_active": dns_shield_active,
            "before": before_snap,
            "after": cur_snapshot,
            "is_sample": mode == "sample",
        },
    }


def build_artifact_signal_graph(kind: str, filename: str, evidence_dict: dict[str, Any]) -> dict[str, Any]:
    """Turn any dropped offline Tier-0 artifact (APK, iOS Privacy Report, PCAP, .mobileconfig, .ips) into a live patchbay graph."""
    res = evidence_dict.get("normalized_result") or {}
    left_nodes: list[dict[str, Any]] = []
    bus_pins_map: dict[str, dict[str, Any]] = {}
    right_nodes_map: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, Any]] = []

    def _add_bus(pin_id: str, title: str, tone: str) -> None:
        if pin_id not in bus_pins_map:
            bus_pins_map[pin_id] = {"id": pin_id, "title": title, "tone": tone, "hits": 1}
        else:
            bus_pins_map[pin_id]["hits"] += 1

    def _add_right(node_id: str, title: str, subtitle: str, tone: str, rkind: str) -> None:
        if node_id not in right_nodes_map:
            right_nodes_map[node_id] = {"id": node_id, "title": title, "subtitle": subtitle, "tone": tone, "kind": rkind, "items": []}

    seen_edges: set[str] = set()

    def _add_edge(eid: str, src: str, dst: str, tone: str, state: str) -> None:
        if eid not in seen_edges:
            seen_edges.add(eid)
            edges.append({"id": eid, "from": src, "to": dst, "tone": tone, "state": state})

    if kind == "apk":
        pkg = str(res.get("package_id") or res.get("package_name") or filename)
        sdks = [
            str(t.get("tracker_name") or t.get("name") or t) if isinstance(t, dict) else str(t)
            for t in (res.get("trackers") or [])
        ]
        risky_perms = res.get("risky_permissions") or res.get("high_risk_permissions") or []
        nid = f"apk-{pkg}"
        left_nodes.append(
            {
                "id": nid,
                "title": humanize_package(pkg),
                "subtitle": f"{filename} · {pkg}",
                "badge": f"{len(sdks)} TRACKER{'S' if len(sdks) != 1 else ''}" if sdks else "0 TRACKERS",
                "tone": "crimson" if len(sdks) >= 4 else ("amber" if sdks else "emerald"),
                "kind": "artifact_apk",
                "state": "active" if sdks else "clean",
                "plain_why": f"Static DEX inspection of {filename} detected {len(sdks)} embedded tracking SDK{'s' if len(sdks) != 1 else ''} and {len(risky_perms)} high-risk permission{'s' if len(risky_perms) != 1 else ''}.",
                "raw_detail": res,
            }
        )
        for sdk in sdks[:10]:
            pid = "bus-sdk-" + "".join(ch if ch.isalnum() else "-" for ch in sdk.lower()).strip("-")
            _add_bus(pid, sdk, "crimson")
            did, dtitle = _sdk_destination(sdk)
            _add_right(did, dtitle, "Embedded tracker destination", "crimson", "broker")
            _add_edge(f"e-{nid}-{pid}", nid, pid, "crimson", "active")
            _add_edge(f"e-{pid}-{did}", pid, did, "crimson", "active")
        if not sdks:
            _add_bus("bus-clean", "Zero Known Tracker SDKs", "emerald")
            _add_right("dest-clean", "Clean Static Scan", "No ad/tracker SDKs matched in DEX", "emerald", "vault")
            _add_edge(f"e-{nid}-clean", nid, "bus-clean", "emerald", "clean")
            _add_edge("e-clean-dest", "bus-clean", "dest-clean", "emerald", "clean")
    elif kind == "ios_privacy_report":
        all_apps = res.get("apps") or res.get("top_tracker_apps") or []
        noisy_apps = [a for a in all_apps if int(a.get("tracker_hits") or a.get("tracker_domain_count") or 0) > 0][:8]
        clean_ios = [a for a in all_apps if int(a.get("tracker_hits") or a.get("tracker_domain_count") or 0) == 0]
        for app in noisy_apps:
            bid = str(app.get("bundle_id") or app.get("app") or "unknown")
            hits = int(app.get("tracker_hits") or app.get("tracker_domain_count") or 0)
            doms = [str(d) for d in (app.get("tracker_domains") or [])][:4]
            nid = f"ios-{bid}"
            left_nodes.append(
                {
                    "id": nid,
                    "title": humanize_package(bid),
                    "subtitle": bid,
                    "badge": f"{hits} TRACKER HIT{'S' if hits != 1 else ''}",
                    "tone": "crimson" if hits >= 10 else "amber",
                    "kind": "ios_app",
                    "state": "active",
                    "plain_why": f"Observed contacting {len(doms)} tracking domain{'s' if len(doms) != 1 else ''} in your Apple App Privacy Report.",
                    "raw_detail": app,
                }
            )
            for dom in doms:
                pid = "bus-dom-" + "".join(ch if ch.isalnum() else "-" for ch in dom.lower()).strip("-")
                _add_bus(pid, dom, "crimson")
                did, dtitle = _sdk_destination(dom)
                _add_right(did, dtitle, "Observed iOS network tracker", "crimson", "broker")
                _add_edge(f"e-{nid}-{pid}", nid, pid, "crimson", "active")
                _add_edge(f"e-{pid}-{did}", pid, did, "crimson", "active")
        if clean_ios or not noisy_apps:
            nid = "ios-clean-apps"
            left_nodes.append(
                {
                    "id": nid,
                    "title": f"Zero-Tracker iOS Apps (×{len(clean_ios)})" if clean_ios else filename,
                    "subtitle": "No tracker domains observed in report",
                    "badge": "0 TRACKERS",
                    "tone": "emerald",
                    "kind": "clean_group",
                    "state": "clean",
                    "plain_why": "No tracker network domains matched in this App Privacy Report slice.",
                    "raw_detail": {"clean_apps": [a.get("bundle_id") for a in clean_ios[:10]]},
                }
            )
            _add_bus("bus-clean", "Zero Observed Trackers", "emerald")
            _add_right("dest-clean", "Clean Sovereignty Zone", "No tracker contacts observed", "emerald", "vault")
            _add_edge(f"e-{nid}-clean", nid, "bus-clean", "emerald", "clean")
            _add_edge("e-clean-dest", "bus-clean", "dest-clean", "emerald", "clean")
    elif kind == "pcap":
        tracker_hosts = res.get("tracker_hosts") or []
        nid = "art-pcap"
        left_nodes.append(
            {
                "id": nid,
                "title": filename,
                "subtitle": f"{res.get('packet_count', 0)} packets · {res.get('unique_host_count', 0)} unique hosts",
                "badge": f"{len(tracker_hosts)} TRACKER{'S' if len(tracker_hosts) != 1 else ''}" if tracker_hosts else "0 TRACKERS",
                "tone": "crimson" if tracker_hosts else "emerald",
                "kind": "artifact_pcap",
                "state": "active" if tracker_hosts else "clean",
                "plain_why": f"Local PCAP/PKTAP inspection found {len(tracker_hosts)} tracker hostname{'s' if len(tracker_hosts) != 1 else ''} across {res.get('packet_count', 0)} packets.",
                "raw_detail": res,
            }
        )
        for item in tracker_hosts[:8]:
            host = str(item.get("hostname") or item)
            tname = str(item.get("tracker_name") or host) if isinstance(item, dict) else host
            pid = "bus-dom-" + "".join(ch if ch.isalnum() else "-" for ch in host.lower()).strip("-")
            _add_bus(pid, host, "crimson")
            did, dtitle = _sdk_destination(f"{tname} {host}")
            _add_right(did, dtitle, "Observed wire-level tracker", "crimson", "broker")
            _add_edge(f"e-{nid}-{pid}", nid, pid, "crimson", "active")
            _add_edge(f"e-{pid}-{did}", pid, did, "crimson", "active")
        if not tracker_hosts:
            _add_bus("bus-inspected", "Clean Wire Capture", "emerald")
            _add_right("dest-ledger", "Local Evidence Ledger", "Saved locally with SHA-256 hash", "emerald", "vault")
            _add_edge(f"e-{nid}-bus", nid, "bus-inspected", "emerald", "clean")
            _add_edge("e-bus-led", "bus-inspected", "dest-ledger", "emerald", "clean")
    elif kind == "mobileconfig":
        risk_flags = res.get("risk_flags") or []
        payloads = res.get("payloads") or []
        nid = "art-mobileconfig"
        left_nodes.append(
            {
                "id": nid,
                "title": str(res.get("display_name") or filename),
                "subtitle": f"{res.get('payload_count', len(payloads))} payload(s) · {res.get('organization') or 'Local profile'}",
                "badge": f"{len(risk_flags)} RISK FLAG{'S' if len(risk_flags) != 1 else ''}" if risk_flags else "SAFE PROFILE",
                "tone": "crimson" if risk_flags else "emerald",
                "kind": "artifact_mobileconfig",
                "state": "active" if risk_flags else "clean",
                "plain_why": f"Apple .mobileconfig inspection checked {len(payloads)} payload(s) for Root CAs, MDM enrollment, and global proxies.",
                "raw_detail": res,
            }
        )
        if risk_flags:
            for rf in risk_flags[:6]:
                ptype = str(rf.get("payload_type") or "sensitive_payload")
                pid = "bus-mc-" + "".join(ch if ch.isalnum() else "-" for ch in ptype.lower()).strip("-")
                _add_bus(pid, ptype, "crimson")
                _add_right("dest-mc-risk", "High-Privilege Profile Payload", str(rf.get("warning") or "Inspect carefully before installing"), "crimson", "broker")
                _add_edge(f"e-{nid}-{pid}", nid, pid, "crimson", "active")
                _add_edge(f"e-{pid}-dest-mc-risk", pid, "dest-mc-risk", "crimson", "active")
        else:
            _add_bus("bus-mc-safe", "Verified DNS / Profile Payloads", "emerald")
            _add_right("dest-ledger", "Safe Apple Profile", "No Root CA, MDM, or MITM proxy detected", "emerald", "vault")
            _add_edge(f"e-{nid}-bus", nid, "bus-mc-safe", "emerald", "clean")
            _add_edge("e-bus-led", "bus-mc-safe", "dest-ledger", "emerald", "clean")
    elif kind in {"ios_backup", "ios_backup_tcc"}:
        nid = f"art-{kind}"
        if kind == "ios_backup_tcc":
            raw_grants = res.get("grants") or res.get("granted_permissions") or []
            granted_rows = [g for g in raw_grants if isinstance(g, dict) and g.get("granted") is True]
            granted_cnt = int(res["granted_count"]) if res.get("granted_count") is not None else len(granted_rows)
            total_rows = int(res.get("tcc_record_count") or len(raw_grants))
            left_nodes.append(
                {
                    "id": nid,
                    "title": f"iOS Backup TCC.db ({filename})",
                    "subtitle": f"{granted_cnt} granted / {total_rows} total TCC record(s)",
                    "badge": f"{granted_cnt} GRANT{'S' if granted_cnt != 1 else ''}" if granted_cnt > 0 else "0 GRANTS",
                    "tone": "amber" if granted_cnt > 0 else "emerald",
                    "kind": "artifact_ios_backup_tcc",
                    "state": "active" if granted_cnt > 0 else "clean",
                    "plain_why": f"Local SQLite TCC.db audit of {filename} found {granted_cnt} granted sensor permission(s) across {total_rows} record(s).",
                    "raw_detail": res,
                }
            )
            _add_bus("bus-tcc", "Apple TCC Permission Ledger", "amber" if granted_cnt > 0 else "emerald")
            _add_right("dest-tcc", "Local Privacy Audit", f"{granted_cnt} granted sensor access row(s)", "cyan", "vault")
            _add_edge(f"e-{nid}-tcc", nid, "bus-tcc", "amber" if granted_cnt > 0 else "emerald", "active" if granted_cnt > 0 else "clean")
            _add_edge("e-tcc-dest", "bus-tcc", "dest-tcc", "cyan", "clean")
        else:
            dom_cnt = int(res.get("domain_count") or len(res.get("top_domains") or []))
            file_cnt = int(res.get("manifest_file_count") if res.get("manifest_file_count") is not None else (res.get("file_count") or 0))
            left_nodes.append(
                {
                    "id": nid,
                    "title": f"iOS Backup ({filename})",
                    "subtitle": f"{dom_cnt} domains · {file_cnt} files",
                    "badge": "BACKUP",
                    "tone": "cyan",
                    "kind": "artifact_ios_backup",
                    "state": "clean",
                    "plain_why": f"Offline Manifest.db inspection of iOS backup {filename} mapped {dom_cnt} app domains and {file_cnt} files locally.",
                    "raw_detail": res,
                }
            )
            _add_bus("bus-backup", "Apple Manifest.db Index", "cyan")
            _add_right("dest-ledger", "Local Evidence Ledger", "Saved locally with SHA-256 hash", "cyan", "vault")
            _add_edge(f"e-{nid}-bus", nid, "bus-backup", "cyan", "clean")
            _add_edge("e-bus-led", "bus-backup", "dest-ledger", "cyan", "clean")
    elif kind == "photo":
        nid = "art-photo"
        has_gps = bool(res.get("has_gps"))
        has_exif = bool(res.get("has_exif") or res.get("has_xmp") or res.get("has_iptc") or res.get("has_comments"))
        cam = " ".join(x for x in (res.get("camera_make"), res.get("camera_model")) if x) or "JPEG Image"
        strip_bytes = int(res.get("strippable_bytes") or 0)
        tone = "crimson" if has_gps else ("amber" if has_exif else "emerald")
        badge = "GPS LEAK" if has_gps else ("EXIF DATA" if has_exif else "CLEAN PHOTO")
        gps_str = f"{res.get('gps_lat')}, {res.get('gps_lon')}" if has_gps else "No GPS coordinates"
        left_nodes.append(
            {
                "id": nid,
                "title": filename,
                "subtitle": f"{cam} · {gps_str}",
                "badge": badge,
                "tone": tone,
                "kind": "artifact_photo",
                "state": "active" if (has_gps or has_exif) else "clean",
                "plain_why": (
                    f"Embedded JPEG EXIF contains exact GPS coordinates ({gps_str}) and {strip_bytes} bytes of strippable metadata."
                    if has_gps
                    else (
                        f"Contains {strip_bytes} bytes of strippable EXIF/camera metadata ({cam}), with no GPS tag."
                        if has_exif
                        else "No EXIF, GPS, XMP, or comment metadata segments detected — safe to share."
                    )
                ),
                "raw_detail": res,
            }
        )
        if has_gps:
            _add_bus("bus-gps", "Embedded GPS Coordinates", "crimson")
            _add_right("dest-gps", "Location Exposure", f"Lat/Lon {gps_str} visible to anyone receiving file", "crimson", "broker")
            _add_edge(f"e-{nid}-gps", nid, "bus-gps", "crimson", "active")
            _add_edge("e-gps-dest", "bus-gps", "dest-gps", "crimson", "active")
        if has_exif:
            _add_bus("bus-exif", f"EXIF / Camera Metadata ({strip_bytes} B)", "amber")
            _add_right("dest-exif", "Device Fingerprint", f"{cam} · {res.get('datetime_original') or 'timestamp'}", "amber", "telemetry")
            _add_edge(f"e-{nid}-exif", nid, "bus-exif", "amber", "active")
            _add_edge("e-exif-dest", "bus-exif", "dest-exif", "amber", "active")
        if not has_gps and not has_exif:
            _add_bus("bus-photo-clean", "Zero Hidden Metadata", "emerald")
            _add_right("dest-ledger", "Share-Safe Photo", "No GPS or EXIF tags embedded", "emerald", "vault")
            _add_edge(f"e-{nid}-clean", nid, "bus-photo-clean", "emerald", "clean")
            _add_edge("e-clean-dest", "bus-photo-clean", "dest-ledger", "emerald", "clean")
    elif kind == "ios_backup_sms":
        nid = "art-ios-sms"
        tot = int(res.get("total_sms") or 0)
        otp = int(res.get("otp_clutter_count") or 0)
        th_cnt = int(res.get("thread_count") or 0)
        left_nodes.append(
            {
                "id": nid,
                "title": f"iOS Texts Archive ({filename})",
                "subtitle": f"{tot} messages · {th_cnt} threads · {otp} 2FA codes",
                "badge": f"{tot} TEXTS",
                "tone": "cyan",
                "kind": "artifact_ios_backup_sms",
                "state": "clean",
                "plain_why": f"Read-only extraction of iOS backup Library/SMS/sms.db found {tot} messages across {th_cnt} conversations ({otp} automated 2FA/OTP codes).",
                "raw_detail": res,
            }
        )
        _add_bus("bus-ios-sms", "Apple sms.db Archive", "cyan")
        _add_right("dest-ledger", "Portable Local Export", "Ready to export as HTML, JSON, CSV, or Markdown", "emerald", "vault")
        _add_edge(f"e-{nid}-sms", nid, "bus-ios-sms", "cyan", "clean")
        _add_edge("e-sms-dest", "bus-ios-sms", "dest-ledger", "emerald", "clean")
    else:
        # Apple .ips crash report and other Tier-0 artifacts
        crash = res.get("crash") or {}
        proc = str(crash.get("process_name") or res.get("app_name") or filename)
        exc_type = str(crash.get("exception_type") or f"bug_type {res.get('bug_type') or kind}")
        nid = f"art-{kind}"
        left_nodes.append(
            {
                "id": nid,
                "title": proc,
                "subtitle": f"{filename} · {exc_type}",
                "badge": "CRASH LOG" if kind == "ips" else "PARSED",
                "tone": "amber" if crash else "cyan",
                "kind": f"artifact_{kind}",
                "state": "active" if crash else "clean",
                "plain_why": f"Offline pure-Python inspection of {filename} ({exc_type}) completed with zero cloud uploads.",
                "raw_detail": res,
            }
        )
        _add_bus("bus-inspected", exc_type if kind == "ips" else f"Tier-0 {kind.upper()} Parser", "amber" if crash else "cyan")
        _add_right("dest-ledger", "Local Evidence Ledger", "Saved locally with SHA-256 hash", "cyan", "vault")
        _add_edge(f"e-{nid}-bus", nid, "bus-inspected", "amber" if crash else "cyan", "active" if crash else "clean")
        _add_edge("e-bus-led", "bus-inspected", "dest-ledger", "cyan", "clean")

    return {
        "mode": "artifact",
        "is_sample": False,
        "banner_note": f"OFFLINE ARTIFACT X-RAY · {filename} ({kind}) — parsed locally with zero cables and zero cloud uploads.",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "device": {"os": "artifact", "serial": filename, "label": filename, "model": kind, "android_version": "Tier-0", "security_patch": "local"},
        "vitals": {"artifact_kind": kind, "filename": filename, "evidence_id": evidence_dict.get("evidence_id")},
        "missions": [
            {
                "id": "forge_ios_dns",
                "title": "Forge Encrypted Ad-Block Profile",
                "badge": ".MOBILECONFIG",
                "tone": "cyan",
                "plain_pitch": "Generate a native Apple DoH/DoT profile (Mullvad AdBlock) to block observed tracker domains system-wide on any iPhone with zero jailbreak.",
                "action_route": "/api/action/ios-profile",
                "action_payload": {"dns_preset": "mullvad-adblock", "install_to_device": False},
                "disabled": False,
            }
        ],
        "stages": [
            {"id": "link", "num": "01", "name": "DROPZONE", "pill": "LOCAL", "tone": "cyan", "line1": filename, "line2": f"Parser: {kind}"},
            {"id": "bloodhound", "num": "02", "name": "BLOODHOUND", "pill": "PARSED", "tone": "emerald", "line1": "Pure-Python Tier-0 engine", "line2": f"Evidence {evidence_dict.get('evidence_id', '')}"},
            {"id": "guard", "num": "04", "name": "LOCAL ONLY", "pill": "0 CLOUD", "tone": "emerald", "line1": "Never leaves 127.0.0.1", "line2": "Temp copy wiped on exit"},
        ],
        "nodes": {"left": left_nodes, "bus": list(bus_pins_map.values()), "right": list(right_nodes_map.values())},
        "edges": edges,
        "stats": {
            "node_count": len(left_nodes) + len(bus_pins_map) + len(right_nodes_map),
            "edge_count": len(edges),
            "active_wires": sum(1 for e in edges if e["state"] == "active"),
            "severed_wires": 0,
            "tx_count": 0,
            "latest_tx_id": None,
        },
        "scorecard": {
            "device_headline": f"Offline X-Ray · {filename}",
            "bloat_found": 0,
            "bloat_removed": 0,
            "tracker_apps_found": len([n for n in left_nodes if n["state"] == "active"]),
            "unique_sdks": len(bus_pins_map),
            "worst_app_name": left_nodes[0]["title"] if left_nodes else filename,
            "worst_app_sdks": len(bus_pins_map),
            "caged_count": 0,
            "corpses_found": 0,
            "brick_guard_broken": 0,
            "dns_status": "offline",
            "is_sample": False,
        },
        "raw_evidence": evidence_dict,
    }


def build_sample_signal_graph(
    *,
    severed_targets: set[str] | None = None,
    caged_targets: set[str] | None = None,
    tx_count: int = 0,
    latest_tx_id: str | None = None,
) -> dict[str, Any]:
    """Transparently badged anonymized Galaxy S21 sample capture so users can explore Signal Desk before plugging in a phone."""
    sample_audit = {
        "identity": {
            "manufacturer": "Samsung",
            "model": "Galaxy S21 5G (Sample)",
            "android_version": "15",
            "security_patch": "2026-01-01",
        },
        "package_count": 615,
        "third_party_count": 160,
        "enabled_bloat_count": 43,
        "battery": {"level_percent": 59, "temperature_c": 31.1, "voltage_mv": 3895},
        "settings": {"global": {"private_dns_mode": "unset", "window_animation_scale": "1.0"}},
    }
    sample_bloat = [
        "com.facebook.appmanager",
        "com.facebook.services",
        "com.facebook.system",
        "com.samsung.android.rubin.app",
        "com.sec.android.diagmonagent",
        "com.samsung.android.app.omcagent",
        "com.samsung.android.mapsagent",
        "com.google.android.ondevicepersonalization.services",
        "com.google.mainline.telemetry",
        "com.sec.spp.push",
        "com.samsung.android.bixby.wakeup",
        "com.samsung.android.game.gamehome",
        "com.samsung.android.aremoji",
        "com.samsung.android.app.tips",
        "com.netflix.partner.activation",
    ]
    sample_debloat = {
        "brick_guard": {
            "passed": True,
            "declared_capabilities": ["banking_play_integrity", "biometrics_passkeys", "rcs_messaging", "find_my_device", "google_play_store", "android_auto"],
            "safe_actions": [{"target": p} for p in sample_bloat],
            "blocked_actions": [],
        }
    }
    sample_clean = {
        "folder_sizes": [{"path": "/sdcard/DCIM", "size_mb": 23044.0}, {"path": "/sdcard/Android/data", "size_mb": 4174.0}],
        "corpses": [
            {"path": "/sdcard/Android/data/com.samsung.android.app.kfa", "package_id": "com.samsung.android.app.kfa", "size_mb": 0.01},
            {"path": "/sdcard/Android/data/com.samsung.android.tadownloader", "package_id": "com.samsung.android.tadownloader", "size_mb": 0.01},
            {"path": "/sdcard/Android/data/com.samsung.ucs.agent.ese", "package_id": "com.samsung.ucs.agent.ese", "size_mb": 0.01},
        ],
        "huge_files": [
            {"path": f"/sdcard/DCIM/Camera/clip_{i:02d}.mp4", "name": f"clip_{i:02d}.mp4", "size_mb": round(420.0 - i * 28.5, 1)}
            for i in range(1, 9)
        ],
    }
    sample_dormant = {
        "observed_active_count": 45,
        "dormant_count": 115,
        "dormant_apps": [
            {"package_id": "com.azurinteractive.pinball", "last_used_days_ago": 184, "last_used_iso": "2026-06-24 14:10:00", "status": "dormant"},
            {"package_id": "com.bittorrent.client", "last_used_days_ago": 142, "last_used_iso": "2026-08-05 09:22:00", "status": "dormant"},
            {"package_id": "com.ace.ex.file.manager", "last_used_days_ago": 118, "last_used_iso": "2026-08-29 19:45:00", "status": "dormant"},
            {"package_id": "com.amazon.mShop.android.shopping", "last_used_days_ago": 97, "last_used_iso": "2026-09-19 11:03:00", "status": "dormant"},
            {"package_id": "com.linkedin.android", "last_used_days_ago": None, "last_used_iso": None, "status": "never_observed_in_usagestats"},
        ],
    }
    sample_permissions = {
        "apps_with_sensitive_perms": 4,
        "sensors": [
            {"sensor_id": "camera", "label": "Camera", "permission": "android.permission.CAMERA", "revocable": True, "mode": "pm_revoke", "tone": "crimson", "why": "Can capture photos and video through your phone's cameras.", "app_count": 2, "apps": ["com.amazon.mShop.android.shopping", "ai.x.grok"]},
            {"sensor_id": "microphone", "label": "Microphone", "permission": "android.permission.RECORD_AUDIO", "revocable": True, "mode": "pm_revoke", "tone": "crimson", "why": "Can record room audio and voice through your microphone.", "app_count": 2, "apps": ["ai.x.grok", "com.amazon.mShop.android.shopping"]},
            {"sensor_id": "bg_location", "label": "Always-On GPS", "permission": "android.permission.ACCESS_BACKGROUND_LOCATION", "revocable": True, "mode": "pm_revoke", "tone": "crimson", "why": "Can track your physical movements even when the app is closed.", "app_count": 1, "apps": ["com.amazon.mShop.android.shopping"]},
            {"sensor_id": "location", "label": "Precise Location", "permission": "android.permission.ACCESS_FINE_LOCATION", "revocable": True, "mode": "pm_revoke", "tone": "amber", "why": "Can read your exact GPS coordinates while active.", "app_count": 2, "apps": ["com.amazon.mShop.android.shopping", "com.bittorrent.client"]},
            {"sensor_id": "contacts", "label": "Contacts Book", "permission": "android.permission.READ_CONTACTS", "revocable": True, "mode": "pm_revoke", "tone": "amber", "why": "Can harvest names, phone numbers, and emails from your address book.", "app_count": 1, "apps": ["com.linkedin.android"]},
            {"sensor_id": "overlay", "label": "Draw Over Screen", "permission": "android.permission.SYSTEM_ALERT_WINDOW", "revocable": True, "mode": "appop_deny", "tone": "crimson", "why": "Can float invisible or fake windows on top of other apps.", "app_count": 1, "apps": ["com.ace.ex.file.manager"]},
        ],
        "by_app": [
            {"package_id": "com.amazon.mShop.android.shopping", "permission_count": 4, "permissions": ["android.permission.CAMERA", "android.permission.RECORD_AUDIO", "android.permission.ACCESS_BACKGROUND_LOCATION", "android.permission.ACCESS_FINE_LOCATION"], "sensor_ids": ["camera", "microphone", "bg_location", "location"], "sensor_labels": ["Camera", "Microphone", "Always-On GPS", "Precise Location"]},
            {"package_id": "ai.x.grok", "permission_count": 2, "permissions": ["android.permission.CAMERA", "android.permission.RECORD_AUDIO"], "sensor_ids": ["camera", "microphone"], "sensor_labels": ["Camera", "Microphone"]},
            {"package_id": "com.ace.ex.file.manager", "permission_count": 1, "permissions": ["android.permission.SYSTEM_ALERT_WINDOW"], "sensor_ids": ["overlay"], "sensor_labels": ["Draw Over Screen"]},
            {"package_id": "com.bittorrent.client", "permission_count": 1, "permissions": ["android.permission.ACCESS_FINE_LOCATION"], "sensor_ids": ["location"], "sensor_labels": ["Precise Location"]},
        ],
    }
    sample_trackers = {
        "total_third_party_count": 160,
        "cached_hits": 0,
        "leaderboard": [
            {"package_id": "com.bittorrent.client", "tracker_count": 12, "trackers": ["Pangle / ByteDance Ads", "AppLovin", "ironSource", "Meta Audience Network", "AppsFlyer", "Google AdMob / Ads", "InMobi", "Unity Ads", "Liftoff / Vungle", "Chartboost", "Google Firebase Analytics", "Firebase Crashlytics"]},
            {"package_id": "com.azurinteractive.pinball", "tracker_count": 8, "trackers": ["AppLovin", "ironSource", "Google AdMob / Ads", "Liftoff / Vungle", "AppsFlyer", "Meta Audience Network", "Meta App Events", "Unity Ads"]},
            {"package_id": "com.ace.ex.file.manager", "tracker_count": 7, "trackers": ["Pangle / ByteDance Ads", "AppLovin", "Google AdMob / Ads", "Meta Audience Network", "ironSource", "Google Firebase Analytics", "Firebase Crashlytics"]},
            {"package_id": "ai.x.grok", "tracker_count": 5, "trackers": ["Braze", "AppsFlyer", "Mixpanel", "Google Firebase Analytics", "Firebase Crashlytics"]},
            {"package_id": "app.organicmaps", "tracker_count": 0, "trackers": []},
            {"package_id": "com.bitchat.droid", "tracker_count": 0, "trackers": []},
        ]
    }
    sample_core_vault = {
        "serial": "SAMPLE-S21-DEMO",
        "active_capabilities": [
            "banking_play_integrity",
            "biometrics_passkeys",
            "find_my_device",
            "google_play_store",
            "rcs_messaging",
        ],
        "hard_locked_installed_count": 8,
        "total_catalog_hard_locked": 31,
        "capability_protected_installed_count": 7,
        "launcher_installed_count": 1,
        "total_protected_unique_count": 15,
        "hard_locked": [
            {"package_id": "android", "reason": "Core Android framework; disabling causes immediate bootloop.", "enabled": True, "category": "hard_boot_core"},
            {"package_id": "com.android.systemui", "reason": "System UI shell, lock screen, and status bar; disabling renders device unusable.", "enabled": True, "category": "hard_boot_core"},
            {"package_id": "com.android.settings", "reason": "System Settings app; required for recovery and device administration.", "enabled": True, "category": "hard_boot_core"},
            {"package_id": "com.android.phone", "reason": "Core telephony and cellular radio service.", "enabled": True, "category": "hard_boot_core"},
            {"package_id": "com.android.providers.telephony", "reason": "SMS/MMS/APN telephony provider.", "enabled": True, "category": "hard_boot_core"},
            {"package_id": "com.android.keychain", "reason": "System credential and TLS certificate keystore.", "enabled": True, "category": "hard_boot_core"},
            {"package_id": "com.google.android.webview", "reason": "Google System WebView; disabling breaks login flows and system apps.", "enabled": True, "category": "hard_boot_core"},
            {"package_id": "com.samsung.android.knox.containercore", "reason": "Samsung Knox core runtime; disabling can break secure folder and system boot.", "enabled": True, "category": "hard_boot_core"},
        ],
        "capability_shields": [
            {
                "capability_id": "banking_play_integrity",
                "description": "Banking apps, tap-to-pay, and Google Play Integrity / SafetyNet attestation.",
                "active": True,
                "installed_count": 4,
                "total_defined_count": 6,
                "installed_packages": [
                    {"package_id": "com.google.android.gms", "enabled": True, "hard_locked": False},
                    {"package_id": "com.google.android.gsf", "enabled": True, "hard_locked": False},
                    {"package_id": "com.android.vending", "enabled": True, "hard_locked": False},
                    {"package_id": "com.samsung.android.spay", "enabled": True, "hard_locked": False},
                ],
            },
            {
                "capability_id": "rcs_messaging",
                "description": "Google Messages RCS / Carrier Services encrypted chat.",
                "active": True,
                "installed_count": 2,
                "total_defined_count": 3,
                "installed_packages": [
                    {"package_id": "com.google.android.apps.messaging", "enabled": True, "hard_locked": False},
                    {"package_id": "com.google.android.gms", "enabled": True, "hard_locked": False},
                ],
            },
            {
                "capability_id": "biometrics_passkeys",
                "description": "Fingerprint/face unlock, Android Keystore, and FIDO2 passkeys.",
                "active": True,
                "installed_count": 3,
                "total_defined_count": 3,
                "installed_packages": [
                    {"package_id": "com.google.android.gms", "enabled": True, "hard_locked": False},
                    {"package_id": "com.android.keychain", "enabled": True, "hard_locked": True},
                    {"package_id": "com.samsung.android.biometrics.app.setting", "enabled": True, "hard_locked": True},
                ],
            },
            {
                "capability_id": "android_auto",
                "description": "Wired or wireless Android Auto in-car projection.",
                "active": False,
                "installed_count": 2,
                "total_defined_count": 6,
                "installed_packages": [
                    {"package_id": "com.google.android.projection.gearhead", "enabled": True, "hard_locked": False},
                    {"package_id": "com.google.android.gms", "enabled": True, "hard_locked": False},
                ],
            },
        ],
        "launchers": [
            {"package_id": "com.sec.android.app.launcher", "enabled": True, "is_sole_enabled_launcher": True},
        ],
    }
    sample_media = {
        "serial": "SAMPLE-S21-DEMO",
        "total_files": 1482,
        "image_count": 1364,
        "video_count": 118,
        "screenshot_count": 294,
        "camera_count": 912,
        "total_bytes": 24189255680,
        "total_mb": 23068.6,
        "total_gb": 22.53,
        "backed_up_files_count": 140,
        "backed_up_mb": 1482.5,
        "album_count": 5,
        "albums": [
            {"bucket": "Camera", "relative_path": "DCIM/Camera/", "image_count": 824, "video_count": 88, "total_count": 912, "total_bytes": 19512000000, "total_mb": 18608.1, "backed_up_count": 112, "sample_paths": ["/sdcard/DCIM/Camera/IMG_20261201_1415.jpg"]},
            {"bucket": "Screenshots", "relative_path": "DCIM/Screenshots/", "image_count": 294, "video_count": 0, "total_count": 294, "total_bytes": 962000000, "total_mb": 917.4, "backed_up_count": 20, "sample_paths": ["/sdcard/DCIM/Screenshots/Screenshot_20261215.png"]},
            {"bucket": "Screen recordings", "relative_path": "DCIM/Screen recordings/", "image_count": 0, "video_count": 19, "total_count": 19, "total_bytes": 2480000000, "total_mb": 2365.1, "backed_up_count": 8, "sample_paths": ["/sdcard/DCIM/Screen recordings/Screen_Recording_01.mp4"]},
            {"bucket": "Download", "relative_path": "Download/", "image_count": 146, "video_count": 11, "total_count": 157, "total_bytes": 985000000, "total_mb": 939.4, "backed_up_count": 0, "sample_paths": ["/sdcard/Download/receipt_scan.jpg"]},
            {"bucket": "Pictures", "relative_path": "Pictures/", "image_count": 100, "video_count": 0, "total_count": 100, "total_bytes": 250255680, "total_mb": 238.7, "backed_up_count": 0, "sample_paths": ["/sdcard/Pictures/wallpaper_night.jpg"]},
        ],
        "duplicate_group_count": 3,
        "duplicate_extra_files": 4,
        "duplicate_reclaimable_mb": 146.8,
        "duplicate_groups": [
            {"sha256": "a1b2c3d4" * 8, "size_bytes": 92274688, "size_mb": 88.0, "count": 2, "reclaimable_bytes": 92274688, "reclaimable_mb": 88.0, "keep_path": "/sdcard/DCIM/Camera/VID_holiday_trip.mp4", "keep_bucket": "Camera", "duplicate_paths": ["/sdcard/Download/VID_holiday_trip (1).mp4"]},
            {"sha256": "b2c3d4e5" * 8, "size_bytes": 28311552, "size_mb": 27.0, "count": 3, "reclaimable_bytes": 56623104, "reclaimable_mb": 54.0, "keep_path": "/sdcard/DCIM/Camera/IMG_concert_pano.jpg", "keep_bucket": "Camera", "duplicate_paths": ["/sdcard/Download/IMG_concert_pano (1).jpg", "/sdcard/Pictures/IMG_concert_pano_copy.jpg"]},
            {"sha256": "c3d4e5f6" * 8, "size_bytes": 5033164, "size_mb": 4.8, "count": 2, "reclaimable_bytes": 5033164, "reclaimable_mb": 4.8, "keep_path": "/sdcard/DCIM/Screenshots/Screenshot_receipt.png", "keep_bucket": "Screenshots", "duplicate_paths": ["/sdcard/Download/Screenshot_receipt (1).png"]},
        ],
    }
    sample_texts = {
        "serial": "SAMPLE-S21-DEMO",
        "source": "sample:SAMPLE-S21-DEMO",
        "total_sms": 1278,
        "total_mms": 132,
        "mms_mb": 48.6,
        "thread_count": 94,
        "unread_count": 7,
        "otp_clutter_count": 342,
        "shortcode_message_count": 418,
        "automated_thread_count": 29,
        "android_write_note": "Android restricts SMS deletion to your default Messaging app (ROLE_SMS). SuperPhreak gives you instant local search, 2FA/OTP clutter triage, and portable HTML/JSON/CSV/Markdown archive export without touching your inbox.",
        "top_threads": [
            {"thread_id": "101", "address_masked": "Short Code 729725", "is_shortcode": True, "message_count": 114, "unread_count": 0, "otp_count": 108, "latest_ms": 1798150000000, "latest_iso": "2026-12-24 18:42"},
            {"thread_id": "102", "address_masked": "***-***-0194", "is_shortcode": False, "message_count": 96, "unread_count": 2, "otp_count": 0, "latest_ms": 1798160000000, "latest_iso": "2026-12-25 10:15"},
            {"thread_id": "103", "address_masked": "Short Code 22000", "is_shortcode": True, "message_count": 82, "unread_count": 0, "otp_count": 79, "latest_ms": 1798120000000, "latest_iso": "2026-12-23 09:05"},
            {"thread_id": "104", "address_masked": "***-***-4482", "is_shortcode": False, "message_count": 64, "unread_count": 1, "otp_count": 0, "latest_ms": 1798140000000, "latest_iso": "2026-12-24 14:20"},
            {"thread_id": "105", "address_masked": "Short Code 89361", "is_shortcode": True, "message_count": 51, "unread_count": 4, "otp_count": 44, "latest_ms": 1798110000000, "latest_iso": "2026-12-22 16:30"},
        ],
        "automated_threads": [
            {"thread_id": "101", "address_masked": "Short Code 729725", "is_shortcode": True, "message_count": 114, "unread_count": 0, "otp_count": 108, "latest_ms": 1798150000000, "latest_iso": "2026-12-24 18:42"},
            {"thread_id": "103", "address_masked": "Short Code 22000", "is_shortcode": True, "message_count": 82, "unread_count": 0, "otp_count": 79, "latest_ms": 1798120000000, "latest_iso": "2026-12-23 09:05"},
            {"thread_id": "105", "address_masked": "Short Code 89361", "is_shortcode": True, "message_count": 51, "unread_count": 4, "otp_count": 44, "latest_ms": 1798110000000, "latest_iso": "2026-12-22 16:30"},
        ],
    }
    return build_android_signal_graph(
        serial="SAMPLE-S21-DEMO",
        audit=sample_audit,
        debloat_dry=sample_debloat,
        clean_scan=sample_clean,
        battery_audit={"user_doze_whitelist_count": 6},
        dormant=sample_dormant,
        supply_chain={"installer_summary": {"google_play": 121, "fdroid_foss": 19, "galaxy_store": 11}},
        trackers=sample_trackers,
        permissions=sample_permissions,
        core_vault=sample_core_vault,
        media_audit=sample_media,
        sms_audit=sample_texts,
        tx_count=tx_count,
        latest_tx_id=latest_tx_id,
        severed_targets=severed_targets,
        caged_targets=caged_targets,
        mode="sample",
        banner_note="SAMPLE CAPTURE (ANONYMIZED GALAXY S21) — Plug in your phone or drop an APK / JPEG photo / iOS Privacy Report onto the canvas for live data.",
    )
