"""Real upstream tool installer, FOSS Android kit bootstrapper, and direct REA/MVT/scrcpy runners."""

from __future__ import annotations

import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from superphreak import __version__

from superphreak.domain.errors import ErrorCategory, SuperPhreakError
from superphreak.domain.evidence import (
    ClaimBasis,
    CoverageStatus,
    EvidenceRecord,
    compute_sha256_bytes,
    make_evidence,
)
from superphreak.ledger.store import EvidenceLedger
from superphreak.providers.adb_provider import AdbProvider, validate_android_serial
from superphreak.providers.ios_provider import IosProvider, validate_ios_udid
from superphreak.providers.process import CommandRunner, run_fixed_command

# Official verified upstream tool specifications (installed strictly on explicit user command).
HOST_TOOL_SPECS: dict[str, dict[str, Any]] = {
    "adb": {
        "name": "Android Platform Tools (adb)",
        "kind": "zip_download",
        "urls": {
            "windows": "https://dl.google.com/android/repository/platform-tools-latest-windows.zip",
            "darwin": "https://dl.google.com/android/repository/platform-tools-latest-darwin.zip",
            "linux": "https://dl.google.com/android/repository/platform-tools-latest-linux.zip",
        },
        "binary_rel": {
            "windows": "platform-tools/adb.exe",
            "darwin": "platform-tools/adb",
            "linux": "platform-tools/adb",
        },
        "upstream": "https://developer.android.com/tools/releases/platform-tools",
    },
    "scrcpy": {
        "name": "scrcpy (Android live screen mirror & control)",
        "kind": "github_release_archive",
        "repo": "Genymobile/scrcpy",
        "asset_patterns": {
            "windows": "scrcpy-win64-",
            "darwin": "scrcpy-macos-",
            "linux": "scrcpy-linux-x86_64-",
        },
        "asset_suffixes": {
            "windows": ".zip",
            "darwin": ".tar.gz",
            "linux": ".tar.gz",
        },
        "upstream": "https://github.com/Genymobile/scrcpy",
    },
    "pymobiledevice3": {
        "name": "pymobiledevice3 (non-jailbreak iOS USB/profile/pcap/backup/SpringBoard bridge)",
        "kind": "python_package",
        "package": "pymobiledevice3",
        "upstream": "https://github.com/doronz88/pymobiledevice3",
    },
    "mvt": {
        "name": "Amnesty MVT (Mobile Verification Toolkit — Android & iOS spyware IOC scanner)",
        "kind": "python_package",
        "package": "mvt",
        "upstream": "https://github.com/mvt-project/mvt",
    },
    "rea": {
        "name": "REA (Reverse Engineer Anything — deep APK/JADX/binary analyzer)",
        "kind": "npm_package",
        "package": "rea-agents",
        "upstream": "https://github.com/morluto/rea",
    },
}

# Verified open-source on-device Android sovereignty kit (official GitHub releases).
ANDROID_FOSS_KIT: dict[str, dict[str, Any]] = {
    "shizuku": {
        "name": "Shizuku",
        "package_id": "moe.shizuku.privileged.api",
        "repo": "RikkaApps/Shizuku",
        "asset_suffix": ".apk",
        "role": "On-device non-root ADB binder bridge (powers Canta, App Manager, SD Maid SE, Hail untethered).",
    },
    "canta": {
        "name": "Canta",
        "package_id": "org.samo_lego.canta",
        "repo": "samolego/Canta",
        "asset_suffix": ".apk",
        "role": "On-device reversible UAD-NG system bloatware remover via Shizuku.",
    },
    "sdmaid-se": {
        "name": "SD Maid SE",
        "package_id": "eu.darken.sdmse",
        "repo": "d4rken-org/sdmaid-se",
        "asset_suffix": ".apk",
        "role": "Honest CorpseFinder, AppCleaner, SystemCleaner, and Deduplicator via Shizuku.",
    },
    "rethinkdns": {
        "name": "RethinkDNS",
        "package_id": "com.celzero.bravedns",
        "repo": "celzero/rethink-app",
        "asset_suffix": ".apk",
        "role": "Zero-root local VPN firewall, per-app connection blocker, and encrypted DoH/DoT DNS.",
    },
    "appmanager": {
        "name": "App Manager",
        "package_id": "io.github.muntashirakon.AppManager",
        "repo": "MuntashirAkon/AppManager",
        "asset_suffix": ".apk",
        "role": "Component-level tracker/receiver inspector, AppOps manager, and package auditor.",
    },
    "obtainium": {
        "name": "Obtainium",
        "package_id": "dev.imranr.obtainium",
        "repo": "ImranR98/Obtainium",
        "asset_suffix": ".apk",
        "role": "Auto-updates FOSS apps directly from GitHub/GitLab/F-Droid releases without Play Store.",
    },
    "hail": {
        "name": "Hail",
        "package_id": "com.aistra.hail",
        "repo": "aistra0528/Hail",
        "asset_suffix": ".apk",
        "role": "One-tap app freezer/unfreezer for spyware-heavy loyalty, airline, and shopping apps via Shizuku.",
    },
    "olauncher": {
        "name": "Olauncher",
        "package_id": "app.olauncher",
        "repo": "tanujnotes/Olauncher",
        "asset_suffix": ".apk",
        "role": "Minimalist calm-phone Android launcher.",
    },
}

# Curated zero-tracker open-source replacements for common spyware-heavy consumer Android apps.
CLEAN_FOSS_SWAPS: dict[str, dict[str, Any]] = {
    "material-files": {
        "swap_id": "material-files",
        "name": "Material Files",
        "package_id": "me.zhanghai.android.files",
        "repo": "zhanghai/MaterialFiles",
        "category": "File Manager",
        "pitch": "Fast, open-source Material file manager with 0 trackers, 0 ads, and built-in SMB/SFTP.",
        "replaces_packages": (
            "com.ace.ex.file.manager",
            "com.alphainventor.filemanager",
            "com.estrongs.android.pop",
            "com.mi.android.globalFileexplorer",
            "com.cxinventor.file.explorer",
            "com.rhmsoft.fm",
        ),
        "replaces_keywords": ("filemanager", "file.manager", "file_manager", "fileexplorer"),
    },
    "libretorrent": {
        "swap_id": "libretorrent",
        "name": "LibreTorrent",
        "package_id": "org.proninyaroslav.libretorrent",
        "repo": "proninyaroslav/libretorrent",
        "category": "Torrent Client",
        "pitch": "Full-featured GPL torrent client with 0 ad SDKs, 0 telemetry, and zero nag screens.",
        "replaces_packages": (
            "com.bittorrent.client",
            "com.utorrent.client",
            "com.bittorrent.client.pro",
            "com.utorrent.client.pro",
        ),
        "replaces_keywords": ("bittorrent", "utorrent", "torrent"),
    },
    "koreader": {
        "swap_id": "koreader",
        "name": "KOReader",
        "package_id": "org.koreader.launcher",
        "repo": "koreader/koreader",
        "category": "E-Book Reader",
        "pitch": "Offline-first open-source EPUB/PDF reader with 0 tracking SDKs and full local library ownership.",
        "replaces_packages": (
            "com.amazon.kindle",
            "com.bn.nook",
            "com.flyersoft.moonreader",
        ),
        "replaces_keywords": ("kindle", "ebook", "ereader"),
    },
    "fossify-gallery": {
        "swap_id": "fossify-gallery",
        "name": "Fossify Gallery",
        "package_id": "org.fossify.gallery",
        "repo": "FossifyOrg/Gallery",
        "category": "Photo Gallery",
        "pitch": "Private, offline photo & video gallery with 0 trackers and no cloud upsells.",
        "replaces_packages": (
            "com.simplemobiletools.gallery.pro",
            "com.alensw.PicFolder",
        ),
        "replaces_keywords": ("gallery", "photoviewer"),
    },
    "organic-maps": {
        "swap_id": "organic-maps",
        "name": "Organic Maps",
        "package_id": "app.organicmaps",
        "repo": "organicmaps/organicmaps",
        "category": "Offline Maps & GPS",
        "pitch": "Offline OpenStreetMap turn-by-turn navigation with 0 trackers and 0 location profiling.",
        "replaces_packages": (
            "com.waze",
            "com.mapquest.android.ace",
        ),
        "replaces_keywords": ("waze", "mapquest"),
    },
    "cromite": {
        "swap_id": "cromite",
        "name": "Cromite Browser",
        "package_id": "org.cromite.cromite",
        "repo": "uazo/cromite",
        "category": "Private Browser",
        "pitch": "Hardened Chromium browser with built-in ad-blocking and anti-fingerprinting.",
        "replaces_packages": (
            "com.opera.browser",
            "com.opera.mini.native",
            "com.UCMobile.intl",
            "com.mi.globalbrowser",
            "com.yandex.browser",
        ),
        "replaces_keywords": ("opera.browser", "ucmobile", "globalbrowser"),
    },
    "rethinkdns": {
        "swap_id": "rethinkdns",
        "name": "RethinkDNS",
        "package_id": "com.celzero.bravedns",
        "repo": "celzero/rethink-app",
        "category": "Zero-Root Firewall",
        "pitch": "Local on-device per-app firewall + encrypted DNS blocker with 0 root required.",
        "replaces_packages": (),
        "replaces_keywords": (),
    },
}

_FOSS_SWAP_OWN_PACKAGES: frozenset[str] = frozenset(
    {spec["package_id"] for spec in CLEAN_FOSS_SWAPS.values()}
    | {spec["package_id"] for spec in ANDROID_FOSS_KIT.values()}
)


def match_clean_swap(package_id: str, friendly_name: str = "") -> dict[str, Any] | None:
    """Return a curated zero-tracker FOSS replacement recommendation for a spying Android app, if applicable."""
    pkg = str(package_id or "").strip()
    if not pkg or pkg in _FOSS_SWAP_OWN_PACKAGES:
        return None
    low_pkg = pkg.lower()
    low_name = str(friendly_name or "").lower()
    for spec in CLEAN_FOSS_SWAPS.values():
        if pkg in spec["replaces_packages"]:
            return {
                "swap_id": spec["swap_id"],
                "name": spec["name"],
                "package_id": spec["package_id"],
                "repo": spec["repo"],
                "category": spec["category"],
                "pitch": spec["pitch"],
            }
    for spec in CLEAN_FOSS_SWAPS.values():
        for kw in spec["replaces_keywords"]:
            if kw in low_pkg or (low_name and kw.replace(".", " ") in low_name):
                return {
                    "swap_id": spec["swap_id"],
                    "name": spec["name"],
                    "package_id": spec["package_id"],
                    "repo": spec["repo"],
                    "category": spec["category"],
                    "pitch": spec["pitch"],
                }
    return None


_SAFE_SEG_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}\Z")


def _safe_filename_segment(raw: Any, op: str) -> str:
    """Validate a single remote filename/tag segment so upstream API metadata cannot traverse paths."""
    s = str(raw or "").strip()
    if not s or ".." in s or not _SAFE_SEG_RE.match(s):
        raise SuperPhreakError(
            category=ErrorCategory.PATH_SAFETY_VIOLATION,
            operation=op,
            message=f"Unsafe remote artifact name or tag '{s!r}'.",
        )
    return s


def _safe_extract_zip(zip_path: Path, dest_dir: Path) -> list[str]:
    """Extract a ZIP archive while strictly preventing zip-slip path traversal."""
    root = dest_dir.resolve()
    root.mkdir(parents=True, exist_ok=True)
    extracted: list[str] = []
    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            for member in zf.infolist():
                if member.is_dir():
                    continue
                target = (root / member.filename).resolve()
                if not target.is_relative_to(root):
                    raise SuperPhreakError(
                        category=ErrorCategory.PATH_SAFETY_VIOLATION,
                        operation="tools.extract_zip",
                        message=f"Refusing zip-slip archive member '{member.filename}'.",
                    )
                target.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(member, "r") as src, target.open("wb") as dst:
                    shutil.copyfileobj(src, dst)
                extracted.append(str(target))
    except (zipfile.BadZipFile, OSError) as exc:
        raise SuperPhreakError(
            category=ErrorCategory.UNREADABLE_OUTPUT,
            operation="tools.extract_zip",
            message=f"Could not extract ZIP archive '{zip_path.name}': {exc}",
        ) from exc
    return extracted


def _safe_extract_targz(tar_path: Path, dest_dir: Path) -> list[str]:
    """Extract a .tar.gz archive safely, refusing path traversal, symlinks, hardlinks, and special nodes."""
    root = dest_dir.resolve()
    root.mkdir(parents=True, exist_ok=True)
    extracted: list[str] = []
    try:
        with tarfile.open(tar_path, "r:gz") as tf:
            for member in tf.getmembers():
                if member.isdir():
                    continue
                if member.issym() or member.islnk() or member.isdev() or not member.isfile():
                    raise SuperPhreakError(
                        category=ErrorCategory.PATH_SAFETY_VIOLATION,
                        operation="tools.extract_targz",
                        message=f"Refusing non-regular archive member '{member.name}'.",
                    )
                target = (root / member.name).resolve()
                if not target.is_relative_to(root):
                    raise SuperPhreakError(
                        category=ErrorCategory.PATH_SAFETY_VIOLATION,
                        operation="tools.extract_targz",
                        message=f"Refusing tar-slip archive member '{member.name}'.",
                    )
                target.parent.mkdir(parents=True, exist_ok=True)
                src = tf.extractfile(member)
                if src is None:
                    continue
                with src, target.open("wb") as dst:
                    shutil.copyfileobj(src, dst)
                extracted.append(str(target))
    except (tarfile.TarError, EOFError, OSError) as exc:
        raise SuperPhreakError(
            category=ErrorCategory.UNREADABLE_OUTPUT,
            operation="tools.extract_targz",
            message=f"Could not extract .tar.gz archive '{tar_path.name}': {exc}",
        ) from exc
    return extracted


def _http_get_bytes(url: str, *, timeout_s: int = 45, max_bytes: int = 120 * 1024 * 1024) -> bytes:
    if not url.startswith("https://"):
        raise SuperPhreakError(
            category=ErrorCategory.INVALID_REQUEST,
            operation="tools.download",
            message=f"Refusing non-HTTPS tool download URL: {url}",
        )
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": f"SuperPhreak/{__version__} (local-user-invoked-tool-manager)",
            "Accept": "application/vnd.github+json, application/octet-stream, */*",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            data = resp.read(max_bytes + 1)
    except Exception as exc:
        raise SuperPhreakError(
            category=ErrorCategory.EXTERNAL_FEED_ERROR,
            operation="tools.download",
            message=f"Download failed for {url}: {exc}",
            retryable=True,
        ) from exc
    if len(data) > max_bytes:
        raise SuperPhreakError(
            category=ErrorCategory.RESOURCE_CONSTRAINT,
            operation="tools.download",
            message=f"Downloaded artifact from {url} exceeded {max_bytes} byte safety cap.",
        )
    return data


def _resolve_github_release_asset(
    repo: str,
    *,
    name_contains: str | None = None,
    suffix: str = ".apk",
    fetcher: Any = _http_get_bytes,
) -> dict[str, Any]:
    api_url = f"https://api.github.com/repos/{repo}/releases/latest"
    raw = fetcher(api_url, timeout_s=20)
    try:
        release = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SuperPhreakError(
            category=ErrorCategory.EXTERNAL_FEED_ERROR,
            operation="tools.github_release",
            message=f"Malformed GitHub release JSON from {repo}: {exc}",
        ) from exc
    if not isinstance(release, dict):
        raise SuperPhreakError(
            category=ErrorCategory.EXTERNAL_FEED_ERROR,
            operation="tools.github_release",
            message=f"Unexpected GitHub release payload type from {repo}.",
        )
    assets = release.get("assets") or []
    if not isinstance(assets, list):
        assets = []
    chosen = None
    for asset in assets:
        if not isinstance(asset, dict):
            continue
        aname = str(asset.get("name") or "")
        low = aname.lower()
        if not low.endswith(suffix.lower()):
            continue
        if name_contains and name_contains.lower() not in low:
            continue
        # Prefer universal/arm64 release APKs over debug/x86 variants when multiple exist.
        if suffix == ".apk" and any(bad in low for bad in ("debug", "x86_64", "armeabi-v7a")):
            if chosen is None:
                chosen = asset
            continue
        chosen = asset
        break
    if not chosen or not isinstance(chosen.get("browser_download_url"), str):
        raise SuperPhreakError(
            category=ErrorCategory.EXTERNAL_FEED_ERROR,
            operation="tools.github_release",
            message=f"No matching '{suffix}' release asset found on github.com/{repo}.",
        )
    return {
        "repo": repo,
        "tag": _safe_filename_segment(release.get("tag_name") or "latest", "tools.github_release"),
        "asset_name": _safe_filename_segment(chosen.get("name"), "tools.github_release"),
        "download_url": chosen.get("browser_download_url"),
        "size": chosen.get("size"),
        "digest": chosen.get("digest"),
    }


class ToolsManager:
    """Manages local installation, verification, and direct execution of upstream mobile sovereignty engines."""

    def __init__(
        self,
        *,
        ledger: EvidenceLedger | None = None,
        runner: CommandRunner = run_fixed_command,
        fetcher: Any = _http_get_bytes,
    ) -> None:
        self.ledger = ledger or EvidenceLedger()
        self.bin_dir = self.ledger.state_dir / "bin"
        self.apks_dir = self.ledger.state_dir / "apks"
        self.runner = runner
        self.fetcher = fetcher

    def resolve_managed_binary(self, name: str) -> str | None:
        """Check `~/.superphreak/bin/` first, then PATH."""
        exe_names = [f"{name}.exe", name] if sys.platform == "win32" else [name]
        if self.bin_dir.exists():
            for cand in self.bin_dir.rglob("*"):
                if cand.is_file() and cand.name.lower() in {e.lower() for e in exe_names}:
                    return str(cand)
        return shutil.which(name)

    def tools_status(self) -> EvidenceRecord:
        """Inventory every host sovereignty engine and cached Android FOSS kit APK."""
        host_status: dict[str, Any] = {}
        for key, spec in HOST_TOOL_SPECS.items():
            if key == "mvt":
                found_a = self.resolve_managed_binary("mvt-android")
                found_i = self.resolve_managed_binary("mvt-ios")
                host_status[key] = {
                    "name": spec["name"],
                    "available": bool(found_a or found_i),
                    "path": found_a or found_i,
                    "mvt_android_path": found_a,
                    "mvt_ios_path": found_i,
                    "upstream": spec["upstream"],
                }
                continue
            found = self.resolve_managed_binary(key)
            host_status[key] = {
                "name": spec["name"],
                "available": bool(found),
                "path": found,
                "upstream": spec["upstream"],
            }
        cached_apks: list[dict[str, Any]] = []
        if self.apks_dir.exists():
            for p in sorted(self.apks_dir.glob("*.apk")):
                cached_apks.append({"filename": p.name, "path": str(p), "size_bytes": p.stat().st_size})
        rec = make_evidence(
            operation="tools_status",
            subject={"kind": "tools_estate", "bin_dir": str(self.bin_dir)},
            normalized_result={
                "bin_dir": str(self.bin_dir),
                "apks_dir": str(self.apks_dir),
                "host_tools": host_status,
                "ssh_and_usb_bridges": {
                    "ssh": {"available": bool(self.resolve_managed_binary("ssh")), "path": self.resolve_managed_binary("ssh")},
                    "iproxy": {"available": bool(self.resolve_managed_binary("iproxy")), "path": self.resolve_managed_binary("iproxy")},
                },
                "foss_kit_catalog": {
                    k: {"name": v["name"], "package_id": v["package_id"], "repo": v["repo"], "role": v["role"]}
                    for k, v in ANDROID_FOSS_KIT.items()
                },
                "cached_apks": cached_apks,
            },
            provider="superphreak-tools",
            claim_basis=ClaimBasis.OBSERVED,
            coverage=CoverageStatus.COMPLETE,
            mutates_target=False,
        )
        self.ledger.save_evidence(rec)
        return rec

    def install_host_tool(self, tool_key: str) -> EvidenceRecord:
        """Explicitly install an upstream host tool into ~/.superphreak/bin (or isolated uv/pip/npm)."""
        spec = HOST_TOOL_SPECS.get(tool_key)
        if not spec:
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="tools.install",
                message=f"Unknown host tool '{tool_key}'. Choose from: {', '.join(sorted(HOST_TOOL_SPECS))}",
            )
        sys_key = platform.system().lower()
        if sys_key.startswith("win"):
            sys_key = "windows"
        elif sys_key == "darwin":
            sys_key = "darwin"
        else:
            sys_key = "linux"

        kind = spec["kind"]
        result: dict[str, Any] = {"tool": tool_key, "name": spec["name"], "kind": kind}

        if kind == "zip_download":
            url = spec["urls"][sys_key]
            raw = self.fetcher(url)
            sha = compute_sha256_bytes(raw)
            dest_root = self.bin_dir / tool_key
            dest_root.mkdir(parents=True, exist_ok=True)
            zpath = dest_root / f"{tool_key}.zip"
            zpath.write_bytes(raw)
            try:
                extracted = _safe_extract_zip(zpath, dest_root)
            finally:
                zpath.unlink(missing_ok=True)
            bin_path = dest_root / spec["binary_rel"][sys_key]
            if sys_key != "windows" and bin_path.exists():
                bin_path.chmod(0o755)
            result.update(
                {
                    "download_url": url,
                    "archive_sha256": sha,
                    "extracted_count": len(extracted),
                    "binary_path": str(bin_path),
                    "installed": bin_path.exists(),
                }
            )
        elif kind == "github_release_archive":
            suffix = spec["asset_suffixes"][sys_key]
            pattern = spec["asset_patterns"][sys_key]
            if tool_key == "scrcpy" and sys_key == "darwin":
                mach = platform.machine().lower()
                pattern = "scrcpy-macos-aarch64-" if mach in {"arm64", "aarch64"} else "scrcpy-macos-x86_64-"
            rel = _resolve_github_release_asset(
                spec["repo"], name_contains=pattern, suffix=suffix, fetcher=self.fetcher
            )
            raw = self.fetcher(rel["download_url"])
            sha = compute_sha256_bytes(raw)
            dest_root = (self.bin_dir / tool_key).resolve()
            dest_root.mkdir(parents=True, exist_ok=True)
            apath = (dest_root / _safe_filename_segment(rel["asset_name"], "tools.install")).resolve()
            if not apath.is_relative_to(dest_root):
                raise SuperPhreakError(
                    category=ErrorCategory.PATH_SAFETY_VIOLATION,
                    operation="tools.install",
                    message=f"Unsafe archive destination '{apath}'.",
                )
            apath.write_bytes(raw)
            try:
                extracted = (
                    _safe_extract_targz(apath, dest_root)
                    if suffix == ".tar.gz"
                    else _safe_extract_zip(apath, dest_root)
                )
            finally:
                apath.unlink(missing_ok=True)
            if sys_key != "windows":
                for fp in extracted:
                    p = Path(fp)
                    if p.name in {tool_key, "adb"} and p.exists():
                        p.chmod(0o755)
            result.update(
                {
                    "release_tag": rel["tag"],
                    "asset_name": rel["asset_name"],
                    "archive_sha256": sha,
                    "extracted_count": len(extracted),
                    "install_dir": str(dest_root),
                    "installed": len(extracted) > 0,
                }
            )
        elif kind == "python_package":
            pkg = spec["package"]
            uv_bin = shutil.which("uv")
            if uv_bin:
                argv = [uv_bin, "tool", "install", pkg]
            else:
                argv = [sys.executable, "-m", "pip", "install", "--user", pkg]
            cmd_res = self.runner(argv, operation=f"tools.install.{tool_key}", timeout_s=240.0)
            if cmd_res.returncode != 0:
                raise SuperPhreakError(
                    category=ErrorCategory.MUTATION_FAILED,
                    operation=f"tools.install.{tool_key}",
                    message=f"Install failed ({cmd_res.returncode}): {cmd_res.stderr.strip() or cmd_res.stdout.strip()}",
                )
            result.update({"installer_argv": argv, "installed": True, "stdout_tail": cmd_res.stdout[-500:]})
        elif kind == "npm_package":
            npm_bin = shutil.which("npm")
            if not npm_bin:
                raise SuperPhreakError(
                    category=ErrorCategory.CAPABILITY_UNAVAILABLE,
                    operation=f"tools.install.{tool_key}",
                    message="`npm` is required to install `rea-agents`.",
                    remediation="Install Node.js/npm or run `npx -y rea-agents@latest setup` directly.",
                )
            argv = [npm_bin, "install", "--global", spec["package"]]
            cmd_res = self.runner(argv, operation=f"tools.install.{tool_key}", timeout_s=240.0)
            if cmd_res.returncode != 0:
                raise SuperPhreakError(
                    category=ErrorCategory.MUTATION_FAILED,
                    operation=f"tools.install.{tool_key}",
                    message=f"npm install failed ({cmd_res.returncode}): {cmd_res.stderr.strip() or cmd_res.stdout.strip()}",
                )
            result.update({"installer_argv": argv, "installed": True})

        rec = make_evidence(
            operation="install_host_tool",
            subject={"kind": "host_tool", "tool": tool_key},
            normalized_result=result,
            provider="superphreak-tools",
            claim_basis=ClaimBasis.OBSERVED,
            coverage=CoverageStatus.COMPLETE,
            mutates_target=True,
        )
        self.ledger.save_evidence(rec)
        return rec

    def build_obtainium_import(self, apps: list[str] | None = None, *, output_path: Path | None = None) -> EvidenceRecord:
        """Generate a valid Obtainium JSON config tracking official GitHub releases of the Android FOSS sovereignty kit."""
        chosen = apps or list(ANDROID_FOSS_KIT.keys())
        entries: list[dict[str, Any]] = []
        for key in chosen:
            spec = ANDROID_FOSS_KIT.get(key)
            if not spec:
                raise SuperPhreakError(
                    category=ErrorCategory.INVALID_REQUEST,
                    operation="tools.obtainium_export",
                    message=f"Unknown FOSS kit app '{key}'. Valid: {', '.join(sorted(ANDROID_FOSS_KIT))}",
                )
            entries.append(
                {
                    "id": spec["package_id"],
                    "url": f"https://github.com/{spec['repo']}",
                    "author": spec["repo"].split("/")[0],
                    "name": spec["name"],
                    "preferredApkIndex": 0,
                    "additionalSettings": json.dumps({"includePrereleases": False, "verifyLatestTag": True}),
                }
            )
        payload = {"apps": entries}
        out_str = None
        if output_path:
            output_path.parent.mkdir(parents=True, exist_ok=True)
            output_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
            out_str = str(output_path)

        rec = make_evidence(
            operation="export_obtainium_config",
            subject={"kind": "obtainium_config", "count": len(entries)},
            normalized_result={"app_count": len(entries), "output_path": out_str, "config": payload},
            provider="superphreak-tools",
            claim_basis=ClaimBasis.DERIVED,
            coverage=CoverageStatus.COMPLETE,
            mutates_target=False,
        )
        self.ledger.save_evidence(rec)
        return rec

    def bootstrap_android_foss_kit(
        self,
        serial: str,
        *,
        apps: list[str] | None = None,
        start_shizuku: bool = True,
        adb: AdbProvider | None = None,
    ) -> EvidenceRecord:
        """Download official GitHub release APKs, SHA-256 hash them, install via ADB, and start Shizuku over USB."""
        clean_serial = validate_android_serial(serial, "tools.bootstrap_foss_kit")
        adb_prov = adb or AdbProvider(adb_path=self.resolve_managed_binary("adb"))
        binary, _ = adb_prov.resolve()
        chosen = apps or ["shizuku", "canta", "sdmaid-se", "rethinkdns", "obtainium"]
        invalid_keys = [k for k in chosen if k not in ANDROID_FOSS_KIT]
        if invalid_keys:
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="tools.bootstrap_foss_kit",
                message=f"Unknown FOSS kit app(s) {invalid_keys}. Valid: {', '.join(sorted(ANDROID_FOSS_KIT))}",
            )
        self.apks_dir.mkdir(parents=True, exist_ok=True)

        installed_results: list[dict[str, Any]] = []
        failures = 0
        for key in chosen:
            spec = ANDROID_FOSS_KIT[key]
            try:
                rel = _resolve_github_release_asset(spec["repo"], suffix=".apk", fetcher=self.fetcher)
                raw = self.fetcher(rel["download_url"])
                sha = compute_sha256_bytes(raw)
                safe_tag = _safe_filename_segment(rel["tag"], "tools.bootstrap_foss_kit")
                apks_root = self.apks_dir.resolve()
                apk_file = (apks_root / f"{key}-{safe_tag}.apk").resolve()
                if not apk_file.is_relative_to(apks_root):
                    raise SuperPhreakError(
                        category=ErrorCategory.PATH_SAFETY_VIOLATION,
                        operation="tools.bootstrap_foss_kit",
                        message=f"Unsafe APK cache destination '{apk_file}'.",
                    )
                apk_file.write_bytes(raw)
                res = self.runner(
                    [binary, "-s", clean_serial, "install", "-r", str(apk_file)],
                    operation=f"tools.install_apk.{key}",
                    timeout_s=120.0,
                )
                ok = res.returncode == 0 and "success" in res.stdout.lower()
                if not ok:
                    failures += 1
                installed_results.append(
                    {
                        "key": key,
                        "name": spec["name"],
                        "package_id": spec["package_id"],
                        "tag": rel["tag"],
                        "sha256": sha,
                        "apk_path": str(apk_file),
                        "installed": ok,
                        "output": (res.stdout or res.stderr).strip(),
                    }
                )
            except SuperPhreakError as exc:
                failures += 1
                installed_results.append({"key": key, "name": spec["name"], "installed": False, "error": exc.message})

        shizuku_started = None
        if start_shizuku and "shizuku" in chosen:
            sres = self.runner(
                [binary, "-s", clean_serial, "shell", "sh", "/sdcard/Android/data/moe.shizuku.privileged.api/start.sh"],
                operation="tools.start_shizuku",
                timeout_s=20.0,
            )
            started_ok = sres.returncode == 0 and ("started" in sres.stdout.lower() or "info:" in sres.stdout.lower())
            shizuku_started = {
                "attempted": True,
                "returncode": sres.returncode,
                "started": started_ok,
                "output": (sres.stdout or sres.stderr).strip(),
                "note": (
                    None
                    if started_ok
                    else "On Android 11+ with Shizuku v13+, open the Shizuku app once on-device (or pair via Wireless Debugging) if start.sh has not been materialized yet."
                ),
            }

        rec = make_evidence(
            operation="bootstrap_android_foss_kit",
            subject={"kind": "android_device", "serial": clean_serial},
            normalized_result={
                "serial": clean_serial,
                "requested_apps": chosen,
                "installed_count": sum(1 for r in installed_results if r.get("installed")),
                "failed_count": failures,
                "results": installed_results,
                "shizuku_bootstrap": shizuku_started,
            },
            provider="superphreak-tools",
            claim_basis=ClaimBasis.OBSERVED,
            coverage=CoverageStatus.COMPLETE if failures == 0 else CoverageStatus.PARTIAL,
            mutates_target=True,
        )
        self.ledger.save_evidence(rec)
        return rec

    def install_clean_swap(
        self,
        serial: str,
        swap_id: str,
        *,
        adb: AdbProvider | None = None,
    ) -> EvidenceRecord:
        """Download an official zero-tracker FOSS replacement APK from GitHub Releases, verify SHA-256, and install via ADB."""
        clean_serial = validate_android_serial(serial, "tools.install_clean_swap")
        spec = CLEAN_FOSS_SWAPS.get(str(swap_id or "").strip().lower())
        if not spec:
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="tools.install_clean_swap",
                message=f"Unknown clean FOSS swap '{swap_id}'. Valid: {', '.join(sorted(CLEAN_FOSS_SWAPS))}",
            )
        adb_prov = adb or AdbProvider(adb_path=self.resolve_managed_binary("adb"))
        self.apks_dir.mkdir(parents=True, exist_ok=True)
        rel = _resolve_github_release_asset(spec["repo"], suffix=".apk", fetcher=self.fetcher)
        raw = self.fetcher(rel["download_url"])
        sha = compute_sha256_bytes(raw)
        safe_tag = _safe_filename_segment(rel["tag"], "tools.install_clean_swap")
        apks_root = self.apks_dir.resolve()
        apk_file = (apks_root / f"{spec['swap_id']}-{safe_tag}.apk").resolve()
        if not apk_file.is_relative_to(apks_root):
            raise SuperPhreakError(
                category=ErrorCategory.PATH_SAFETY_VIOLATION,
                operation="tools.install_clean_swap",
                message=f"Unsafe APK cache destination '{apk_file}'.",
            )
        apk_file.write_bytes(raw)
        install_res = adb_prov.install_apk(clean_serial, apk_file)
        rec = make_evidence(
            operation="install_clean_foss_swap",
            subject={"kind": "android_device", "serial": clean_serial, "swap_id": spec["swap_id"]},
            normalized_result={
                "serial": clean_serial,
                "swap_id": spec["swap_id"],
                "name": spec["name"],
                "package_id": spec["package_id"],
                "repo": spec["repo"],
                "tag": rel["tag"],
                "sha256": sha,
                "apk_path": str(apk_file),
                "installed": bool(install_res.get("verified")),
                "output": install_res.get("output", ""),
            },
            provider="superphreak-tools",
            claim_basis=ClaimBasis.OBSERVED,
            coverage=CoverageStatus.COMPLETE if install_res.get("verified") else CoverageStatus.PARTIAL,
            mutates_target=True,
        )
        self.ledger.save_evidence(rec)
        return rec

    # ---------------- DIRECT UPSTREAM ENGINE EXECUTION (MVT, REA, SCRCPY) ----------------

    def run_mvt_scan(
        self,
        *,
        os_kind: str,
        target_path: Path | None = None,
        serial: str | None = None,
        output_dir: Path | None = None,
    ) -> EvidenceRecord:
        """Directly invoke Amnesty MVT (`mvt-android check-adb` or `mvt-ios check-backup`) and ingest findings."""
        if os_kind not in {"android", "ios"}:
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="tools.run_mvt",
                message="os_kind must be 'android' or 'ios'.",
            )
        if output_dir is not None and output_dir.exists() and not output_dir.is_dir():
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="tools.run_mvt",
                message=f"output_dir exists and is not a directory: '{output_dir}'.",
            )
        if os_kind == "android":
            mvt_bin = self.resolve_managed_binary("mvt-android")
            if not mvt_bin:
                raise SuperPhreakError(
                    category=ErrorCategory.CAPABILITY_UNAVAILABLE,
                    operation="tools.run_mvt",
                    message="`mvt-android` is not installed.",
                    remediation="Run `superphreak tools install mvt` (or `pip install mvt`) to install Amnesty MVT.",
                )
            validated_serial = validate_android_serial(serial, "tools.run_mvt") if serial else None
        else:
            mvt_bin = self.resolve_managed_binary("mvt-ios")
            if not mvt_bin:
                raise SuperPhreakError(
                    category=ErrorCategory.CAPABILITY_UNAVAILABLE,
                    operation="tools.run_mvt",
                    message="`mvt-ios` is not installed.",
                    remediation="Run `superphreak tools install mvt` (or `pip install mvt`) to install Amnesty MVT.",
                )
            if not target_path or not target_path.exists() or not target_path.is_dir():
                raise SuperPhreakError(
                    category=ErrorCategory.INVALID_REQUEST,
                    operation="tools.run_mvt",
                    message="iOS MVT scan requires an existing local backup directory (`--backup-dir`).",
                )
            validated_serial = None

        out_dir = (output_dir or (self.ledger.state_dir / "mvt" / datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"))).resolve()
        try:
            out_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="tools.run_mvt",
                message=f"Could not create MVT output directory '{out_dir}': {exc}",
            ) from exc

        if os_kind == "android":
            argv = [mvt_bin, "check-adb", "--output", str(out_dir)]
            if validated_serial:
                argv.extend(["--serial", validated_serial])
        else:
            argv = [mvt_bin, "check-backup", "--output", str(out_dir), str(target_path)]

        res = self.runner(argv, operation="tools.run_mvt", timeout_s=300.0)
        # Collect any generated JSON result files & detected IOC markers.
        json_files = sorted(str(p) for p in out_dir.glob("*.json"))
        detected_files = sorted(str(p) for p in out_dir.glob("*_detected.json"))
        ioc_hits: list[dict[str, Any]] = []
        for df in detected_files:
            try:
                parsed = json.loads(Path(df).read_text(encoding="utf-8"))
                ioc_hits.append({"module": Path(df).stem, "matches": parsed if isinstance(parsed, list) else [parsed]})
            except Exception:
                pass

        rec = make_evidence(
            operation="run_mvt_scan",
            subject={"kind": f"{os_kind}_mvt_scan", "output_dir": str(out_dir)},
            normalized_result={
                "os": os_kind,
                "returncode": res.returncode,
                "output_dir": str(out_dir),
                "json_report_count": len(json_files),
                "ioc_alert_modules": len(ioc_hits),
                "ioc_hits": ioc_hits,
                "stdout_tail": res.stdout[-1200:],
                "stderr_tail": res.stderr[-800:],
            },
            provider="amnesty-mvt",
            claim_basis=ClaimBasis.OBSERVED,
            coverage=CoverageStatus.COMPLETE if res.returncode == 0 else CoverageStatus.PARTIAL,
            mutates_target=False,
        )
        self.ledger.save_evidence(rec)
        return rec

    def run_rea_apk_analysis(self, apk_path: Path) -> EvidenceRecord:
        """Directly execute REA (`rea inspect-apk-signature` + `rea inspect-android-package`) on a pulled APK."""
        if not apk_path.exists() or not apk_path.is_file():
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="tools.run_rea",
                message=f"APK file not found: {apk_path}",
            )
        rea_bin = self.resolve_managed_binary("rea")
        if not rea_bin:
            npx = shutil.which("npx")
            if not npx:
                raise SuperPhreakError(
                    category=ErrorCategory.CAPABILITY_UNAVAILABLE,
                    operation="tools.run_rea",
                    message="Neither `rea` nor `npx` was found on PATH.",
                    remediation="Install REA via `superphreak tools install rea` or `npm i -g rea-agents`.",
                )
            base_argv = [npx, "-y", "rea-agents@latest"]
        else:
            base_argv = [rea_bin]

        sig_res = self.runner(
            [*base_argv, "inspect-apk-signature", str(apk_path.resolve()), "--json"],
            operation="tools.run_rea.sig",
            timeout_s=90.0,
        )
        sig_parsed: Any = None
        if sig_res.returncode == 0:
            try:
                sig_parsed = json.loads(sig_res.stdout)
            except json.JSONDecodeError:
                sig_parsed = {"raw": sig_res.stdout[:2000]}

        pkg_res = self.runner(
            [*base_argv, "inspect-android-package", str(apk_path.resolve()), "--json"],
            operation="tools.run_rea.android",
            timeout_s=180.0,
        )
        pkg_parsed: Any = None
        if pkg_res.returncode == 0:
            try:
                pkg_parsed = json.loads(pkg_res.stdout)
            except json.JSONDecodeError:
                pkg_parsed = {"raw": pkg_res.stdout[:2000]}

        rec = make_evidence(
            operation="run_rea_apk_analysis",
            subject={"kind": "apk_file", "path": str(apk_path.resolve())},
            normalized_result={
                "apk_path": str(apk_path.resolve()),
                "signature_returncode": sig_res.returncode,
                "signature_evidence": sig_parsed,
                "android_package_returncode": pkg_res.returncode,
                "android_package_evidence": pkg_parsed,
                "android_package_stderr": pkg_res.stderr[-600:] if pkg_res.returncode != 0 else "",
            },
            provider="morluto-rea",
            claim_basis=ClaimBasis.OBSERVED,
            coverage=CoverageStatus.COMPLETE if (sig_res.returncode == 0 and pkg_res.returncode == 0) else CoverageStatus.PARTIAL,
            mutates_target=False,
        )
        self.ledger.save_evidence(rec)
        return rec

    def launch_scrcpy(self, serial: str, *, stay_awake: bool = True, turn_screen_off: bool = False) -> dict[str, Any]:
        """Launch detached live scrcpy mirror window for an attached Android phone."""
        clean_serial = validate_android_serial(serial, "tools.launch_scrcpy")
        scrcpy_bin = self.resolve_managed_binary("scrcpy")
        if not scrcpy_bin:
            raise SuperPhreakError(
                category=ErrorCategory.CAPABILITY_UNAVAILABLE,
                operation="tools.launch_scrcpy",
                message="`scrcpy` binary not found.",
                remediation="Install with `superphreak tools install scrcpy`.",
            )
        argv = [scrcpy_bin, "--serial", clean_serial]
        if stay_awake:
            argv.append("--stay-awake")
        if turn_screen_off:
            argv.append("--turn-screen-off")
        proc = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return {"launched": True, "pid": proc.pid, "serial": clean_serial, "argv": argv}

    def start_ios_ssh_tunnel(
        self,
        udid: str,
        *,
        local_port: int = 2222,
        remote_port: int = 22,
    ) -> dict[str, Any]:
        """Launch a local USB-to-SSH port forward for a jailbroken iPhone via pymobiledevice3 or iproxy."""
        clean_udid = validate_ios_udid(udid, "tools.ios_ssh_tunnel")
        if isinstance(local_port, bool) or isinstance(remote_port, bool):
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="tools.ios_ssh_tunnel",
                message="local_port and remote_port must be integers.",
            )
        try:
            lp = int(local_port)
            rp = int(remote_port)
        except (TypeError, ValueError) as exc:
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="tools.ios_ssh_tunnel",
                message=f"Invalid port values local_port={local_port!r}, remote_port={remote_port!r}.",
            ) from exc
        if not (1024 <= lp <= 65535) or not (1 <= rp <= 65535):
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="tools.ios_ssh_tunnel",
                message="local_port must be 1024..65535 and remote_port must be 1..65535.",
            )
        argv: list[str] | None = None
        bridge = None
        run_env = dict(os.environ)
        try:
            pm3_argv, _ = IosProvider().resolve()
            argv = [*pm3_argv, "usbmux", "forward", "--udid", clean_udid, str(lp), str(rp)]
            run_env["PYMOBILEDEVICE3_UDID"] = clean_udid
            bridge = "pymobiledevice3"
        except SuperPhreakError:
            iproxy = self.resolve_managed_binary("iproxy")
            if iproxy:
                argv = [iproxy, "-u", clean_udid, str(lp), str(rp)]
                bridge = "iproxy"
        if not argv:
            raise SuperPhreakError(
                category=ErrorCategory.CAPABILITY_UNAVAILABLE,
                operation="tools.ios_ssh_tunnel",
                message="Neither `pymobiledevice3` nor `iproxy` is installed for USB SSH forwarding.",
                remediation="Install `pymobiledevice3` via `superphreak tools install pymobiledevice3` or install `libimobiledevice` (`iproxy`).",
            )
        try:
            proc = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=run_env)
        except OSError as exc:
            raise SuperPhreakError(
                category=ErrorCategory.CAPABILITY_UNAVAILABLE,
                operation="tools.ios_ssh_tunnel",
                message=f"Failed to launch {bridge} SSH tunnel: {exc}",
            ) from exc
        return {
            "launched": True,
            "pid": proc.pid,
            "bridge": bridge,
            "udid": clean_udid,
            "ssh_target": f"mobile@127.0.0.1:{lp}",
            "root_ssh_target": f"root@127.0.0.1:{lp}",
            "argv": argv,
        }
