"""Pure-stdlib Android APK static analyzer: ZIP, Signing Block v2/v3, Binary AXML Manifest, DEX trackers."""

from __future__ import annotations

import hashlib
import struct
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any

from superphreak.domain.errors import ErrorCategory, SuperPhreakError
from superphreak.domain.evidence import (
    ClaimBasis,
    CoverageStatus,
    EvidenceRecord,
    compute_sha256_bytes,
    make_evidence,
)
from superphreak.parsers.feeds import HIGH_RISK_ANDROID_PERMISSIONS, FeedRegistry, default_feed_registry

_APK_SIG_BLOCK_MAGIC = b"APK Sig Block 42"
_SCHEME_IDS = {
    0x7109871A: "v2",
    0xF05368C0: "v3",
    0x1B93AD61: "v3.1",
}

_RES_STRING_POOL_TYPE = 0x0001
_RES_XML_TYPE = 0x0003
_RES_XML_START_ELEMENT_TYPE = 0x0102
_RES_XML_END_ELEMENT_TYPE = 0x0103
_TYPE_STRING = 0x03
_TYPE_INT_DEC = 0x10
_TYPE_INT_HEX = 0x11
_TYPE_INT_BOOLEAN = 0x12


def _read_uleb128(buf: bytes, offset: int) -> tuple[int, int]:
    result = 0
    shift = 0
    pos = offset
    while pos < len(buf) and shift < 35:
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return result, pos
        shift += 7
    raise ValueError("Truncated or invalid ULEB128 value")


def _extract_dex_class_names(dex_bytes: bytes) -> list[str]:
    """Decode class descriptors (e.g. com.appsflyer.AppsFlyerLib) from a Dalvik DEX buffer."""
    if len(dex_bytes) < 112 or not dex_bytes.startswith(b"dex\n"):
        return []
    string_ids_size, string_ids_off = struct.unpack_from("<II", dex_bytes, 56)
    type_ids_size, type_ids_off = struct.unpack_from("<II", dex_bytes, 64)
    class_defs_size, class_defs_off = struct.unpack_from("<II", dex_bytes, 96)

    def _read_string(idx: int) -> str | None:
        if idx >= string_ids_size:
            return None
        off_pos = string_ids_off + idx * 4
        if off_pos + 4 > len(dex_bytes):
            return None
        (str_data_off,) = struct.unpack_from("<I", dex_bytes, off_pos)
        if str_data_off >= len(dex_bytes):
            return None
        try:
            _utf16_len, start = _read_uleb128(dex_bytes, str_data_off)
        except ValueError:
            return None
        end = dex_bytes.find(b"\x00", start)
        if end == -1:
            return None
        return dex_bytes[start:end].decode("utf-8", errors="replace")

    classes: list[str] = []
    # Prefer class_defs when present; fall back to type_ids for referenced SDK descriptors.
    seen: set[str] = set()
    for i in range(min(class_defs_size, 250_000)):
        entry_off = class_defs_off + i * 32
        if entry_off + 4 > len(dex_bytes):
            break
        (class_idx,) = struct.unpack_from("<I", dex_bytes, entry_off)
        if class_idx >= type_ids_size:
            continue
        type_pos = type_ids_off + class_idx * 4
        if type_pos + 4 > len(dex_bytes):
            continue
        (desc_idx,) = struct.unpack_from("<I", dex_bytes, type_pos)
        desc = _read_string(desc_idx)
        if desc and desc.startswith("L") and desc.endswith(";"):
            dotted = desc[1:-1].replace("/", ".")
            if dotted not in seen:
                seen.add(dotted)
                classes.append(dotted)

    # Also inspect type_ids (catches referenced tracker SDK interfaces/classes).
    for i in range(min(type_ids_size, 250_000)):
        type_pos = type_ids_off + i * 4
        if type_pos + 4 > len(dex_bytes):
            break
        (desc_idx,) = struct.unpack_from("<I", dex_bytes, type_pos)
        desc = _read_string(desc_idx)
        if desc and desc.startswith("L") and desc.endswith(";"):
            dotted = desc[1:-1].replace("/", ".")
            if dotted not in seen:
                seen.add(dotted)
                classes.append(dotted)

    return classes


def _parse_axml_string_pool(buf: bytes, chunk_start: int, chunk_size: int) -> list[str]:
    if chunk_start + 28 > len(buf):
        return []
    string_count, _style_count, flags, strings_start, _styles_start = struct.unpack_from(
        "<IIIII", buf, chunk_start + 8
    )
    is_utf8 = bool(flags & (1 << 8))
    offsets_base = chunk_start + 28
    pool_base = chunk_start + strings_start
    chunk_end = min(len(buf), chunk_start + chunk_size)
    strings: list[str] = []

    for i in range(min(string_count, 500_000)):
        off_pos = offsets_base + i * 4
        if off_pos + 4 > chunk_end:
            break
        (rel_off,) = struct.unpack_from("<I", buf, off_pos)
        pos = pool_base + rel_off
        if pos >= chunk_end:
            strings.append("")
            continue
        if is_utf8:
            # Skip UTF-16 char length (1-2 bytes), then UTF-8 byte length (1-2 bytes)
            if pos >= chunk_end:
                strings.append("")
                continue
            b0 = buf[pos]
            pos += 2 if (b0 & 0x80) else 1
            if pos >= chunk_end:
                strings.append("")
                continue
            b1 = buf[pos]
            if b1 & 0x80:
                if pos + 1 >= chunk_end:
                    strings.append("")
                    continue
                byte_len = ((b1 & 0x7F) << 8) | buf[pos + 1]
                pos += 2
            else:
                byte_len = b1
                pos += 1
            strings.append(buf[pos : min(chunk_end, pos + byte_len)].decode("utf-8", errors="replace"))
        else:
            if pos + 2 > chunk_end:
                strings.append("")
                continue
            (char_len,) = struct.unpack_from("<H", buf, pos)
            pos += 2
            if char_len & 0x8000:
                if pos + 2 > chunk_end:
                    strings.append("")
                    continue
                (low,) = struct.unpack_from("<H", buf, pos)
                pos += 2
                char_len = ((char_len & 0x7FFF) << 16) | low
            raw = buf[pos : min(chunk_end, pos + char_len * 2)]
            strings.append(raw.decode("utf-16-le", errors="replace"))

    return strings


def parse_android_manifest(manifest_bytes: bytes) -> dict[str, Any]:
    """Decode AndroidManifest.xml from either Android Binary XML (AXML) or plain UTF-8 XML."""
    result: dict[str, Any] = {
        "format": "unknown",
        "package": None,
        "app_label": None,
        "version_name": None,
        "version_code": None,
        "debuggable": None,
        "allow_backup": None,
        "uses_cleartext_traffic": None,
        "permissions": [],
        "exported_components": [],
    }
    if not manifest_bytes:
        return result

    # Plaintext XML support (e.g. decoded or test manifests).
    stripped = manifest_bytes.lstrip()
    if stripped.startswith(b"<"):
        try:
            root = ET.fromstring(manifest_bytes.decode("utf-8", errors="replace"))
            result["format"] = "plain_xml"
            result["package"] = root.attrib.get("package")
            for k, v in root.attrib.items():
                if k.endswith("versionName"):
                    result["version_name"] = v
                elif k.endswith("versionCode"):
                    result["version_code"] = v
            perms: list[str] = []
            exported: list[dict[str, str]] = []
            for elem in root.iter():
                tag = elem.tag.split("}")[-1]
                attrs = {k.split("}")[-1]: v for k, v in elem.attrib.items()}
                if tag == "uses-permission" and attrs.get("name"):
                    perms.append(attrs["name"])
                elif tag == "application":
                    lbl = attrs.get("label")
                    if isinstance(lbl, str) and lbl.strip() and not lbl.strip().startswith("@"):
                        result["app_label"] = lbl.strip()
                    if "debuggable" in attrs:
                        result["debuggable"] = attrs["debuggable"].lower() == "true"
                    if "allowBackup" in attrs:
                        result["allow_backup"] = attrs["allowBackup"].lower() == "true"
                    if "usesCleartextTraffic" in attrs:
                        result["uses_cleartext_traffic"] = attrs["usesCleartextTraffic"].lower() == "true"
                elif tag in {"activity", "service", "receiver", "provider"}:
                    if str(attrs.get("exported", "")).lower() == "true":
                        exported.append({"kind": tag, "name": attrs.get("name", "<unnamed>")})
            result["permissions"] = sorted(set(perms))
            result["exported_components"] = exported
            return result
        except ET.ParseError:
            return result

    # Binary AXML parsing.
    if len(manifest_bytes) < 8:
        return result
    chunk_type, header_size, total_size = struct.unpack_from("<HHI", manifest_bytes, 0)
    if chunk_type != _RES_XML_TYPE:
        return result

    result["format"] = "binary_axml"
    strings: list[str] = []
    perms_set: set[str] = set()
    exported_list: list[dict[str, str]] = []
    pos = header_size
    limit = min(len(manifest_bytes), total_size)

    def _s(idx: int) -> str | None:
        if 0 <= idx < len(strings):
            return strings[idx]
        return None

    while pos + 8 <= limit:
        ctype, chdr, csize = struct.unpack_from("<HHI", manifest_bytes, pos)
        if csize < 8 or pos + csize > len(manifest_bytes):
            break
        if ctype == _RES_STRING_POOL_TYPE:
            strings = _parse_axml_string_pool(manifest_bytes, pos, csize)
        elif ctype == _RES_XML_START_ELEMENT_TYPE and pos + 36 <= pos + csize:
            _ns_idx, name_idx = struct.unpack_from("<ii", manifest_bytes, pos + 16)
            attr_start, attr_size, attr_count = struct.unpack_from("<HHH", manifest_bytes, pos + 24)
            tag = _s(name_idx) or ""
            attrs: dict[str, Any] = {}
            attr_base = pos + chdr + attr_start
            for i in range(attr_count):
                apos = attr_base + i * attr_size
                if apos + 20 > pos + csize:
                    break
                _ans, aname_idx, raw_val_idx, _val_size, _zero, val_type, val_data = struct.unpack_from(
                    "<iiiHBBi", manifest_bytes, apos
                )
                aname = _s(aname_idx)
                if not aname:
                    continue
                if val_type == _TYPE_STRING:
                    attrs[aname] = _s(val_data) or _s(raw_val_idx) or ""
                elif val_type == _TYPE_INT_BOOLEAN:
                    attrs[aname] = val_data != 0
                elif val_type in {_TYPE_INT_DEC, _TYPE_INT_HEX}:
                    attrs[aname] = val_data
                elif raw_val_idx >= 0:
                    attrs[aname] = _s(raw_val_idx)
            if tag == "manifest":
                if "package" in attrs:
                    result["package"] = str(attrs["package"])
                if "versionName" in attrs:
                    result["version_name"] = str(attrs["versionName"])
                if "versionCode" in attrs:
                    result["version_code"] = str(attrs["versionCode"])
            elif tag == "uses-permission" and attrs.get("name"):
                perms_set.add(str(attrs["name"]))
            elif tag == "application":
                lbl = attrs.get("label")
                if isinstance(lbl, str) and lbl.strip() and not lbl.strip().startswith("@"):
                    result["app_label"] = lbl.strip()
                if "debuggable" in attrs:
                    result["debuggable"] = bool(attrs["debuggable"])
                if "allowBackup" in attrs:
                    result["allow_backup"] = bool(attrs["allowBackup"])
                if "usesCleartextTraffic" in attrs:
                    result["uses_cleartext_traffic"] = bool(attrs["usesCleartextTraffic"])
            elif tag in {"activity", "service", "receiver", "provider"}:
                if attrs.get("exported") is True:
                    exported_list.append({"kind": tag, "name": str(attrs.get("name", "<unnamed>"))})
        pos += csize

    result["permissions"] = sorted(perms_set)
    result["exported_components"] = exported_list
    return result


def inspect_apk_signing_block(apk_bytes: bytes, zip_members: list[str]) -> dict[str, Any]:
    """Read v1 JAR signature presence and APK Signing Block v2/v3/v3.1 scheme IDs & certificate digests."""
    v1_files = [
        m
        for m in zip_members
        if m.startswith("META-INF/") and m.upper().endswith((".RSA", ".DSA", ".EC"))
    ]
    schemes: list[str] = ["v1"] if v1_files else []
    signers: list[dict[str, Any]] = []

    # Locate ZIP End of Central Directory (EOCD) signature 0x06054b50 from end of buffer.
    search_start = max(0, len(apk_bytes) - 65557)
    eocd_pos = apk_bytes.rfind(b"PK\x05\x06", search_start)
    if eocd_pos != -1 and eocd_pos + 22 <= len(apk_bytes):
        (_cd_size, cd_offset) = struct.unpack_from("<II", apk_bytes, eocd_pos + 12)
        if cd_offset >= 32 and apk_bytes[cd_offset - 16 : cd_offset] == _APK_SIG_BLOCK_MAGIC:
            (block_size_footer,) = struct.unpack_from("<Q", apk_bytes, cd_offset - 24)
            block_start = cd_offset - block_size_footer - 8
            if block_start >= 0 and block_start + 8 <= cd_offset - 24:
                (block_size_header,) = struct.unpack_from("<Q", apk_bytes, block_start)
                if block_size_header == block_size_footer:
                    pos = block_start + 8
                    pairs_end = cd_offset - 24
                    while pos + 12 <= pairs_end:
                        (pair_len,) = struct.unpack_from("<Q", apk_bytes, pos)
                        pos += 8
                        if pair_len < 4 or pos + pair_len > pairs_end:
                            break
                        (pair_id,) = struct.unpack_from("<I", apk_bytes, pos)
                        val = apk_bytes[pos + 4 : pos + pair_len]
                        pos += pair_len
                        scheme = _SCHEME_IDS.get(pair_id)
                        if scheme:
                            if scheme not in schemes:
                                schemes.append(scheme)
                            signers.append(
                                {
                                    "scheme": scheme,
                                    "block_sha256": hashlib.sha256(val).hexdigest(),
                                    "block_bytes": len(val),
                                }
                            )

    return {
        "schemes_present": sorted(schemes),
        "v1_signature_files": sorted(v1_files),
        "signing_blocks": signers,
        "note": "Signing presence and block digests are static identity observations, not cryptographic chain verification.",
    }


def inspect_apk_static(
    apk_path: Path,
    *,
    feeds: FeedRegistry | None = None,
) -> EvidenceRecord:
    """Perform pure-stdlib static inspection of an Android APK for trackers, permissions, and signing."""
    if not apk_path.exists() or not apk_path.is_file():
        raise SuperPhreakError(
            category=ErrorCategory.INVALID_REQUEST,
            operation="inspect_apk_static",
            message=f"APK file not found: {apk_path}",
        )
    raw = apk_path.read_bytes()
    sha256 = compute_sha256_bytes(raw)
    registry = feeds or default_feed_registry()
    limitations: list[str] = [
        "Static DEX class inspection identifies bundled tracker SDKs; it does not prove runtime network transmission.",
    ]
    unknowns: list[str] = []

    try:
        zf = zipfile.ZipFile(apk_path, "r")
    except zipfile.BadZipFile as exc:
        raise SuperPhreakError(
            category=ErrorCategory.UNREADABLE_OUTPUT,
            operation="inspect_apk_static",
            message=f"File is not a valid APK/ZIP archive: {exc}",
        ) from exc

    with zf:
        names = zf.namelist()
        dex_names = sorted(n for n in names if n.startswith("classes") and n.endswith(".dex"))
        native_libs = sorted(n for n in names if n.startswith("lib/") and n.endswith(".so"))
        abis = sorted({n.split("/")[1] for n in native_libs if len(n.split("/")) >= 3})

        manifest_info: dict[str, Any] = {
            "format": "absent",
            "package": None,
            "app_label": None,
            "version_name": None,
            "version_code": None,
            "debuggable": None,
            "allow_backup": None,
            "uses_cleartext_traffic": None,
            "permissions": [],
            "exported_components": [],
        }
        if "AndroidManifest.xml" in names:
            manifest_info = parse_android_manifest(zf.read("AndroidManifest.xml"))
            if manifest_info["format"] == "unknown":
                limitations.append("AndroidManifest.xml present but could not be decoded as AXML or plain XML.")
        else:
            unknowns.append("AndroidManifest.xml absent from archive (may be a split config APK).")

        # Extract DEX classes and match against tracker SDK catalog.
        matched_trackers: dict[str, dict[str, Any]] = {}
        total_classes = 0
        for dname in dex_names:
            classes = _extract_dex_class_names(zf.read(dname))
            total_classes += len(classes)
            for cls in classes:
                hit = registry.match_dex_class(cls)
                if hit:
                    tkey = hit["name"]
                    rec = matched_trackers.setdefault(
                        tkey,
                        {
                            "tracker_name": hit["name"],
                            "category": hit["category"],
                            "source_feed": hit.get("source", "superphreak-builtin"),
                            "sample_classes": [],
                            "matched_class_count": 0,
                        },
                    )
                    rec["matched_class_count"] += 1
                    if len(rec["sample_classes"]) < 5 and cls not in rec["sample_classes"]:
                        rec["sample_classes"].append(cls)

        if not dex_names:
            unknowns.append("No classes*.dex entries found; tracker SDK presence is unknown.")

        signing = inspect_apk_signing_block(raw, names)

    # Evaluate high-risk permissions.
    risky_permissions: list[dict[str, Any]] = []
    for perm in manifest_info.get("permissions", []):
        if perm in HIGH_RISK_ANDROID_PERMISSIONS:
            lvl, reason = HIGH_RISK_ANDROID_PERMISSIONS[perm]
            risky_permissions.append(
                {
                    "permission": perm,
                    "risk_level": lvl,
                    "reason": reason,
                    "state": "requested_in_manifest",
                }
            )

    security_flags: list[str] = []
    if manifest_info.get("debuggable") is True:
        security_flags.append("android:debuggable=true (unexpected in release builds)")
    if manifest_info.get("uses_cleartext_traffic") is True:
        security_flags.append("android:usesCleartextTraffic=true (allows unencrypted HTTP)")
    if manifest_info.get("allow_backup") is True:
        security_flags.append("android:allowBackup=true")

    coverage = CoverageStatus.COMPLETE if dex_names and manifest_info["format"] in {"binary_axml", "plain_xml"} else CoverageStatus.PARTIAL

    normalized = {
        "package_id": manifest_info.get("package"),
        "app_label": manifest_info.get("app_label"),
        "version_name": manifest_info.get("version_name"),
        "version_code": manifest_info.get("version_code"),
        "manifest_format": manifest_info.get("format"),
        "archive_member_count": len(names),
        "dex_files": dex_names,
        "total_dex_classes": total_classes,
        "native_abis": abis,
        "native_lib_count": len(native_libs),
        "signing": signing,
        "tracker_count": len(matched_trackers),
        "trackers": sorted(matched_trackers.values(), key=lambda x: (-x["matched_class_count"], x["tracker_name"])),
        "permission_count": len(manifest_info.get("permissions", [])),
        "permissions": manifest_info.get("permissions", []),
        "risky_permissions": risky_permissions,
        "exported_components": manifest_info.get("exported_components", []),
        "security_flags": security_flags,
    }

    return make_evidence(
        operation="inspect_apk_static",
        subject={"kind": "apk_file", "path": str(apk_path), "sha256": sha256, "size_bytes": len(raw)},
        normalized_result=normalized,
        provider="superphreak-apk-static",
        claim_basis=ClaimBasis.OBSERVED,
        coverage=coverage,
        mutates_target=False,
        limitations=limitations,
        unknowns=unknowns,
    )
