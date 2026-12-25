"""Pure-stdlib JPEG EXIF/GPS metadata inspector and lossless share-safe metadata scrubber.

Zero external dependencies: parses JPEG marker segments (`APP1` Exif TIFF IFD0/ExifIFD/GPS IFD,
`APP1` XMP, `APP13` IPTC, `COM` comments) to detect GPS coordinates, camera make/model, and timestamps,
and losslessly strips privacy-leaking metadata segments without re-encoding a single image pixel.
"""

from __future__ import annotations

import struct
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

# Standalone JPEG markers (no 2-byte length payload).
_STANDALONE_MARKERS = {0xD8, 0xD9, 0x01, 0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7}

# Privacy-bearing metadata markers stripped when creating a lossless share-safe copy.
# Preserves APP0 (JFIF), APP2 (ICC color profile so colors never shift), DQT, DHT, SOF*, DRI, SOS!
_STRIPPABLE_MARKERS = {0xE1, 0xED, 0xFE}  # APP1 (Exif/XMP), APP13 (IPTC/Photoshop), COM (comment)

_TIFF_TYPE_SIZES = {
    1: 1,   # BYTE
    2: 1,   # ASCII
    3: 2,   # SHORT
    4: 4,   # LONG
    5: 8,   # RATIONAL (2x ULONG)
    7: 1,   # UNDEFINED
    9: 4,   # SLONG
    10: 8,  # SRATIONAL
}


def _iter_jpeg_segments(data: bytes) -> list[tuple[int, bytes, int, int]]:
    """Return list of (marker_byte, payload_bytes, seg_start, seg_end) up to SOS (0xDA) scan data."""
    if len(data) < 4 or data[0:2] != b"\xFF\xD8":
        return []
    pos = 2
    n = len(data)
    segs: list[tuple[int, bytes, int, int]] = []
    while pos < n:
        if data[pos] != 0xFF:
            break
        seg_start = pos
        while pos < n and data[pos] == 0xFF:
            pos += 1
        if pos >= n:
            break
        marker = data[pos]
        pos += 1
        if marker == 0xD9:  # EOI
            segs.append((marker, b"", seg_start, pos))
            break
        if marker in _STANDALONE_MARKERS:
            segs.append((marker, b"", seg_start, pos))
            continue
        if marker == 0xDA:  # Start of Scan — remainder of file is entropy-coded scan + EOI
            segs.append((marker, data[pos:], seg_start, n))
            break
        if pos + 2 > n:
            break
        (seg_len,) = struct.unpack_from(">H", data, pos)
        if seg_len < 2 or pos + seg_len > n:
            break
        payload = data[pos + 2 : pos + seg_len]
        seg_end = pos + seg_len
        segs.append((marker, payload, seg_start, seg_end))
        pos = seg_end
    return segs


def _read_ifd(tiff: bytes, ifd_offset: int, endian: str) -> dict[int, Any]:
    """Decode one TIFF IFD table into {tag_id: decoded_value}."""
    if ifd_offset <= 0 or ifd_offset + 2 > len(tiff):
        return {}
    (entry_count,) = struct.unpack_from(f"{endian}H", tiff, ifd_offset)
    tags: dict[int, Any] = {}
    pos = ifd_offset + 2
    for _ in range(min(entry_count, 256)):
        if pos + 12 > len(tiff):
            break
        tag_id, dtype, count, raw_val_off = struct.unpack_from(f"{endian}HHII", tiff, pos)
        val_field = tiff[pos + 8 : pos + 12]
        pos += 12
        unit = _TIFF_TYPE_SIZES.get(dtype)
        if not unit or count == 0 or count > 65536:
            continue
        total_bytes = unit * count
        if total_bytes <= 4:
            raw = val_field[:total_bytes]
        else:
            if raw_val_off + total_bytes > len(tiff):
                continue
            raw = tiff[raw_val_off : raw_val_off + total_bytes]
        if dtype == 2:  # ASCII
            tags[tag_id] = raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace").strip()
        elif dtype == 3:  # SHORT
            vals = struct.unpack_from(f"{endian}{count}H", raw, 0)
            tags[tag_id] = vals[0] if count == 1 else list(vals)
        elif dtype == 4:  # LONG
            vals = struct.unpack_from(f"{endian}{count}I", raw, 0)
            tags[tag_id] = vals[0] if count == 1 else list(vals)
        elif dtype == 5:  # RATIONAL
            rats: list[float] = []
            for i in range(count):
                num, den = struct.unpack_from(f"{endian}II", raw, i * 8)
                rats.append((num / den) if den else 0.0)
            tags[tag_id] = rats[0] if count == 1 else rats
    return tags


def _dms_to_decimal(dms: Any, ref: Any) -> float | None:
    if not isinstance(dms, list) or len(dms) < 3:
        return None
    try:
        deg = float(dms[0]) + float(dms[1]) / 60.0 + float(dms[2]) / 3600.0
    except (TypeError, ValueError):
        return None
    if str(ref or "").upper() in {"S", "W"}:
        deg = -abs(deg)
    return round(deg, 6)


def inspect_jpeg_exif(data: bytes) -> dict[str, Any]:
    """Inspect raw JPEG bytes for EXIF camera/device tags, GPS coordinates, XMP, IPTC, and comments."""
    if len(data) < 4 or data[0:2] != b"\xFF\xD8":
        return {
            "is_jpeg": False,
            "has_exif": False,
            "has_gps": False,
            "gps_lat": None,
            "gps_lon": None,
            "camera_make": None,
            "camera_model": None,
            "datetime_original": None,
            "software": None,
            "has_xmp": False,
            "has_iptc": False,
            "has_comments": False,
            "strippable_bytes": 0,
            "metadata_segments": [],
        }

    segs = _iter_jpeg_segments(data)
    has_exif = False
    has_xmp = False
    has_iptc = False
    has_comments = False
    strippable_bytes = 0
    meta_names: list[str] = []

    camera_make: str | None = None
    camera_model: str | None = None
    software: str | None = None
    dt_orig: str | None = None
    gps_lat: float | None = None
    gps_lon: float | None = None

    for marker, payload, s_start, s_end in segs:
        if marker in _STRIPPABLE_MARKERS:
            strippable_bytes += s_end - s_start
        if marker == 0xFE:
            has_comments = True
            meta_names.append("COM")
        elif marker == 0xED:
            has_iptc = True
            meta_names.append("APP13/IPTC")
        elif marker == 0xE1:
            if payload.startswith(b"http://ns.adobe.com/xap/"):
                has_xmp = True
                meta_names.append("APP1/XMP")
            elif payload.startswith(b"Exif\x00\x00"):
                has_exif = True
                meta_names.append("APP1/EXIF")
                tiff = payload[6:]
                if len(tiff) >= 8:
                    bo = tiff[0:2]
                    endian = "<" if bo == b"II" else (">" if bo == b"MM" else "")
                    if endian:
                        magic, ifd0_off = struct.unpack_from(f"{endian}HI", tiff, 2)
                        if magic == 42:
                            ifd0 = _read_ifd(tiff, ifd0_off, endian)
                            if isinstance(ifd0.get(0x010F), str) and ifd0[0x010F]:
                                camera_make = ifd0[0x010F]
                            if isinstance(ifd0.get(0x0110), str) and ifd0[0x0110]:
                                camera_model = ifd0[0x0110]
                            if isinstance(ifd0.get(0x0131), str) and ifd0[0x0131]:
                                software = ifd0[0x0131]
                            if isinstance(ifd0.get(0x0132), str) and ifd0[0x0132] and not dt_orig:
                                dt_orig = ifd0[0x0132]

                            exif_off = ifd0.get(0x8769)
                            if isinstance(exif_off, int):
                                exif_ifd = _read_ifd(tiff, exif_off, endian)
                                if isinstance(exif_ifd.get(0x9003), str) and exif_ifd[0x9003]:
                                    dt_orig = exif_ifd[0x9003]

                            gps_off = ifd0.get(0x8825)
                            if isinstance(gps_off, int):
                                gps_ifd = _read_ifd(tiff, gps_off, endian)
                                lat = _dms_to_decimal(gps_ifd.get(0x0002), gps_ifd.get(0x0001))
                                lon = _dms_to_decimal(gps_ifd.get(0x0004), gps_ifd.get(0x0003))
                                if lat is not None and lon is not None:
                                    gps_lat, gps_lon = lat, lon

    return {
        "is_jpeg": True,
        "has_exif": has_exif,
        "has_gps": gps_lat is not None and gps_lon is not None,
        "gps_lat": gps_lat,
        "gps_lon": gps_lon,
        "camera_make": camera_make,
        "camera_model": camera_model,
        "datetime_original": dt_orig,
        "software": software,
        "has_xmp": has_xmp,
        "has_iptc": has_iptc,
        "has_comments": has_comments,
        "strippable_bytes": strippable_bytes,
        "metadata_segments": meta_names,
    }


def strip_jpeg_metadata(data: bytes) -> tuple[bytes, dict[str, Any]]:
    """Losslessly strip EXIF/GPS/XMP/IPTC/COM metadata from JPEG bytes while preserving all pixels & ICC color profiles."""
    before = inspect_jpeg_exif(data)
    if not before["is_jpeg"]:
        raise SuperPhreakError(
            category=ErrorCategory.INVALID_REQUEST,
            operation="photo_exif.strip",
            message="File is not a valid JPEG image (missing SOI 0xFFD8 header).",
        )
    segs = _iter_jpeg_segments(data)
    if not segs or not any(m == 0xDA for m, _, _, _ in segs):
        raise SuperPhreakError(
            category=ErrorCategory.UNREADABLE_OUTPUT,
            operation="photo_exif.strip",
            message="JPEG structure is truncated or missing Start-Of-Scan image data.",
        )

    out = bytearray(b"\xFF\xD8")
    removed_segments = 0
    for marker, _payload, s_start, s_end in segs:
        if marker in _STRIPPABLE_MARKERS:
            removed_segments += 1
            continue
        out.extend(data[s_start:s_end])

    cleaned = bytes(out)
    after = inspect_jpeg_exif(cleaned)
    summary = {
        "before": before,
        "after": after,
        "removed_segment_count": removed_segments,
        "bytes_removed": max(0, len(data) - len(cleaned)),
        "original_bytes": len(data),
        "cleaned_bytes": len(cleaned),
        "cleaned_sha256": compute_sha256_bytes(cleaned),
        "gps_removed": bool(before["has_gps"] and not after["has_gps"]),
        "verified_clean": bool(not after["has_exif"] and not after["has_gps"] and not after["has_xmp"] and not after["has_iptc"]),
    }
    return cleaned, summary


def inspect_photo_file(photo_path: Path) -> EvidenceRecord:
    """Inspect a local JPEG photo file for GPS & EXIF metadata leaks and return a canonical EvidenceRecord."""
    if not photo_path.exists() or not photo_path.is_file():
        raise SuperPhreakError(
            category=ErrorCategory.INVALID_REQUEST,
            operation="inspect_photo_exif",
            message=f"Photo file not found: {photo_path}",
        )
    raw = photo_path.read_bytes()
    info = inspect_jpeg_exif(raw)
    return make_evidence(
        operation="inspect_photo_exif",
        subject={"kind": "photo_file", "path": str(photo_path), "sha256": compute_sha256_bytes(raw), "size_bytes": len(raw)},
        normalized_result={"filename": photo_path.name, "size_bytes": len(raw), **info},
        provider="superphreak-photo-exif",
        claim_basis=ClaimBasis.OBSERVED,
        coverage=CoverageStatus.COMPLETE if info["is_jpeg"] else CoverageStatus.PARTIAL,
        mutates_target=False,
    )
