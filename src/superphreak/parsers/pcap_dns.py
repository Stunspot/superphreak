"""Pure-stdlib PCAP/PCAPNG (+ Apple PKTAP process metadata) DNS & TLS-SNI runtime tracker extractor."""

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
from superphreak.parsers.feeds import FeedRegistry, default_feed_registry

_DLT_NULL = 0
_DLT_EN10MB = 1
_DLT_DARWIN_RAW = 12
_DLT_RAW = 101
_DLT_LINUX_SLL = 113
_DLT_PKTAP = 149
_DLT_APPLE_PKTAP = 258


def _parse_dns_qnames(payload: bytes) -> list[str]:
    """Decode DNS query QNAMEs from a UDP/53 DNS packet."""
    if len(payload) < 12:
        return []
    _txid, flags, qdcount, _ancount, _nscount, _arcount = struct.unpack_from("!HHHHHH", payload, 0)
    # QR bit == 0 means query; inspect up to 8 questions safely.
    if (flags & 0x8000) != 0 or qdcount == 0 or qdcount > 16:
        return []
    pos = 12
    names: list[str] = []
    for _ in range(qdcount):
        labels: list[str] = []
        jumps = 0
        next_pos: int | None = None
        while pos < len(payload) and jumps < 16:
            length = payload[pos]
            if length == 0:
                pos += 1
                break
            if (length & 0xC0) == 0xC0:
                if pos + 1 >= len(payload):
                    return names
                ptr = ((length & 0x3F) << 8) | payload[pos + 1]
                if next_pos is None:
                    next_pos = pos + 2
                pos = ptr
                jumps += 1
                continue
            pos += 1
            if pos + length > len(payload):
                return names
            labels.append(payload[pos : pos + length].decode("ascii", errors="replace"))
            pos += length
        if next_pos is not None:
            pos = next_pos
        pos += 4  # QTYPE + QCLASS
        if labels:
            names.append(".".join(labels).lower())
    return names


def _parse_tls_sni(payload: bytes) -> str | None:
    """Extract TLS ClientHello SNI hostname (extension 0x0000) from TCP payload."""
    if len(payload) < 43 or payload[0] != 0x16:  # TLS Handshake record
        return None
    if payload[5] != 0x01:  # ClientHello
        return None
    pos = 43
    if pos >= len(payload):
        return None
    session_id_len = payload[pos]
    pos += 1 + session_id_len
    if pos + 2 > len(payload):
        return None
    (cipher_len,) = struct.unpack_from("!H", payload, pos)
    pos += 2 + cipher_len
    if pos >= len(payload):
        return None
    comp_len = payload[pos]
    pos += 1 + comp_len
    if pos + 2 > len(payload):
        return None
    (ext_total_len,) = struct.unpack_from("!H", payload, pos)
    pos += 2
    end = min(len(payload), pos + ext_total_len)
    while pos + 4 <= end:
        ext_type, ext_len = struct.unpack_from("!HH", payload, pos)
        pos += 4
        if pos + ext_len > end:
            break
        if ext_type == 0x0000 and ext_len >= 5:  # server_name
            _list_len, name_type, name_len = struct.unpack_from("!HBH", payload, pos)
            if name_type == 0 and pos + 5 + name_len <= end:
                return payload[pos + 5 : pos + 5 + name_len].decode("ascii", errors="replace").lower()
        pos += ext_len
    return None


def _unwrap_link_layer(
    frame: bytes, linktype: int, *, _depth: int = 0
) -> tuple[bytes | None, str | None, int | None]:
    """Unwrap link header (including Apple PKTAP proc/pid metadata) with strict recursion bound."""
    if _depth > 2:
        return None, None, None
    proc_name: str | None = None
    pid: int | None = None

    if linktype in {_DLT_PKTAP, _DLT_APPLE_PKTAP}:
        # Apple PKTAP header (Darwin pktap_header); disallow nested PKTAP-in-PKTAP loops.
        if len(frame) < 76:
            return None, None, None
        pth_len, _type_next, inner_dlt = struct.unpack_from("<III", frame, 0)
        if pth_len < 76 or pth_len >= len(frame) or inner_dlt in {_DLT_PKTAP, _DLT_APPLE_PKTAP}:
            return None, None, None
        (raw_pid,) = struct.unpack_from("<i", frame, 52)
        raw_comm = frame[56:76].split(b"\x00", 1)[0].decode("utf-8", errors="replace").strip()
        if raw_pid > 0:
            pid = raw_pid
        if raw_comm:
            proc_name = raw_comm
        ip_bytes, _, _ = _unwrap_link_layer(frame[pth_len:], inner_dlt, _depth=_depth + 1)
        return ip_bytes, proc_name, pid

    if linktype == _DLT_EN10MB:
        if len(frame) < 14:
            return None, None, None
        (ethertype,) = struct.unpack_from("!H", frame, 12)
        offset = 14
        if ethertype == 0x8100 and len(frame) >= 18:  # VLAN tag
            (ethertype,) = struct.unpack_from("!H", frame, 16)
            offset = 18
        if ethertype in {0x0800, 0x86DD}:
            return frame[offset:], proc_name, pid
        return None, None, None

    if linktype in {_DLT_RAW, _DLT_DARWIN_RAW}:
        return frame, proc_name, pid

    if linktype == _DLT_LINUX_SLL:
        if len(frame) < 16:
            return None, None, None
        (proto,) = struct.unpack_from("!H", frame, 14)
        if proto in {0x0800, 0x86DD}:
            return frame[16:], proc_name, pid
        return None, None, None

    if linktype == _DLT_NULL:
        if len(frame) < 4:
            return None, None, None
        return frame[4:], proc_name, pid

    return None, None, None


def _extract_ip_observations(ip_bytes: bytes) -> list[tuple[str, str]]:
    """Return list of (kind: 'dns'|'tls_sni', hostname) from an IPv4 or IPv6 packet."""
    if len(ip_bytes) < 20:
        return []
    version = ip_bytes[0] >> 4
    if version == 4:
        ihl = (ip_bytes[0] & 0x0F) * 4
        if ihl < 20 or ihl >= len(ip_bytes):
            return []
        proto = ip_bytes[9]
        l4 = ip_bytes[ihl:]
    elif version == 6:
        if len(ip_bytes) < 40:
            return []
        proto = ip_bytes[6]
        l4 = ip_bytes[40:]
    else:
        return []

    findings: list[tuple[str, str]] = []
    if proto == 17 and len(l4) >= 8:  # UDP
        src_port, dst_port = struct.unpack_from("!HH", l4, 0)
        if dst_port == 53 or src_port == 53:
            for qname in _parse_dns_qnames(l4[8:]):
                findings.append(("dns", qname))
    elif proto == 6 and len(l4) >= 20:  # TCP
        data_off = ((l4[12] >> 4) & 0x0F) * 4
        if data_off >= 20 and data_off < len(l4):
            sni = _parse_tls_sni(l4[data_off:])
            if sni:
                findings.append(("tls_sni", sni))
    return findings


def _iter_pcap_packets(raw: bytes) -> tuple[str, list[tuple[int, bytes]]]:
    """Parse classic PCAP or PCAPNG bytes into (format_name, [(linktype, frame_bytes), ...])."""
    if len(raw) < 24:
        raise ValueError("Capture file too short to contain a PCAP or PCAPNG header.")
    magic = raw[:4]
    packets: list[tuple[int, bytes]] = []

    # Classic PCAP
    if magic in {b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"}:
        endian = "<" if magic in {b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"} else ">"
        _vmaj, _vmin, _tz, _sig, _snap, linktype = struct.unpack_from(f"{endian}HHiiii", raw, 4)
        pos = 24
        while pos + 16 <= len(raw):
            _ts_s, _ts_u, incl_len, _orig_len = struct.unpack_from(f"{endian}IIII", raw, pos)
            pos += 16
            if pos + incl_len > len(raw):
                break
            packets.append((linktype, raw[pos : pos + incl_len]))
            pos += incl_len
        return "pcap", packets

    # PCAPNG (Section Header Block = 0x0A0D0D0A)
    if magic == b"\x0a\x0d\x0d\x0a":
        endian = "<"
        pos = 0
        interface_linktypes: list[int] = []
        while pos + 12 <= len(raw):
            block_type = raw[pos : pos + 4]
            if block_type == b"\x0a\x0d\x0d\x0a" and pos + 12 <= len(raw):
                bom = raw[pos + 8 : pos + 12]
                endian = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
                interface_linktypes = []
            (btype, blen) = struct.unpack_from(f"{endian}II", raw, pos)
            if blen < 12 or pos + blen > len(raw):
                break
            if btype == 0x00000001 and blen >= 20:  # IDB
                (linktype,) = struct.unpack_from(f"{endian}H", raw, pos + 8)
                interface_linktypes.append(linktype)
            elif btype == 0x00000006 and blen >= 32:  # EPB
                iface_id, _tsh, _tsl, cap_len, _orig_len = struct.unpack_from(f"{endian}IIIII", raw, pos + 8)
                lt = interface_linktypes[iface_id] if iface_id < len(interface_linktypes) else _DLT_EN10MB
                frame_start = pos + 28
                if frame_start + cap_len <= pos + blen:
                    packets.append((lt, raw[frame_start : frame_start + cap_len]))
            pos += blen
        return "pcapng", packets

    raise ValueError("Unrecognized capture magic; expected classic PCAP or PCAPNG.")


def inspect_pcap_trackers(
    pcap_path: Path,
    *,
    feeds: FeedRegistry | None = None,
) -> EvidenceRecord:
    """Extract observed DNS queries & TLS-SNI hostnames (plus Apple PKTAP iOS process names) from a capture."""
    if not pcap_path.exists() or not pcap_path.is_file():
        raise SuperPhreakError(
            category=ErrorCategory.INVALID_REQUEST,
            operation="inspect_pcap_trackers",
            message=f"Capture file not found: {pcap_path}",
        )
    raw = pcap_path.read_bytes()
    sha256 = compute_sha256_bytes(raw)
    registry = feeds or default_feed_registry()

    try:
        fmt, packets = _iter_pcap_packets(raw)
    except ValueError as exc:
        raise SuperPhreakError(
            category=ErrorCategory.UNREADABLE_OUTPUT,
            operation="inspect_pcap_trackers",
            message=str(exc),
        ) from exc

    host_table: dict[str, dict[str, Any]] = {}
    pktap_attributed = 0
    for linktype, frame in packets:
        ip_bytes, proc_name, pid = _unwrap_link_layer(frame, linktype)
        if proc_name:
            pktap_attributed += 1
        if not ip_bytes:
            continue
        for kind, host in _extract_ip_observations(ip_bytes):
            hit = registry.match_domain(host)
            rec = host_table.setdefault(
                host,
                {
                    "hostname": host,
                    "dns_queries": 0,
                    "tls_sni_handshakes": 0,
                    "is_tracker": hit is not None,
                    "tracker_name": hit["name"] if hit else None,
                    "tracker_category": hit["category"] if hit else None,
                    "source_feed": hit["source"] if hit else None,
                    "processes": set(),
                },
            )
            if kind == "dns":
                rec["dns_queries"] += 1
            else:
                rec["tls_sni_handshakes"] += 1
            if proc_name:
                rec["processes"].add(f"{proc_name} (pid={pid})" if pid else proc_name)

    all_hosts = []
    tracker_hosts = []
    for rec in host_table.values():
        row = {
            **{k: v for k, v in rec.items() if k != "processes"},
            "processes": sorted(rec["processes"]),
            "total_observations": rec["dns_queries"] + rec["tls_sni_handshakes"],
        }
        all_hosts.append(row)
        if row["is_tracker"]:
            tracker_hosts.append(row)

    all_hosts.sort(key=lambda x: (-x["total_observations"], x["hostname"]))
    tracker_hosts.sort(key=lambda x: (-x["total_observations"], x["hostname"]))

    normalized = {
        "capture_format": fmt,
        "packet_count": len(packets),
        "pktap_attributed_packets": pktap_attributed,
        "unique_host_count": len(all_hosts),
        "tracker_host_count": len(tracker_hosts),
        "tracker_hosts": tracker_hosts,
        "observed_hosts": all_hosts,
    }
    return make_evidence(
        operation="inspect_pcap_trackers",
        subject={"kind": "pcap_file", "path": str(pcap_path), "sha256": sha256, "size_bytes": len(raw)},
        normalized_result=normalized,
        provider="superphreak-pcap-dns-sni",
        claim_basis=ClaimBasis.OBSERVED,
        coverage=CoverageStatus.COMPLETE,
        mutates_target=False,
        limitations=[
            "Inspects unencrypted DNS QNAMEs and TLS ClientHello SNI; ECH (Encrypted Client Hello) or DoH payloads are not decrypted.",
        ],
    )
