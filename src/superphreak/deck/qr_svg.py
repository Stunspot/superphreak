"""Pure-stdlib ISO/IEC 18004 QR Code SVG encoder and ephemeral one-shot LAN .mobileconfig drop server.

Zero external dependencies: encodes UTF-8 byte payloads (Versions 1..10, ECC Level M) into crisp
scannable SVG markup and serves a single explicit-user-triggered Apple .mobileconfig profile over
the local Wi-Fi network for at most 300 seconds on an isolated random-token URL while keeping the
main SuperPhreak Signal Desk strictly locked to 127.0.0.1.
"""

from __future__ import annotations

import secrets
import socket
import threading
import time
from datetime import datetime, timedelta, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlparse

from superphreak.domain.errors import ErrorCategory, SuperPhreakError

# =============================================================================
# 1. PURE-PYTHON ISO/IEC 18004 QR CODE ENCODER (VERSIONS 1..10, ECC LEVEL M)
# =============================================================================

# (total_codewords, ec_per_block, g1_blocks, g1_data_cw, g2_blocks, g2_data_cw) for ECC Level M.
_QR_VER_M: dict[int, tuple[int, int, int, int, int, int]] = {
    1: (26, 10, 1, 16, 0, 0),
    2: (44, 16, 1, 28, 0, 0),
    3: (70, 26, 1, 44, 0, 0),
    4: (100, 18, 2, 32, 0, 0),
    5: (134, 24, 2, 43, 0, 0),
    6: (172, 16, 4, 27, 0, 0),
    7: (196, 18, 4, 31, 0, 0),
    8: (242, 22, 2, 38, 2, 39),
    9: (292, 22, 3, 36, 2, 37),
    10: (346, 26, 4, 43, 1, 44),
}

_ALIGNMENT_CENTERS: dict[int, tuple[int, ...]] = {
    1: (),
    2: (6, 18),
    3: (6, 22),
    4: (6, 26),
    5: (6, 30),
    6: (6, 34),
    7: (6, 22, 38),
    8: (6, 24, 42),
    9: (6, 26, 46),
    10: (6, 28, 50),
}

# GF(256) lookup tables for primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11D).
_GF_EXP = [0] * 512
_GF_LOG = [0] * 256
_x = 1
for _i in range(255):
    _GF_EXP[_i] = _x
    _GF_LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _GF_EXP[_i] = _GF_EXP[_i - 255]


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _rs_generator_poly(degree: int) -> list[int]:
    poly = [1]
    for i in range(degree):
        root = _GF_EXP[i]
        nxt = [0] * (len(poly) + 1)
        for j, coef in enumerate(poly):
            nxt[j] ^= coef
            nxt[j + 1] ^= _gf_mul(coef, root)
        poly = nxt
    return poly


def _rs_remainder(data: list[int], ec_count: int) -> list[int]:
    gen = _rs_generator_poly(ec_count)
    reg = [0] * ec_count
    for byte in data:
        factor = byte ^ reg[0]
        reg = reg[1:] + [0]
        if factor != 0:
            for idx in range(ec_count):
                reg[idx] ^= _gf_mul(gen[idx + 1], factor)
    return reg


def _bch_format_bits(ecc_level_bits: int, mask_id: int) -> int:
    data = ((ecc_level_bits & 0x3) << 3) | (mask_id & 0x7)
    rem = data << 10
    for bit in range(14, 9, -1):
        if (rem >> bit) & 1:
            rem ^= 0x537 << (bit - 10)
    return ((data << 10) | rem) ^ 0x5412


def _bch_version_bits(version: int) -> int:
    rem = version << 12
    for bit in range(17, 11, -1):
        if (rem >> bit) & 1:
            rem ^= 0x1F25 << (bit - 12)
    return (version << 12) | rem


def _select_version_m(byte_len: int) -> int:
    for ver in range(1, 11):
        _, _, g1b, g1d, g2b, g2d = _QR_VER_M[ver]
        total_data_cw = g1b * g1d + g2b * g2d
        # Byte mode header: 4-bit mode (0100) + char count bits (8 for V1-9, 16 for V10+)
        count_bits = 8 if ver <= 9 else 16
        avail_bytes = (total_data_cw * 8 - (4 + count_bits)) // 8
        if byte_len <= avail_bytes:
            return ver
    raise SuperPhreakError(
        category=ErrorCategory.INVALID_REQUEST,
        operation="qr.encode",
        message=f"Payload length {byte_len} bytes exceeds QR Version 10-M capacity (213 bytes).",
    )


def _encode_data_codewords(payload: bytes, version: int) -> list[int]:
    _, ec_len, g1b, g1d, g2b, g2d = _QR_VER_M[version]
    total_data_cw = g1b * g1d + g2b * g2d
    capacity_bits = total_data_cw * 8

    bits: list[int] = []

    def _push(val: int, width: int) -> None:
        for shift in range(width - 1, -1, -1):
            bits.append((val >> shift) & 1)

    # Mode 0100 = Byte mode
    _push(0b0100, 4)
    _push(len(payload), 8 if version <= 9 else 16)
    for b in payload:
        _push(b, 8)

    # Terminator up to 4 zero bits
    term = min(4, capacity_bits - len(bits))
    bits.extend([0] * term)
    # Pad to byte boundary
    while len(bits) % 8 != 0:
        bits.append(0)

    data_cw: list[int] = []
    for i in range(0, len(bits), 8):
        val = 0
        for j in range(8):
            val = (val << 1) | bits[i + j]
        data_cw.append(val)

    pad_bytes = (0xEC, 0x11)
    pad_idx = 0
    while len(data_cw) < total_data_cw:
        data_cw.append(pad_bytes[pad_idx & 1])
        pad_idx += 1

    # Split into blocks and interleave data + Reed-Solomon EC codewords
    blocks: list[list[int]] = []
    ec_blocks: list[list[int]] = []
    pos = 0
    for count, size in ((g1b, g1d), (g2b, g2d)):
        for _ in range(count):
            blk = data_cw[pos : pos + size]
            pos += size
            blocks.append(blk)
            ec_blocks.append(_rs_remainder(blk, ec_len))

    interleaved: list[int] = []
    max_d = max(len(b) for b in blocks)
    for i in range(max_d):
        for b in blocks:
            if i < len(b):
                interleaved.append(b[i])
    for i in range(ec_len):
        for eb in ec_blocks:
            interleaved.append(eb[i])
    return interleaved


def _mask_predicate(mask_id: int, r: int, c: int) -> bool:
    if mask_id == 0:
        return (r + c) % 2 == 0
    if mask_id == 1:
        return r % 2 == 0
    if mask_id == 2:
        return c % 3 == 0
    if mask_id == 3:
        return (r + c) % 3 == 0
    if mask_id == 4:
        return ((r // 2) + (c // 3)) % 2 == 0
    if mask_id == 5:
        return ((r * c) % 2) + ((r * c) % 3) == 0
    if mask_id == 6:
        return (((r * c) % 2) + ((r * c) % 3)) % 2 == 0
    return (((r + c) % 2) + ((r * c) % 3)) % 2 == 0


def _penalty_score(mat: list[list[int]]) -> int:
    n = len(mat)
    score = 0

    # Rule 1: 5+ same-color runs in rows & columns
    for r in range(n):
        run = 1
        for c in range(1, n):
            if mat[r][c] == mat[r][c - 1]:
                run += 1
            else:
                if run >= 5:
                    score += 3 + (run - 5)
                run = 1
        if run >= 5:
            score += 3 + (run - 5)

    for c in range(n):
        run = 1
        for r in range(1, n):
            if mat[r][c] == mat[r - 1][c]:
                run += 1
            else:
                if run >= 5:
                    score += 3 + (run - 5)
                run = 1
        if run >= 5:
            score += 3 + (run - 5)

    # Rule 2: 2x2 solid blocks
    for r in range(n - 1):
        for c in range(n - 1):
            v = mat[r][c]
            if v == mat[r][c + 1] == mat[r + 1][c] == mat[r + 1][c + 1]:
                score += 3

    # Rule 3: Finder-like 1:1:3:1:1 patterns flanked by 4 light modules
    pat_a = [1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0]
    pat_b = [0, 0, 0, 0, 1, 0, 1, 1, 1, 0, 1]
    for r in range(n):
        row = mat[r]
        for c in range(n - 10):
            sl = row[c : c + 11]
            if sl == pat_a or sl == pat_b:
                score += 40
    for c in range(n):
        col = [mat[r][c] for r in range(n)]
        for r in range(n - 10):
            sl = col[r : r + 11]
            if sl == pat_a or sl == pat_b:
                score += 40

    # Rule 4: Dark/light balance deviation from 50%
    dark = sum(sum(row) for row in mat)
    pct = (dark * 100) / (n * n)
    score += int(abs(pct - 50) // 5) * 10
    return score


def _apply_format_and_version(mat: list[list[int]], version: int, mask_id: int) -> None:
    n = len(mat)
    # ISO/IEC 18004 Section 7.9 (Figure 25): ECC Level M indicator bits = 00;
    # bit 14 (MSB) starts at (8, 0) / (n-1, 8) descending to bit 0 (LSB) at (0, 8) / (8, n-1).
    fmt = _bch_format_bits(0b00, mask_id)
    copy_1 = (
        (8, 0), (8, 1), (8, 2), (8, 3), (8, 4), (8, 5), (8, 7), (8, 8),
        (7, 8), (5, 8), (4, 8), (3, 8), (2, 8), (1, 8), (0, 8),
    )
    copy_2 = (
        (n - 1, 8), (n - 2, 8), (n - 3, 8), (n - 4, 8), (n - 5, 8), (n - 6, 8), (n - 7, 8),
        (8, n - 8), (8, n - 7), (8, n - 6), (8, n - 5), (8, n - 4), (8, n - 3), (8, n - 2), (8, n - 1),
    )
    for i in range(15):
        bit = (fmt >> (14 - i)) & 1
        r1, c1 = copy_1[i]
        r2, c2 = copy_2[i]
        mat[r1][c1] = bit
        mat[r2][c2] = bit

    if version >= 7:
        vbits = _bch_version_bits(version)
        for i in range(18):
            bit = (vbits >> i) & 1
            r = i // 3
            c = n - 11 + (i % 3)
            mat[r][c] = bit
            mat[c][r] = bit


def encode_qr_matrix(text: str) -> list[list[int]]:
    """Encode a UTF-8 string into a 2D QR Code module matrix (0 = light, 1 = dark) at ECC Level M."""
    if not isinstance(text, str) or not text:
        raise SuperPhreakError(
            category=ErrorCategory.INVALID_REQUEST,
            operation="qr.encode",
            message="QR payload must be a non-empty string.",
        )
    payload = text.encode("utf-8")
    version = _select_version_m(len(payload))
    n = 17 + 4 * version
    codewords = _encode_data_codewords(payload, version)

    # Function pattern canvas & reservation mask
    base = [[0] * n for _ in range(n)]
    reserved = [[False] * n for _ in range(n)]

    def _set_fn(r: int, c: int, val: int) -> None:
        if 0 <= r < n and 0 <= c < n:
            base[r][c] = val
            reserved[r][c] = True

    # 3 Finder patterns + 1-module white separators
    for fr, fc in ((0, 0), (0, n - 7), (n - 7, 0)):
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                rr, cc = fr + dr, fc + dc
                if not (0 <= rr < n and 0 <= cc < n):
                    continue
                if dr in (-1, 7) or dc in (-1, 7):
                    _set_fn(rr, cc, 0)
                elif dr in (0, 6) or dc in (0, 6) or (2 <= dr <= 4 and 2 <= dc <= 4):
                    _set_fn(rr, cc, 1)
                else:
                    _set_fn(rr, cc, 0)

    # Alignment patterns
    centers = _ALIGNMENT_CENTERS[version]
    for ar in centers:
        for ac in centers:
            if reserved[ar][ac]:
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    val = 1 if (max(abs(dr), abs(dc)) in (0, 2)) else 0
                    _set_fn(ar + dr, ac + dc, val)

    # Timing patterns
    for i in range(8, n - 8):
        if not reserved[6][i]:
            _set_fn(6, i, 1 if i % 2 == 0 else 0)
        if not reserved[i][6]:
            _set_fn(i, 6, 1 if i % 2 == 0 else 0)

    # Fixed dark module
    _set_fn(4 * version + 9, 8, 1)

    # Reserve format information strips
    for i in range(9):
        reserved[8][i] = True
        reserved[i][8] = True
    for i in range(8):
        reserved[8][n - 1 - i] = True
        reserved[n - 1 - i][8] = True

    # Reserve version information blocks for V >= 7
    if version >= 7:
        for r in range(6):
            for c in range(n - 11, n - 8):
                reserved[r][c] = True
                reserved[c][r] = True

    # Place data + EC bits in standard 2-column upward/downward zigzag
    bit_stream: list[int] = []
    for cw in codewords:
        for shift in range(7, -1, -1):
            bit_stream.append((cw >> shift) & 1)

    bidx = 0
    col = n - 1
    upward = True
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(n - 1, -1, -1) if upward else range(n)
        for r in rows:
            for dc in (0, -1):
                c = col + dc
                if not reserved[r][c]:
                    base[r][c] = bit_stream[bidx] if bidx < len(bit_stream) else 0
                    bidx += 1
        upward = not upward
        col -= 2

    # Evaluate all 8 ISO data masks and keep the lowest-penalty scannable matrix
    best_mat: list[list[int]] | None = None
    best_pen = 10**9
    for mask_id in range(8):
        cand = [row[:] for row in base]
        for r in range(n):
            for c in range(n):
                if not reserved[r][c] and _mask_predicate(mask_id, r, c):
                    cand[r][c] ^= 1
        _apply_format_and_version(cand, version, mask_id)
        pen = _penalty_score(cand)
        if pen < best_pen:
            best_pen = pen
            best_mat = cand

    assert best_mat is not None
    return best_mat


def render_qr_svg(
    text: str,
    *,
    quiet_zone: int = 4,
    dark_color: str = "#111214",
    light_color: str = "#f7f4ec",
) -> str:
    """Render a crisp, high-contrast scannable SVG QR Code with a 4-module quiet zone."""
    mat = encode_qr_matrix(text)
    n = len(mat)
    qz = max(2, int(quiet_zone))
    total = n + 2 * qz

    # Combine horizontal runs into concise SVG path commands for tiny, razor-sharp markup
    path_parts: list[str] = []
    for r, row in enumerate(mat):
        c = 0
        while c < n:
            if row[c]:
                start = c
                while c < n and row[c]:
                    c += 1
                run_w = c - start
                path_parts.append(f"M{start + qz} {r + qz}h{run_w}v1h-{run_w}z")
            else:
                c += 1
    d_attr = "".join(path_parts)
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {total} {total}" '
        f'shape-rendering="crispEdges" role="img" aria-label="QR Code">'
        f'<rect width="{total}" height="{total}" fill="{light_color}"/>'
        f'<path d="{d_attr}" fill="{dark_color}"/>'
        f"</svg>"
    )


# =============================================================================
# 2. EPHEMERAL SINGLE-FILE LAN .MOBILECONFIG DROP SERVER (EXPLICIT USER CLICK!)
# =============================================================================

def detect_lan_ipv4() -> tuple[str, bool]:
    """Read this computer's primary local LAN IPv4 address without sending any network packet."""
    for probe_ip in ("10.255.255.255", "192.0.2.1"):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.connect((probe_ip, 80))
            ip = sock.getsockname()[0]
            if ip and not ip.startswith("127.") and ip != "0.0.0.0":
                return ip, True
        except OSError:
            continue
        finally:
            sock.close()
    return "127.0.0.1", False


class OneShotProfileDropServer:
    """Ephemeral LAN server serving strictly ONE .mobileconfig on a random secret path, then self-stopping."""

    def __init__(
        self,
        *,
        xml_bytes: bytes,
        filename: str,
        preset: str,
        ttl_seconds: int = 180,
        bind_host: str = "0.0.0.0",
        advertised_ip: str | None = None,
    ) -> None:
        if not xml_bytes:
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="ios_qr.start",
                message="Profile XML payload must be non-empty.",
            )
        self._xml_bytes = xml_bytes
        self._filename = filename
        self._preset = preset
        self._ttl = max(30, min(300, int(ttl_seconds)))
        self._token = f"sp-{secrets.token_hex(12)}"
        self._route_path = f"/{self._token}.mobileconfig"
        self._lock = threading.Lock()
        self._downloads = 0
        self._stopped = False
        self._timer: threading.Timer | None = None

        if advertised_ip:
            self._lan_ip = advertised_ip
            self._lan_detected = not advertised_ip.startswith("127.")
        else:
            self._lan_ip, self._lan_detected = detect_lan_ipv4()

        owner = self

        class _DropHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                req_path = urlparse(self.path).path
                if req_path != owner._route_path:
                    self.send_response(HTTPStatus.NOT_FOUND)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                with owner._lock:
                    owner._downloads += 1
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "application/x-apple-aspen-config")
                self.send_header("Content-Disposition", f'attachment; filename="{owner._filename}"')
                self.send_header("Content-Length", str(len(owner._xml_bytes)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                self.wfile.write(owner._xml_bytes)

            def do_POST(self) -> None:  # noqa: N802
                self.send_response(HTTPStatus.METHOD_NOT_ALLOWED)
                self.send_header("Content-Length", "0")
                self.end_headers()

        class _BoundedDropHTTP(ThreadingHTTPServer):
            daemon_threads = True

        self._server = _BoundedDropHTTP((bind_host, 0), _DropHandler)
        self._port = int(self._server.server_address[1])
        self._url = f"http://{self._lan_ip}:{self._port}{self._route_path}"
        self._qr_matrix = encode_qr_matrix(self._url)
        self._qr_svg = render_qr_svg(self._url)
        self._started_at = datetime.now(timezone.utc)
        self._expires_at = self._started_at + timedelta(seconds=self._ttl)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        self._timer = threading.Timer(self._ttl, self.stop)
        self._timer.daemon = True
        self._timer.start()

    @property
    def url(self) -> str:
        return self._url

    @property
    def port(self) -> int:
        return self._port

    @property
    def is_running(self) -> bool:
        with self._lock:
            return not self._stopped

    def info(self) -> dict[str, Any]:
        with self._lock:
            dl = self._downloads
            running = not self._stopped
        remaining = max(0, int((self._expires_at - datetime.now(timezone.utc)).total_seconds())) if running else 0
        return {
            "active": running,
            "url": self._url,
            "lan_ip": self._lan_ip,
            "lan_detected": self._lan_detected,
            "port": self._port,
            "preset": self._preset,
            "filename": self._filename,
            "ttl_seconds": self._ttl,
            "remaining_seconds": remaining,
            "expires_at": self._expires_at.isoformat(timespec="seconds"),
            "download_count": dl,
            "qr_matrix": self._qr_matrix,
            "qr_svg": self._qr_svg,
        }

    def stop(self) -> None:
        with self._lock:
            if self._stopped:
                return
            self._stopped = True
            t = self._timer
            self._timer = None
        if t is not None:
            t.cancel()
        try:
            self._server.shutdown()
        except Exception:
            pass
        try:
            self._server.server_close()
        except Exception:
            pass
