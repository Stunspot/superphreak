"""Pure-stdlib offline iOS local backup SMS/iMessage (`Library/SMS/sms.db`) reader and portable exporter.

Reads unencrypted Apple MobileSync backups locally via Manifest.db -> HomeDomain/Library/SMS/sms.db
(strictly read-only SQLite URI mode) to analyze conversation volume, detect expired 2FA/OTP clutter,
search messages locally, and export clean self-contained JSON/CSV/Markdown/HTML archives.
"""

from __future__ import annotations

import csv
import html
import io
import json
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote as url_quote

from superphreak.domain.errors import ErrorCategory, SuperPhreakError
from superphreak.domain.evidence import (
    ClaimBasis,
    CoverageStatus,
    EvidenceRecord,
    compute_sha256_bytes,
    make_evidence,
)

# Apple Core Data epoch offset: 2001-01-01T00:00:00Z in Unix seconds.
_APPLE_EPOCH_OFFSET = 978307200

_OTP_TEXT_RE = re.compile(
    r"(?:\b(?:verification|security|login|sign[- ]?in|auth(?:entication)?|one[- ]?time|2fa|otp|confirm(?:ation)?)\s+(?:code|pin|passcode)\b"
    r"|\bcode\s*(?:is|:)\s*[0-9]{4,8}\b"
    r"|\b[0-9]{4,8}\s+is\s+your\b)",
    re.IGNORECASE,
)
_SHORTCODE_RE = re.compile(r"^[0-9]{4,6}\Z")
_IOS_FILE_ID_RE = re.compile(r"^[0-9a-fA-F]{40}\Z")
_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _neutralize_csv_cell(value: Any) -> str:
    """Prevent CSV/spreadsheet formula injection (DDE/Excel/Calc) on untrusted message text and addresses."""
    s = str(value if value is not None else "")
    if s and s[0] in _CSV_FORMULA_PREFIXES:
        return "'" + s
    return s


def _sqlite_ro_uri(path: Path) -> str:
    """Construct a properly percent-encoded read-only SQLite URI safe against `#` and `?` in folder names."""
    return f"file:{url_quote(path.resolve().as_posix(), safe='/:')}?mode=ro"


def mask_address(address: str) -> str:
    """Mask phone numbers/emails for safe default display (keeps short codes & last 4 digits recognizable)."""
    addr = str(address or "").strip()
    if not addr:
        return "Unknown"
    if _SHORTCODE_RE.match(addr):
        return f"Short Code {addr}"
    if "@" in addr:
        user, dom = addr.split("@", 1)
        head = user[:2] if len(user) > 2 else user[:1]
        return f"{head}***@{dom}"
    digits = "".join(ch for ch in addr if ch.isdigit())
    if len(digits) >= 7:
        return f"***-***-{digits[-4:]}"
    return addr[:24]


def is_otp_message(address: str, body: str) -> bool:
    """Heuristically identify automated one-time 2FA/verification codes."""
    if not body:
        return False
    if _OTP_TEXT_RE.search(body):
        return True
    if _SHORTCODE_RE.match(str(address or "").strip()) and re.search(r"\b[0-9]{4,8}\b", body):
        return True
    return False


def _apple_ts_to_iso(raw_ts: Any) -> tuple[int, str | None]:
    """Convert iOS sms.db date (nanoseconds since 2001 on iOS 11+, seconds on older iOS) to (epoch_ms, iso)."""
    if raw_ts is None:
        return 0, None
    try:
        val = int(raw_ts)
    except (TypeError, ValueError):
        return 0, None
    if val == 0:
        return 0, None
    # Nanoseconds since 2001 are > 10^15
    sec = (val / 1_000_000_000.0) if abs(val) > 10_000_000_000 else float(val)
    unix_sec = sec + _APPLE_EPOCH_OFFSET
    try:
        dt = datetime.fromtimestamp(unix_sec, tz=timezone.utc)
        return int(unix_sec * 1000), dt.strftime("%Y-%m-%d %H:%M")
    except (OSError, OverflowError, ValueError):
        return 0, None


def summarize_messages(
    messages: list[dict[str, Any]],
    *,
    mms_count: int = 0,
    mms_bytes: int = 0,
    source_label: str = "device",
) -> dict[str, Any]:
    """Aggregate normalized message rows into zero-PII-by-default conversation, OTP, and short-code intelligence."""
    threads: dict[str, dict[str, Any]] = {}
    otp_count = 0
    unread_count = 0
    shortcode_msgs = 0

    for m in messages:
        addr = str(m.get("address") or "Unknown")
        raw_tid = str(m.get("thread_id") or "").strip()
        tid = (
            raw_tid
            if (raw_tid and raw_tid != "0")
            else f"anon-{compute_sha256_bytes(addr.encode('utf-8'))[:10]}"
        )
        body = str(m.get("body") or "")
        date_ms = int(m.get("date_ms") or 0)
        date_iso = m.get("date_iso")
        is_read = bool(m.get("read", True))
        is_otp = is_otp_message(addr, body)
        is_short = bool(_SHORTCODE_RE.match(addr.strip()))

        if not is_read:
            unread_count += 1
        if is_otp:
            otp_count += 1
        if is_short:
            shortcode_msgs += 1

        th = threads.get(tid)
        if th is None:
            th = {
                "thread_id": tid,
                "address_masked": mask_address(addr),
                "is_shortcode": is_short,
                "message_count": 0,
                "unread_count": 0,
                "otp_count": 0,
                "latest_ms": 0,
                "latest_iso": None,
                "earliest_ms": date_ms or 10**18,
            }
            threads[tid] = th
        th["message_count"] += 1
        if not is_read:
            th["unread_count"] += 1
        if is_otp:
            th["otp_count"] += 1
        if date_ms >= th["latest_ms"]:
            th["latest_ms"] = date_ms
            th["latest_iso"] = date_iso
        if date_ms and date_ms < th["earliest_ms"]:
            th["earliest_ms"] = date_ms

    thread_list = sorted(threads.values(), key=lambda x: (-x["message_count"], -x["latest_ms"]))
    automated_threads = [t for t in thread_list if t["is_shortcode"] or t["otp_count"] >= 2]
    for t in thread_list:
        if t["earliest_ms"] == 10**18:
            t["earliest_ms"] = 0

    return {
        "source": source_label,
        "total_sms": len(messages),
        "total_mms": mms_count,
        "mms_mb": round(mms_bytes / (1024 * 1024), 2),
        "thread_count": len(thread_list),
        "unread_count": unread_count,
        "otp_clutter_count": otp_count,
        "shortcode_message_count": shortcode_msgs,
        "automated_thread_count": len(automated_threads),
        "top_threads": thread_list[:35],
        "automated_threads": automated_threads[:25],
    }


def render_sms_export(
    messages: list[dict[str, Any]],
    *,
    fmt: str = "html",
    title: str = "SuperPhreak Local Text Archive",
) -> tuple[bytes, str]:
    """Render local SMS/iMessage records into clean, portable HTML, JSON, CSV, or Markdown."""
    clean_fmt = str(fmt or "html").strip().lower()
    if clean_fmt == "json":
        payload = json.dumps({"title": title, "count": len(messages), "messages": messages}, indent=2, ensure_ascii=False)
        return (payload + "\n").encode("utf-8"), "json"
    if clean_fmt == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf, lineterminator="\n")
        writer.writerow(["id", "thread_id", "date", "direction", "address", "read", "otp", "body"])
        for m in messages:
            writer.writerow(
                [
                    _neutralize_csv_cell(m.get("id", "")),
                    _neutralize_csv_cell(m.get("thread_id", "")),
                    _neutralize_csv_cell(m.get("date_iso", "")),
                    _neutralize_csv_cell(m.get("direction", "in")),
                    _neutralize_csv_cell(m.get("address", "")),
                    m.get("read", True),
                    is_otp_message(str(m.get("address", "")), str(m.get("body", ""))),
                    _neutralize_csv_cell(m.get("body", "")),
                ]
            )
        return buf.getvalue().encode("utf-8"), "csv"
    if clean_fmt == "md":
        lines = [f"# {title}", "", f"- Exported locally: {len(messages)} message(s)", ""]
        for m in messages:
            arrow = "<-" if m.get("direction") == "in" else "->"
            lines.append(f"### [{m.get('date_iso') or '?'}] {arrow} {m.get('address') or 'Unknown'}")
            lines.append("")
            lines.append(str(m.get("body") or ""))
            lines.append("")
        return ("\n".join(lines) + "\n").encode("utf-8"), "md"
    if clean_fmt == "html":
        rows: list[str] = []
        for m in messages:
            d_cls = "in" if m.get("direction") == "in" else "out"
            addr = html.escape(str(m.get("address") or "Unknown"))
            dt = html.escape(str(m.get("date_iso") or ""))
            body = html.escape(str(m.get("body") or "")).replace("\n", "<br>")
            rows.append(
                f'<div class="msg {d_cls}"><div class="meta"><b>{addr}</b><span>{dt}</span></div><div class="body">{body}</div></div>'
            )
        doc = (
            "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'/>"
            f"<title>{html.escape(title)}</title>"
            "<style>body{background:#0c0d0f;color:#ede8dc;font-family:system-ui,sans-serif;max-width:860px;margin:28px auto;padding:0 16px}"
            "h1{font-size:20px;border-bottom:1px solid #2b2e35;padding-bottom:10px}"
            ".msg{margin:10px 0;padding:10px 14px;border-radius:12px;border:1px solid #2a2d34;background:#141619}"
            ".msg.out{border-color:#2589e6;background:#101926;margin-left:48px}"
            ".msg.in{margin-right:48px}.meta{display:flex;justify-content:space-between;font-size:12px;color:#989386;margin-bottom:4px}"
            ".body{font-size:14px;line-height:1.45;white-space:pre-wrap;word-break:break-word}</style></head><body>"
            f"<h1>{html.escape(title)} ({len(messages)} messages)</h1>"
            + "\n".join(rows)
            + "</body></html>\n"
        )
        return doc.encode("utf-8"), "html"

    raise SuperPhreakError(
        category=ErrorCategory.INVALID_REQUEST,
        operation="sms.export",
        message=f"Unsupported export format '{fmt}'. Choose from: html, json, csv, md.",
    )


def inspect_ios_backup_sms(backup_dir: Path, *, limit: int = 2000) -> tuple[EvidenceRecord, list[dict[str, Any]]]:
    """Read `HomeDomain / Library/SMS/sms.db` from an unencrypted local iOS backup (100% read-only)."""
    backup_root = backup_dir.resolve()
    manifest_db = backup_root / "Manifest.db"
    if not manifest_db.exists() or not manifest_db.is_file():
        raise SuperPhreakError(
            category=ErrorCategory.INVALID_REQUEST,
            operation="ios_backup.sms",
            message=f"iOS backup Manifest.db not found in '{backup_dir}'.",
        )
    conn: sqlite3.Connection | None = None
    try:
        conn = sqlite3.connect(_sqlite_ro_uri(manifest_db), uri=True)
        row = conn.execute(
            "SELECT fileID FROM Files WHERE domain = 'HomeDomain' AND relativePath = 'Library/SMS/sms.db' LIMIT 1"
        ).fetchone()
    except sqlite3.Error as exc:
        raise SuperPhreakError(
            category=ErrorCategory.UNREADABLE_OUTPUT,
            operation="ios_backup.sms",
            message=f"Could not read iOS Manifest.db (backup may be encrypted or corrupt): {exc}",
        ) from exc
    finally:
        if conn is not None:
            conn.close()
    if not row or not row[0]:
        raise SuperPhreakError(
            category=ErrorCategory.CAPABILITY_UNAVAILABLE,
            operation="ios_backup.sms",
            message="Library/SMS/sms.db was not found inside this iOS backup (backup may be encrypted or incomplete).",
        )
    file_id = str(row[0]).strip()
    if not _IOS_FILE_ID_RE.match(file_id):
        raise SuperPhreakError(
            category=ErrorCategory.PATH_SAFETY_VIOLATION,
            operation="ios_backup.sms",
            message=f"Refusing unsafe Manifest.db fileID '{file_id!r}' (expected 40-char hex digest).",
        )
    cand_nested = (backup_root / file_id[:2] / file_id).resolve()
    cand_flat = (backup_root / file_id).resolve()
    sms_path = cand_nested if cand_nested.exists() else cand_flat
    if not sms_path.is_relative_to(backup_root):
        raise SuperPhreakError(
            category=ErrorCategory.PATH_SAFETY_VIOLATION,
            operation="ios_backup.sms",
            message="Refusing sms.db path outside iOS backup directory.",
        )
    if not sms_path.exists() or not sms_path.is_file():
        raise SuperPhreakError(
            category=ErrorCategory.CAPABILITY_UNAVAILABLE,
            operation="ios_backup.sms",
            message=f"Referenced sms.db payload '{file_id}' is missing from backup directory.",
        )

    sconn: sqlite3.Connection | None = None
    messages: list[dict[str, Any]] = []
    try:
        sconn = sqlite3.connect(_sqlite_ro_uri(sms_path), uri=True)
        cur = sconn.execute(
            "SELECT m.ROWID, COALESCE(c.ROWID, m.handle_id, 0), COALESCE(h.id, 'Unknown'), m.date, m.is_from_me, m.is_read, COALESCE(m.text, '') "
            "FROM message m "
            "LEFT JOIN handle h ON m.handle_id = h.ROWID "
            "LEFT JOIN chat_message_join cmj ON cmj.message_id = m.ROWID "
            "LEFT JOIN chat c ON c.ROWID = cmj.chat_id "
            "ORDER BY m.date DESC LIMIT ?",
            (max(1, min(10000, int(limit))),),
        )
        for rid, tid, addr, raw_dt, is_me, is_rd, txt in cur.fetchall():
            ms, iso = _apple_ts_to_iso(raw_dt)
            messages.append(
                {
                    "id": str(rid),
                    "thread_id": str(tid),
                    "address": str(addr or "Unknown"),
                    "date_ms": ms,
                    "date_iso": iso,
                    "direction": "out" if int(is_me or 0) == 1 else "in",
                    "read": bool(int(is_rd or 0) == 1 or int(is_me or 0) == 1),
                    "body": str(txt or ""),
                }
            )
    except sqlite3.Error as exc:
        raise SuperPhreakError(
            category=ErrorCategory.UNREADABLE_OUTPUT,
            operation="ios_backup.sms",
            message=f"Could not read iOS sms.db (backup may be encrypted): {exc}",
        ) from exc
    finally:
        if sconn is not None:
            sconn.close()

    summary = summarize_messages(messages, source_label=f"ios_backup:{backup_dir.name}")
    rec = make_evidence(
        operation="ios_backup_sms_audit",
        subject={"kind": "ios_backup", "path": str(backup_dir), "sms_db_sha256": compute_sha256_bytes(sms_path.read_bytes())},
        normalized_result=summary,
        provider="superphreak-ios-sms",
        claim_basis=ClaimBasis.OBSERVED,
        coverage=CoverageStatus.COMPLETE,
        mutates_target=False,
    )
    return rec, messages
