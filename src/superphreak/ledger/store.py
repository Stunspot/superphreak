"""SQLite WAL Evidence Ledger supporting summary-first paging, drift snapshots, and transactions."""

from __future__ import annotations

import json
import os
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from superphreak.domain.errors import ErrorCategory, SuperPhreakError
from superphreak.domain.evidence import ClaimBasis, CoverageStatus, EvidenceRecord


def default_state_dir() -> Path:
    env = os.environ.get("SUPERPHREAK_HOME", "").strip()
    if env:
        return Path(env).expanduser().resolve()
    return (Path.home() / ".superphreak").resolve()


class EvidenceLedger:
    """Retains complete Evidence records locally so CLI, MCP, and Deck can page safely."""

    def __init__(self, state_dir: Path | None = None) -> None:
        self.state_dir = (state_dir or default_state_dir()).resolve()
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.state_dir / "ledger.sqlite3"
        self.feeds_dir = self.state_dir / "feeds"
        self.transactions_dir = self.state_dir / "transactions"
        self.profiles_dir = self.state_dir / "profiles"
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA busy_timeout=15000")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def count_evidence(self) -> int:
        with self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS c FROM evidence").fetchone()
        return int(row["c"]) if row else 0

    def count_transactions(self) -> int:
        with self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS c FROM transactions").fetchone()
        return int(row["c"]) if row else 0

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS evidence (
                    evidence_id TEXT PRIMARY KEY,
                    content_sha256 TEXT NOT NULL,
                    captured_at TEXT NOT NULL,
                    operation TEXT NOT NULL,
                    subject_kind TEXT,
                    subject_id TEXT,
                    coverage TEXT NOT NULL,
                    mutates_target INTEGER NOT NULL,
                    payload_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_evidence_captured ON evidence(captured_at DESC);
                CREATE INDEX IF NOT EXISTS idx_evidence_op ON evidence(operation);

                CREATE TABLE IF NOT EXISTS snapshots (
                    snapshot_id TEXT PRIMARY KEY,
                    device_id TEXT NOT NULL,
                    os TEXT NOT NULL,
                    captured_at TEXT NOT NULL,
                    state_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_snapshots_dev ON snapshots(device_id, captured_at DESC);

                CREATE TABLE IF NOT EXISTS transactions (
                    tx_id TEXT PRIMARY KEY,
                    device_id TEXT NOT NULL,
                    os TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    undo_dir TEXT NOT NULL,
                    plan_json TEXT NOT NULL,
                    results_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_tx_created ON transactions(created_at DESC);
                """
            )

    def save_evidence(self, record: EvidenceRecord) -> EvidenceRecord:
        subj = record.subject or {}
        subj_kind = str(subj.get("kind") or "")
        subj_id = str(subj.get("serial") or subj.get("udid") or subj.get("path") or subj.get("device_id") or "")
        payload = json.dumps(record.to_dict(include_raw=False), ensure_ascii=False)
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO evidence
                (evidence_id, content_sha256, captured_at, operation, subject_kind, subject_id, coverage, mutates_target, payload_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.evidence_id,
                    record.content_sha256,
                    record.captured_at,
                    record.operation,
                    subj_kind,
                    subj_id,
                    record.coverage.value,
                    1 if record.mutates_target else 0,
                    payload,
                ),
            )
        return record

    def get_evidence(self, evidence_id: str) -> EvidenceRecord:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT payload_json FROM evidence WHERE evidence_id = ?", (evidence_id,)
            ).fetchone()
        if not row:
            raise SuperPhreakError(
                category=ErrorCategory.EVIDENCE_NOT_FOUND,
                operation="ledger.get_evidence",
                message=f"Evidence record '{evidence_id}' not found in local ledger.",
            )
        data = json.loads(row["payload_json"])
        return EvidenceRecord(
            evidence_id=data["evidence_id"],
            content_sha256=data["content_sha256"],
            captured_at=data["captured_at"],
            operation=data["operation"],
            subject=data["subject"],
            producer=data["producer"],
            claim_basis=ClaimBasis(data["claim_basis"]),
            coverage=CoverageStatus(data["coverage"]),
            mutates_target=bool(data["mutates_target"]),
            normalized_result=data["normalized_result"],
            limitations=list(data.get("limitations") or []),
            unknowns=list(data.get("unknowns") or []),
        )

    def list_evidence(
        self, *, limit: int = 25, operation: str | None = None
    ) -> list[dict[str, Any]]:
        limit = max(1, min(200, int(limit)))
        with self._connect() as conn:
            if operation:
                rows = conn.execute(
                    """
                    SELECT evidence_id, content_sha256, captured_at, operation, subject_kind, subject_id, coverage, mutates_target
                    FROM evidence WHERE operation = ? ORDER BY captured_at DESC LIMIT ?
                    """,
                    (operation, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT evidence_id, content_sha256, captured_at, operation, subject_kind, subject_id, coverage, mutates_target
                    FROM evidence ORDER BY captured_at DESC LIMIT ?
                    """,
                    (limit,),
                ).fetchall()
        return [
            {
                "evidence_id": r["evidence_id"],
                "content_sha256": r["content_sha256"],
                "captured_at": r["captured_at"],
                "operation": r["operation"],
                "subject_kind": r["subject_kind"],
                "subject_id": r["subject_id"],
                "coverage": r["coverage"],
                "mutates_target": bool(r["mutates_target"]),
            }
            for r in rows
        ]

    def inspect_view(
        self,
        evidence_id: str,
        *,
        collection: str | None = None,
        offset: int = 0,
        limit: int = 25,
        query: str | None = None,
    ) -> dict[str, Any]:
        """Page or filter a retained Evidence collection without re-running the underlying tool."""
        rec = self.get_evidence(evidence_id)
        if not collection:
            return rec.to_summary(max_list_items=limit)
        if collection not in rec.normalized_result:
            raise SuperPhreakError(
                category=ErrorCategory.INVALID_REQUEST,
                operation="ledger.inspect_view",
                message=f"Collection '{collection}' not present in Evidence '{evidence_id}'. Available keys: {sorted(rec.normalized_result)}",
            )
        val = rec.normalized_result[collection]
        if not isinstance(val, list):
            return {
                "parent_evidence_id": rec.evidence_id,
                "collection": collection,
                "value": val,
            }
        items = val
        if query:
            q = query.lower()
            items = [it for it in items if q in json.dumps(it, default=str).lower()]
        total = len(items)
        start = max(0, int(offset))
        end = start + max(1, min(200, int(limit)))
        return {
            "parent_evidence_id": rec.evidence_id,
            "content_sha256": rec.content_sha256,
            "operation": rec.operation,
            "collection": collection,
            "query": query,
            "total_matching": total,
            "offset": start,
            "limit": end - start,
            "has_more": end < total,
            "items": items[start:end],
        }

    def save_snapshot(self, *, snapshot_id: str, device_id: str, os_name: str, state: dict[str, Any]) -> dict[str, Any]:
        ts = datetime.now(timezone.utc).isoformat(timespec="seconds")
        with self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO snapshots (snapshot_id, device_id, os, captured_at, state_json) VALUES (?, ?, ?, ?, ?)",
                (snapshot_id, device_id, os_name, ts, json.dumps(state, ensure_ascii=False)),
            )
        return {"snapshot_id": snapshot_id, "device_id": device_id, "os": os_name, "captured_at": ts}

    def get_latest_snapshot(self, device_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT snapshot_id, device_id, os, captured_at, state_json FROM snapshots WHERE device_id = ? ORDER BY captured_at DESC LIMIT 1",
                (device_id,),
            ).fetchone()
        if not row:
            return None
        return {
            "snapshot_id": row["snapshot_id"],
            "device_id": row["device_id"],
            "os": row["os"],
            "captured_at": row["captured_at"],
            "state": json.loads(row["state_json"]),
        }

    def save_transaction(
        self,
        *,
        tx_id: str,
        device_id: str,
        os_name: str,
        status: str,
        undo_dir: Path,
        plan: dict[str, Any],
        results: list[dict[str, Any]],
    ) -> dict[str, Any]:
        ts = datetime.now(timezone.utc).isoformat(timespec="seconds")
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO transactions
                (tx_id, device_id, os, status, created_at, undo_dir, plan_json, results_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    tx_id,
                    device_id,
                    os_name,
                    status,
                    ts,
                    str(undo_dir),
                    json.dumps(plan, ensure_ascii=False),
                    json.dumps(results, ensure_ascii=False),
                ),
            )
        return {
            "tx_id": tx_id,
            "device_id": device_id,
            "os": os_name,
            "status": status,
            "created_at": ts,
            "undo_dir": str(undo_dir),
        }

    def get_transaction(self, tx_id: str) -> dict[str, Any]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT tx_id, device_id, os, status, created_at, undo_dir, plan_json, results_json FROM transactions WHERE tx_id = ?",
                (tx_id,),
            ).fetchone()
        if not row:
            raise SuperPhreakError(
                category=ErrorCategory.EVIDENCE_NOT_FOUND,
                operation="ledger.get_transaction",
                message=f"Transaction '{tx_id}' not found in local ledger.",
            )
        return {
            "tx_id": row["tx_id"],
            "device_id": row["device_id"],
            "os": row["os"],
            "status": row["status"],
            "created_at": row["created_at"],
            "undo_dir": row["undo_dir"],
            "plan": json.loads(row["plan_json"]),
            "results": json.loads(row["results_json"]),
        }

    def list_transactions(self, *, limit: int = 25) -> list[dict[str, Any]]:
        limit = max(1, min(200, int(limit)))
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT tx_id, device_id, os, status, created_at, undo_dir FROM transactions ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]
