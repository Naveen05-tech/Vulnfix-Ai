"""
RunStore — Phase 10.

Thread-safe in-memory store for agent run results, with optional JSONL
persistence to disk so runs survive server restarts.

Design:
  - All state lives in a dict keyed by run_id (UUID4).
  - An asyncio.Lock (or threading.Lock for sync usage) guards mutations.
  - On startup, the server calls RunStore.load_from_disk() to restore runs.
  - On each status update, the store appends/rewrites the JSONL file.

Run lifecycle:
    PENDING -> RUNNING -> DONE | ERROR
"""

from __future__ import annotations

import json
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from app.api.models import RunDetail, RunSummary


_DEFAULT_STORE_PATH = "reports/.run_store.jsonl"


class RunStore:
    """
    Thread-safe registry for all agent runs.

    Usage:
        store = RunStore()
        run_id = store.create()
        store.mark_running(run_id)
        store.mark_done(run_id, overall_result="PASS", metrics={...}, ...)
        run = store.get(run_id)         # RunDetail | None
        runs = store.list_all()         # list[RunSummary]
    """

    def __init__(self, persist_path: Optional[str | Path] = None) -> None:
        self._lock  = threading.Lock()
        self._runs: dict[str, dict] = {}
        self._path  = Path(persist_path or _DEFAULT_STORE_PATH)

    # ------------------------------------------------------------------ #
    # CRUD
    # ------------------------------------------------------------------ #

    def create(self, run_id: Optional[str] = None) -> str:
        """Register a new run. Returns the run_id."""
        rid = run_id or str(uuid.uuid4())
        now = datetime.now(timezone.utc).isoformat()
        entry = {
            "run_id":         rid,
            "started_at":     now,
            "completed_at":   None,
            "status":         "PENDING",
            "overall_result": None,
            "total_findings": 0,
            "total_fixed":    0,
            "total_failed":   0,
            "report_json_path": None,
            "report_md_path":   None,
            "metrics":          None,
            "trend_delta":      None,
            "error":            None,
        }
        with self._lock:
            self._runs[rid] = entry
            self._persist()
        return rid

    def mark_running(self, run_id: str) -> None:
        self._update(run_id, status="RUNNING")

    def mark_done(
        self,
        run_id:         str,
        overall_result: str,
        total_findings: int  = 0,
        total_fixed:    int  = 0,
        total_failed:   int  = 0,
        report_json_path: Optional[str] = None,
        report_md_path:   Optional[str] = None,
        metrics:        Optional[dict]  = None,
        trend_delta:    Optional[dict]  = None,
    ) -> None:
        self._update(
            run_id,
            status="DONE",
            completed_at=datetime.now(timezone.utc).isoformat(),
            overall_result=overall_result,
            total_findings=total_findings,
            total_fixed=total_fixed,
            total_failed=total_failed,
            report_json_path=str(report_json_path) if report_json_path else None,
            report_md_path=str(report_md_path) if report_md_path else None,
            metrics=metrics,
            trend_delta=trend_delta,
        )

    def mark_error(self, run_id: str, error: str) -> None:
        self._update(
            run_id,
            status="ERROR",
            completed_at=datetime.now(timezone.utc).isoformat(),
            error=error,
        )

    def get(self, run_id: str) -> Optional[RunDetail]:
        with self._lock:
            entry = self._runs.get(run_id)
        if entry is None:
            return None
        return RunDetail(**entry)

    def list_all(self, limit: int = 50) -> list[RunSummary]:
        with self._lock:
            entries = list(self._runs.values())
        # newest first
        entries.sort(key=lambda e: e["started_at"], reverse=True)
        return [RunSummary(**e) for e in entries[:limit]]

    # ------------------------------------------------------------------ #
    # Persistence
    # ------------------------------------------------------------------ #

    def load_from_disk(self) -> int:
        """
        Load persisted runs from JSONL file.
        Returns number of runs restored. Safe to call at startup.
        """
        if not self._path.exists():
            return 0
        count = 0
        try:
            for line in self._path.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line:
                    continue
                data = json.loads(line)
                rid  = data.get("run_id")
                if rid:
                    with self._lock:
                        self._runs[rid] = data
                    count += 1
        except Exception:
            pass
        return count

    def _persist(self) -> None:
        """Rewrite the entire store to disk (called under lock)."""
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            lines = [json.dumps(e) for e in self._runs.values()]
            self._path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        except Exception:
            pass   # persistence is best-effort; never crash the server

    def _update(self, run_id: str, **fields) -> None:
        with self._lock:
            if run_id in self._runs:
                self._runs[run_id].update(fields)
                self._persist()
