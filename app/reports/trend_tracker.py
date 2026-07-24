"""
TrendTracker — Phase 9.

Persists per-run metric snapshots to a JSON history file and computes
delta metrics vs the previous run.

History file format (JSONL append):
  Each line is a JSON object: { "run_id": ..., "generated_at": ..., "metrics": {...}, "cve_ids": [...] }

Delta report:
  - new_cves:      CVEs present in current run but not previous
  - resolved_cves: CVEs present in previous run but gone from current
  - regression:    CVEs that were FIXED in previous run but reappear now
  - fix_rate_delta: change in fix_rate vs previous run

Design:
  - History file is append-only (JSONL), max 100 entries kept before rotation.
  - All I/O is isolated to TrendTracker so the rest of the system stays testable.
  - If the history file doesn't exist, the first run creates it.
"""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from app.reports.metrics import RunMetrics


# ---------------------------------------------------------------------------
# HistoryEntry / TrendDelta
# ---------------------------------------------------------------------------

@dataclass
class HistoryEntry:
    """One row in the run-history file."""
    run_id:       str
    generated_at: str
    metrics:      dict
    cve_ids:      list[str]        # all CVE IDs found in this run
    fixed_cves:   list[str]        # CVEs verified as FIXED in this run


@dataclass
class TrendDelta:
    """
    Delta between the current run and the most recent previous run.

    Attributes:
        has_previous:      False when this is the first recorded run.
        new_cves:          CVEs in current run not seen in previous run.
        resolved_cves:     CVEs in previous run not present in current run.
        regression_cves:   CVEs previously FIXED but now reappearing.
        fix_rate_delta:    fix_rate(current) - fix_rate(previous).
        mean_cvss_delta:   mean_cvss(current) - mean_cvss(previous).
    """
    has_previous:    bool
    new_cves:        list[str] = field(default_factory=list)
    resolved_cves:   list[str] = field(default_factory=list)
    regression_cves: list[str] = field(default_factory=list)
    fix_rate_delta:  Optional[float] = None
    mean_cvss_delta: Optional[float] = None

    @property
    def regression_detected(self) -> bool:
        return bool(self.regression_cves)

    def as_dict(self) -> dict:
        return {
            "has_previous":    self.has_previous,
            "new_cves":        self.new_cves,
            "resolved_cves":   self.resolved_cves,
            "regression_cves": self.regression_cves,
            "fix_rate_delta":  round(self.fix_rate_delta, 4) if self.fix_rate_delta is not None else None,
            "mean_cvss_delta": round(self.mean_cvss_delta, 2) if self.mean_cvss_delta is not None else None,
        }

    def as_markdown(self) -> str:
        """Render trend delta as a Markdown block."""
        lines = ["## Trend vs Previous Run", ""]
        if not self.has_previous:
            lines.append("> First recorded run — no previous data to compare.")
            return "\n".join(lines)

        def _sign(n: float) -> str:
            return f"+{n:.2f}" if n >= 0 else f"{n:.2f}"

        if self.fix_rate_delta is not None:
            lines.append(f"- Fix rate change: **{_sign(self.fix_rate_delta * 100)}%**")
        if self.mean_cvss_delta is not None:
            lines.append(f"- Mean CVSS change: **{_sign(self.mean_cvss_delta)}**")

        if self.new_cves:
            lines.append(f"- New CVEs detected: **{len(self.new_cves)}** "
                         f"({', '.join(self.new_cves[:5])}"
                         f"{'...' if len(self.new_cves) > 5 else ''})")
        if self.resolved_cves:
            lines.append(f"- CVEs resolved since last run: **{len(self.resolved_cves)}**")
        if self.regression_cves:
            lines.append(
                f"- **[!] REGRESSION: {len(self.regression_cves)} CVE(s) reappeared "
                f"after being previously fixed:** "
                f"{', '.join(self.regression_cves[:5])}"
            )

        return "\n".join(lines)


# ---------------------------------------------------------------------------
# TrendTracker
# ---------------------------------------------------------------------------

class TrendTracker:
    """
    Appends run metrics to a JSONL history file and computes deltas.

    Args:
        history_path: Path to the JSONL history file.
                      Created automatically if it doesn't exist.
        max_entries:  Maximum number of entries to keep (oldest dropped). Default 100.
    """

    DEFAULT_PATH = "reports/.vulnfix_history.jsonl"

    def __init__(
        self,
        history_path: Optional[str | Path] = None,
        max_entries: int = 100,
    ) -> None:
        self.history_path = Path(history_path or self.DEFAULT_PATH)
        self.max_entries  = max_entries

    # ------------------------------------------------------------------ #
    # Public API
    # ------------------------------------------------------------------ #

    def record(
        self,
        metrics:    RunMetrics,
        cve_ids:    list[str],
        fixed_cves: list[str],
        run_id:     Optional[str] = None,
    ) -> HistoryEntry:
        """
        Append this run to the history file.

        Args:
            metrics:    The RunMetrics for this run.
            cve_ids:    All CVE IDs found in this run.
            fixed_cves: CVE IDs that were verified as FIXED.
            run_id:     Optional run identifier (auto-generated if None).

        Returns:
            The HistoryEntry that was written.
        """
        entry = HistoryEntry(
            run_id=run_id or str(uuid.uuid4())[:8],
            generated_at=datetime.now(timezone.utc).isoformat(),
            metrics=metrics.as_dict(),
            cve_ids=sorted(set(cve_ids)),
            fixed_cves=sorted(set(fixed_cves)),
        )
        self._append(entry)
        return entry

    def delta(
        self,
        current_metrics:    RunMetrics,
        current_cve_ids:    list[str],
        current_fixed_cves: list[str],
    ) -> TrendDelta:
        """
        Compute a TrendDelta by comparing the current run to the most
        recent entry in the history file.

        This is designed to be called BEFORE record() so the previous
        run is still the most recent entry. Call record() after delta().

        Returns:
            TrendDelta. has_previous=False if no history exists.
        """
        history = self._load()

        if not history:
            return TrendDelta(has_previous=False)

        prev = history[-1]
        prev_cves      = set(prev.cve_ids)
        prev_fixed     = set(prev.fixed_cves)
        curr_cves      = set(current_cve_ids)
        curr_fixed     = set(current_fixed_cves)

        new_cves      = sorted(curr_cves - prev_cves)
        resolved_cves = sorted(prev_cves - curr_cves)
        # Regression: was fixed before, now re-appears in current run
        regression    = sorted(prev_fixed & curr_cves - curr_fixed)

        prev_fix_rate = prev.metrics.get("fix_rate")
        fix_rate_delta = (
            current_metrics.fix_rate - prev_fix_rate
            if prev_fix_rate is not None else None
        )

        prev_cvss = prev.metrics.get("mean_cvss")
        curr_cvss = current_metrics.mean_cvss
        cvss_delta = (
            curr_cvss - prev_cvss
            if (prev_cvss is not None and curr_cvss is not None) else None
        )

        return TrendDelta(
            has_previous=True,
            new_cves=new_cves,
            resolved_cves=resolved_cves,
            regression_cves=regression,
            fix_rate_delta=fix_rate_delta,
            mean_cvss_delta=cvss_delta,
        )

    def load_history(self) -> list[HistoryEntry]:
        """Return all history entries, oldest first."""
        return self._load()

    # ------------------------------------------------------------------ #
    # Internal helpers
    # ------------------------------------------------------------------ #

    def _load(self) -> list[HistoryEntry]:
        """Load all entries from the JSONL file."""
        if not self.history_path.exists():
            return []
        entries: list[HistoryEntry] = []
        try:
            for line in self.history_path.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line:
                    continue
                data = json.loads(line)
                entries.append(HistoryEntry(
                    run_id=data.get("run_id", ""),
                    generated_at=data.get("generated_at", ""),
                    metrics=data.get("metrics", {}),
                    cve_ids=data.get("cve_ids", []),
                    fixed_cves=data.get("fixed_cves", []),
                ))
        except Exception:
            return []
        return entries

    def _append(self, entry: HistoryEntry) -> None:
        """Append *entry* to the history file, pruning old entries."""
        history = self._load()
        history.append(entry)

        # Prune to max_entries
        if len(history) > self.max_entries:
            history = history[-self.max_entries:]

        self.history_path.parent.mkdir(parents=True, exist_ok=True)

        lines = [
            json.dumps({
                "run_id":       e.run_id,
                "generated_at": e.generated_at,
                "metrics":      e.metrics,
                "cve_ids":      e.cve_ids,
                "fixed_cves":   e.fixed_cves,
            })
            for e in history
        ]
        self.history_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
