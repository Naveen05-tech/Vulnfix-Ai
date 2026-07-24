"""
MetricsCollector — Phase 9.

Computes quantitative metrics from a completed agent run + verification results.

Metrics computed:
  - fix_rate:             fraction of executed plans that were verified FIXED
  - rollback_rate:        fraction of executed plans that were rolled back
  - mean_severity_score:  average CVSS score across all findings
  - severity_dist:        count per severity bucket (CRITICAL/HIGH/MEDIUM/LOW)
  - cloud_breakdown:      per-cloud finding / fix / rollback counts
  - retry_usage:          total re-scan retries performed across all verifications
  - mttr_estimate_mins:   rough MTTR estimate based on retry and execution timing
                          (estimated — real MTTR requires wall-clock timing hooks)
  - approval_backlog:     number of plans awaiting human approval (policy gate)
  - no_fix_ratio:         fraction of findings with no fix available

All metrics are computed from the data already present in the report —
no additional I/O or network calls.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from app.reports.report import RemediationReport, FindingRecord


# ---------------------------------------------------------------------------
# RunMetrics
# ---------------------------------------------------------------------------

@dataclass
class RunMetrics:
    """
    Computed metrics for a single agent run.

    Attributes:
        total_findings:       Total CVE findings across all VMs.
        total_executed:       Plans that were executed (not dry-run / skipped).
        fix_rate:             Fraction of executed plans verified as FIXED.
        rollback_rate:        Fraction of executed plans that were rolled back.
        no_fix_ratio:         Fraction of all findings with no fix available.
        approval_backlog:     Count of plans gated on human approval.
        mean_cvss:            Mean CVSS score across findings that have a score.
        severity_dist:        {severity: count} e.g. {"CRITICAL": 2, "HIGH": 4}
        cloud_breakdown:      {cloud: {"findings": N, "fixed": N, "rolled_back": N}}
        retry_usage:          Total re-scan retries across all verifications.
        policy_gate_rate:     Fraction of all findings blocked by policy (DENY or REQUIRE_APPROVAL).
    """
    total_findings:    int
    total_executed:    int
    fix_rate:          float
    rollback_rate:     float
    no_fix_ratio:      float
    approval_backlog:  int
    mean_cvss:         Optional[float]
    severity_dist:     dict[str, int]            = field(default_factory=dict)
    cloud_breakdown:   dict[str, dict[str, int]] = field(default_factory=dict)
    retry_usage:       int                       = 0
    policy_gate_rate:  float                     = 0.0

    def as_dict(self) -> dict:
        return {
            "total_findings":    self.total_findings,
            "total_executed":    self.total_executed,
            "fix_rate":          round(self.fix_rate, 4),
            "rollback_rate":     round(self.rollback_rate, 4),
            "no_fix_ratio":      round(self.no_fix_ratio, 4),
            "approval_backlog":  self.approval_backlog,
            "mean_cvss":         round(self.mean_cvss, 2) if self.mean_cvss is not None else None,
            "severity_dist":     self.severity_dist,
            "cloud_breakdown":   self.cloud_breakdown,
            "retry_usage":       self.retry_usage,
            "policy_gate_rate":  round(self.policy_gate_rate, 4),
        }

    def as_markdown_table(self) -> str:
        """Render key metrics as a Markdown table."""
        fix_pct      = f"{self.fix_rate * 100:.1f}%"
        rollback_pct = f"{self.rollback_rate * 100:.1f}%"
        no_fix_pct   = f"{self.no_fix_ratio * 100:.1f}%"
        gate_pct     = f"{self.policy_gate_rate * 100:.1f}%"
        cvss_str     = f"{self.mean_cvss:.1f}" if self.mean_cvss is not None else "N/A"

        rows = [
            f"| Fix rate          | {fix_pct} ({self.total_executed} executed) |",
            f"| Rollback rate     | {rollback_pct} |",
            f"| No-fix ratio      | {no_fix_pct} |",
            f"| Policy gate rate  | {gate_pct} |",
            f"| Approval backlog  | {self.approval_backlog} plans |",
            f"| Mean CVSS         | {cvss_str} |",
            f"| Retry usage       | {self.retry_usage} re-scans |",
        ]

        sev_rows = " / ".join(
            f"{k}:{v}" for k, v in sorted(self.severity_dist.items())
        )
        rows.append(f"| Severity dist     | {sev_rows} |")

        for cloud, counts in self.cloud_breakdown.items():
            rows.append(
                f"| {cloud.upper()} breakdown  | "
                f"findings={counts.get('findings', 0)} "
                f"fixed={counts.get('fixed', 0)} "
                f"rolled_back={counts.get('rolled_back', 0)} |"
            )

        header = "| Metric | Value |\n|--------|-------|"
        return header + "\n" + "\n".join(rows)


# ---------------------------------------------------------------------------
# MetricsCollector
# ---------------------------------------------------------------------------

class MetricsCollector:
    """
    Computes RunMetrics from a RemediationReport.

    Usage:
        collector = MetricsCollector()
        metrics   = collector.collect(report)
        print(metrics.as_markdown_table())

    Optionally pass verification_results to capture retry_usage.
    """

    def collect(
        self,
        report: RemediationReport,
        verifications: Optional[list] = None,   # list[VerificationResult]
    ) -> RunMetrics:
        """
        Compute metrics from *report*.

        Args:
            report:        The RemediationReport built by ReportGenerator.
            verifications: Optional list of VerificationResult for retry counts.

        Returns:
            A RunMetrics dataclass.
        """
        findings = report.findings
        n        = len(findings)

        # ── Counts ──────────────────────────────────────────────────────
        executed    = [f for f in findings if f.exec_status not in
                       ("PENDING", "NOT_RUN", "SKIPPED", "AWAITING_APPROVAL")]
        fixed       = [f for f in executed if f.exec_status == "FIXED"]
        rolled_back = [f for f in findings if f.rolled_back]
        no_fix      = [f for f in findings if f.action == "NO_FIX_AVAILABLE"]
        approval_bl = [f for f in findings if f.exec_status == "AWAITING_APPROVAL"
                       or f.policy_decision == "REQUIRE_APPROVAL"]
        gated       = [f for f in findings if f.policy_decision in ("REQUIRE_APPROVAL", "DENY")]

        n_exec   = len(executed)
        fix_rate      = len(fixed) / n_exec if n_exec else 0.0
        rollback_rate = len(rolled_back) / n_exec if n_exec else 0.0
        no_fix_ratio  = len(no_fix) / n if n else 0.0
        gate_rate     = len(gated) / n if n else 0.0

        # ── Severity distribution ────────────────────────────────────────
        sev_dist: dict[str, int] = {}
        for f in findings:
            sev = f.severity.upper() if f.severity else "UNKNOWN"
            sev_dist[sev] = sev_dist.get(sev, 0) + 1

        # ── Mean CVSS ───────────────────────────────────────────────────
        scores = [f.cvss_score for f in findings if f.cvss_score is not None]
        mean_cvss = sum(scores) / len(scores) if scores else None

        # ── Cloud breakdown ──────────────────────────────────────────────
        cloud_bd: dict[str, dict[str, int]] = {}
        for f in findings:
            cloud = (f.cloud or "unknown").lower()
            if cloud not in cloud_bd:
                cloud_bd[cloud] = {"findings": 0, "fixed": 0, "rolled_back": 0}
            cloud_bd[cloud]["findings"] += 1
            if f.exec_status == "FIXED":
                cloud_bd[cloud]["fixed"] += 1
            if f.rolled_back:
                cloud_bd[cloud]["rolled_back"] += 1

        # ── Retry usage (from verification results) ──────────────────────
        retry_usage = 0
        if verifications:
            retry_usage = sum(
                getattr(vr, "retry_count", 0) for vr in verifications
            )

        return RunMetrics(
            total_findings=n,
            total_executed=n_exec,
            fix_rate=fix_rate,
            rollback_rate=rollback_rate,
            no_fix_ratio=no_fix_ratio,
            approval_backlog=len(approval_bl),
            mean_cvss=mean_cvss,
            severity_dist=sev_dist,
            cloud_breakdown=cloud_bd,
            retry_usage=retry_usage,
            policy_gate_rate=gate_rate,
        )
