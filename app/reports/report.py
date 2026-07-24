"""
Remediation Report Generator — Phase 5.

Produces a structured report after an agent run completes.
Supports two output formats:
  - JSON: machine-readable, suitable for CI pipelines and dashboards
  - Markdown: human-readable, suitable for PR comments and audit trails

Report structure:
  - Run metadata (timestamp, dry-run flag, provider count)
  - Per-VM summary table (findings, plans, execution status)
  - Full finding details with CVE, package, command, decision, outcome
  - Verification results (verified / still-vulnerable / rolled-back)
  - Overall pass/fail status

Usage:
    from app.reports.report import ReportGenerator, ReportFormat
    gen = ReportGenerator()
    report = gen.build(agent_report, verification_results)
    gen.write(report, path="remediation_report.md", fmt=ReportFormat.MARKDOWN)
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Optional

from app.agent.agent import AgentRunReport, VmAnalysisReport
from app.agent.verifier import VerificationResult
from app.models.vulnerability import RemediationStatus


# ---------------------------------------------------------------------------
# Report data model
# ---------------------------------------------------------------------------

class ReportFormat(str, Enum):
    JSON     = "json"
    MARKDOWN = "md"


@dataclass
class FindingRecord:
    """Flattened representation of one CVE finding + its resolution."""
    cloud:            str
    vm_id:            str
    os:               str
    cve:              str
    package:          str
    installed_version: str
    fixed_version:    Optional[str]
    severity:         str
    cvss_score:       Optional[float]
    action:           str
    command:          Optional[str]
    policy_decision:  str
    exec_status:      str
    verified:         bool
    rolled_back:      bool
    snapshot_id:      Optional[str]


@dataclass
class RemediationReport:
    """
    Full run report in a serialisable format.
    Created by ReportGenerator.build() after a complete agent run.
    """
    generated_at:      str              # ISO-8601 UTC
    dry_run:           bool
    total_findings:    int
    total_auto_fix:    int
    total_approval:    int
    total_no_fix:      int
    total_executed:    int
    total_fixed:       int
    total_failed:      int
    total_rolled_back: int
    overall_status:    str             # PASS | FAIL | DRY_RUN | PARTIAL
    findings:          list[FindingRecord] = field(default_factory=list)
    notes:             list[str]       = field(default_factory=list)
    # Phase 9 additions
    metrics:           Optional[dict]  = None   # RunMetrics.as_dict()
    trend_delta:       Optional[dict]  = None   # TrendDelta.as_dict()


# ---------------------------------------------------------------------------
# ReportGenerator
# ---------------------------------------------------------------------------

class ReportGenerator:
    """
    Builds and serialises remediation reports.

    Usage (dry-run, no verifications):
        report = ReportGenerator().build(agent_report)

    Usage (with live execution results):
        report = ReportGenerator().build(agent_report, verifications)
    """

    def build(
        self,
        agent_report: AgentRunReport,
        verifications: Optional[list[VerificationResult]] = None,
        metrics: Optional[object] = None,    # RunMetrics (avoid circular import)
        trend_delta: Optional[object] = None, # TrendDelta
    ) -> RemediationReport:
        """
        Build a RemediationReport from an AgentRunReport and optional
        VerificationResult list.

        Args:
            agent_report:  Output of VulnFixAgent.run().
            verifications: Output of RemediationVerifier.verify_batch().
            metrics:       Optional RunMetrics (Phase 9).
            trend_delta:   Optional TrendDelta (Phase 9).

        Returns:
            A RemediationReport ready to serialize.
        """
        verif_by_cve: dict[str, VerificationResult] = {}
        if verifications:
            for v in verifications:
                if v.plan.vulnerability:
                    key = (v.vm.vm_id, v.plan.vulnerability.cve, v.plan.package)
                    verif_by_cve[str(key)] = v

        findings: list[FindingRecord] = []

        for vm_report in agent_report.vm_reports:
            for vuln, plan, decision, reason in vm_report.plans:
                key = str((vm_report.vm.vm_id, vuln.cve, plan.package))
                vr  = verif_by_cve.get(key)

                findings.append(FindingRecord(
                    cloud=str(vuln.cloud),
                    vm_id=vuln.vm_id,
                    os=vuln.os,
                    cve=vuln.cve,
                    package=vuln.package,
                    installed_version=vuln.installed_version,
                    fixed_version=vuln.fixed_version,
                    severity=str(vuln.severity),
                    cvss_score=vuln.cvss_score,
                    action=plan.action,
                    command=plan.shell_command,
                    policy_decision=decision.value,
                    exec_status=(vr.final_status.value if vr else (
                        "PENDING" if agent_report.dry_run else "NOT_RUN"
                    )),
                    verified=vr.verified if vr else False,
                    rolled_back=vr.rolled_back if vr else False,
                    snapshot_id=vr.snapshot_id if vr else None,
                ))

        total_rolled = sum(1 for f in findings if f.rolled_back)
        total_fixed  = sum(1 for f in findings if f.exec_status == "FIXED")
        total_failed = sum(1 for f in findings if f.exec_status == "FAILED")
        total_exec   = sum(
            1 for f in findings
            if f.exec_status not in ("PENDING", "NOT_RUN", "SKIPPED", "AWAITING_APPROVAL")
        )

        if agent_report.dry_run:
            overall = "DRY_RUN"
        elif total_failed > 0 and total_fixed == 0:
            overall = "FAIL"
        elif total_failed > 0:
            overall = "PARTIAL"
        else:
            overall = "PASS"

        notes: list[str] = []
        if agent_report.dry_run:
            notes.append(
                "This is a DRY RUN. No commands were executed on real VMs. "
                "Add --execute to apply auto-fixable plans."
            )
        if agent_report.total_needs_approval > 0:
            notes.append(
                f"{agent_report.total_needs_approval} plan(s) require human approval "
                "before execution (CRITICAL severity or reboot-required packages)."
            )

        return RemediationReport(
            generated_at=datetime.now(timezone.utc).isoformat(),
            dry_run=agent_report.dry_run,
            total_findings=agent_report.total_findings,
            total_auto_fix=agent_report.total_auto_fixable,
            total_approval=agent_report.total_needs_approval,
            total_no_fix=agent_report.total_no_fix,
            total_executed=total_exec,
            total_fixed=total_fixed,
            total_failed=total_failed,
            total_rolled_back=total_rolled,
            overall_status=overall,
            findings=findings,
            notes=notes,
            metrics=metrics.as_dict() if metrics else None,
            trend_delta=trend_delta.as_dict() if trend_delta else None,
        )

    # ------------------------------------------------------------------ #
    # Serialisation
    # ------------------------------------------------------------------ #

    def to_json(self, report: RemediationReport, indent: int = 2) -> str:
        """Serialize report to a JSON string."""
        def _serial(obj):
            if isinstance(obj, FindingRecord):
                return {
                    "cloud":             obj.cloud,
                    "vm_id":             obj.vm_id,
                    "os":                obj.os,
                    "cve":               obj.cve,
                    "package":           obj.package,
                    "installed_version": obj.installed_version,
                    "fixed_version":     obj.fixed_version,
                    "severity":          obj.severity,
                    "cvss_score":        obj.cvss_score,
                    "action":            obj.action,
                    "command":           obj.command,
                    "policy_decision":   obj.policy_decision,
                    "exec_status":       obj.exec_status,
                    "verified":          obj.verified,
                    "rolled_back":       obj.rolled_back,
                    "snapshot_id":       obj.snapshot_id,
                }
            raise TypeError(f"Unserializable: {type(obj)}")

        data = {
            "generated_at":      report.generated_at,
            "dry_run":           report.dry_run,
            "overall_status":    report.overall_status,
            "summary": {
                "total_findings":    report.total_findings,
                "total_auto_fix":    report.total_auto_fix,
                "total_approval":    report.total_approval,
                "total_no_fix":      report.total_no_fix,
                "total_executed":    report.total_executed,
                "total_fixed":       report.total_fixed,
                "total_failed":      report.total_failed,
                "total_rolled_back": report.total_rolled_back,
            },
            "metrics":     report.metrics,
            "trend_delta": report.trend_delta,
            "notes":       report.notes,
            "findings":    report.findings,
        }
        return json.dumps(data, indent=indent, default=_serial)

    def to_markdown(self, report: RemediationReport) -> str:
        """Serialize report to a Markdown string."""
        status_emoji = {
            "PASS":    "[PASS]",
            "FAIL":    "[FAIL]",
            "PARTIAL": "[PARTIAL]",
            "DRY_RUN": "[DRY-RUN]",
        }.get(report.overall_status, "[?]")

        mode_str = "[DRY-RUN] No changes made" if report.dry_run else "[LIVE] Commands executed on real VMs"

        lines: list[str] = [
            f"# VulnFix AI -- Remediation Report",
            f"",
            f"**Status:** `{report.overall_status}` {status_emoji}  ",
            f"**Generated:** {report.generated_at}  ",
            f"**Mode:** {mode_str}",
            f"",
            f"## Summary",
            f"",
            f"| Metric | Count |",
            f"|--------|-------|",
            f"| Total findings       | {report.total_findings} |",
            f"| Auto-fixable         | {report.total_auto_fix} |",
            f"| Require approval     | {report.total_approval} |",
            f"| No fix available     | {report.total_no_fix} |",
            f"| Executed             | {report.total_executed} |",
            f"| Fixed & verified     | {report.total_fixed} |",
            f"| Failed               | {report.total_failed} |",
            f"| Rolled back          | {report.total_rolled_back} |",
            f"",
        ]

        if report.notes:
            lines += ["## Notes", ""]
            for note in report.notes:
                lines.append(f"> NOTE: {note}")
            lines.append("")

        # Phase 9: Metrics table
        if report.metrics:
            from app.reports.metrics import RunMetrics
            # Reconstruct a RunMetrics to use its as_markdown_table() method
            m = report.metrics
            rm = RunMetrics(
                total_findings=m.get("total_findings", 0),
                total_executed=m.get("total_executed", 0),
                fix_rate=m.get("fix_rate", 0.0),
                rollback_rate=m.get("rollback_rate", 0.0),
                no_fix_ratio=m.get("no_fix_ratio", 0.0),
                approval_backlog=m.get("approval_backlog", 0),
                mean_cvss=m.get("mean_cvss"),
                severity_dist=m.get("severity_dist", {}),
                cloud_breakdown=m.get("cloud_breakdown", {}),
                retry_usage=m.get("retry_usage", 0),
                policy_gate_rate=m.get("policy_gate_rate", 0.0),
            )
            lines += ["## Metrics", "", rm.as_markdown_table(), ""]

        # Phase 9: Trend delta
        if report.trend_delta:
            from app.reports.trend_tracker import TrendDelta
            td = report.trend_delta
            delta = TrendDelta(
                has_previous=td.get("has_previous", False),
                new_cves=td.get("new_cves", []),
                resolved_cves=td.get("resolved_cves", []),
                regression_cves=td.get("regression_cves", []),
                fix_rate_delta=td.get("fix_rate_delta"),
                mean_cvss_delta=td.get("mean_cvss_delta"),
            )
            lines += ["", delta.as_markdown(), ""]

        lines += [
            "## Findings",
            "",
            "| Cloud | VM | CVE | Package | Severity | CVSS | Action | Policy | Status |",
            "|-------|----|-----|---------|----------|------|--------|--------|--------|",
        ]

        status_icons = {
            "FIXED":             "[FIXED]",
            "FAILED":            "[FAILED]",
            "ROLLED_BACK":       "[ROLLED BACK]",
            "PENDING":           "[DRY-RUN]",
            "AWAITING_APPROVAL": "[AWAITING APPROVAL]",
            "SKIPPED":           "[SKIPPED]",
            "NOT_RUN":           "—",
        }
        policy_icons = {
            "ALLOW":            "[AUTO]",
            "REQUIRE_APPROVAL": "[APPROVAL]",
            "DENY":             "[DENIED]",
        }

        for f in report.findings:
            status_str = status_icons.get(f.exec_status, f.exec_status)
            policy_str = policy_icons.get(f.policy_decision, f.policy_decision)
            cvss_str   = f"{f.cvss_score:.1f}" if f.cvss_score else "—"

            lines.append(
                f"| {f.cloud.upper()} | `{f.vm_id[:16]}` | `{f.cve}` | "
                f"`{f.package}` | {f.severity} | {cvss_str} | "
                f"`{f.action}` | {policy_str} | {status_str} |"
            )

        lines += [
            "",
            "---",
            f"*Generated by VulnFix AI — [github.com/vulnfix-ai](https://github.com/vulnfix-ai)*",
        ]

        return "\n".join(lines)

    def write(
        self,
        report: RemediationReport,
        path: str | Path,
        fmt: ReportFormat = ReportFormat.MARKDOWN,
    ) -> Path:
        """
        Write the report to *path*.

        Args:
            report: The RemediationReport to serialize.
            path:   Output file path (created if needed).
            fmt:    ReportFormat.JSON or ReportFormat.MARKDOWN.

        Returns:
            The absolute Path where the report was written.
        """
        out = Path(path)
        out.parent.mkdir(parents=True, exist_ok=True)

        if fmt == ReportFormat.JSON:
            out.write_text(self.to_json(report), encoding="utf-8")
        else:
            out.write_text(self.to_markdown(report), encoding="utf-8")

        return out.resolve()
