"""
VulnFix AI Agent — Phase 4/6.

Orchestrates the full Observe -> Analyze -> Plan -> Execute loop.

Phase 4 capabilities:
  - Groups findings by VM for ordered per-VM remediation
  - Runs plans through PolicyValidator before any execution
  - Dry-run mode (default) prints exactly what WOULD happen
  - Live mode routes commands to the correct cloud executor
  - Returns structured RemediationResult records for reporting

Phase 6 upgrade:
  - Optional LlmAdvisor provides per-CVE analysis, mitigation hints,
    approval-request drafts, and an executive run summary.
  - LLM is advisory-only: NEVER generates shell commands for execution.
  - Graceful stub mode when GEMINI_API_KEY is absent.

Phase 8 upgrade:
  - Add post-fix verification (re-scan) and automatic rollback on failure
"""

from __future__ import annotations

import logging
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Optional

from app.agent.executor import RemediationExecutor
from app.agent.planner import RemediationPlanner
from app.agent.validator import PolicyDecision, PolicyValidator
from app.cloud.base import CloudProvider, VMInfo
from app.models.vulnerability import (
    RemediationPlan,
    RemediationResult,
    RemediationStatus,
    Vulnerability,
)
from app.scanners.trivy_scanner import TrivyScanner

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Per-VM analysis report
# ---------------------------------------------------------------------------

@dataclass
class VmAnalysisReport:
    """
    Full analysis for a single VM: findings, plans, and policy decisions.
    Produced by VulnFixAgent.analyze() for one VM.

    Phase 6: llm_insights maps cve -> LLM advisory text (empty if LLM disabled).
    """
    vm: VMInfo
    findings: list[Vulnerability]
    plans: list[tuple[Vulnerability, RemediationPlan, PolicyDecision, str]]
    # ^^ (vulnerability, plan, decision, decision_reason)
    llm_insights: dict[str, str] = field(default_factory=dict)
    # ^^ cve_id -> advisory text from LlmAdvisor (empty string if stub/disabled)

    @property
    def auto_fixable(self) -> list[tuple[Vulnerability, RemediationPlan]]:
        """Plans that are cleared for automatic execution."""
        return [
            (v, p) for v, p, dec, _ in self.plans
            if dec == PolicyDecision.ALLOW and p.action != "NO_FIX_AVAILABLE"
        ]

    @property
    def needs_approval(self) -> list[tuple[Vulnerability, RemediationPlan]]:
        """Plans that require human sign-off."""
        return [
            (v, p) for v, p, dec, _ in self.plans
            if dec == PolicyDecision.REQUIRE_APPROVAL
        ]

    @property
    def no_fix(self) -> list[Vulnerability]:
        """Vulnerabilities with no available fix."""
        return [v for v, p, _, _ in self.plans if p.action == "NO_FIX_AVAILABLE"]

    @property
    def denied(self) -> list[tuple[Vulnerability, RemediationPlan, str]]:
        """Plans that were blocked by policy."""
        return [
            (v, p, reason) for v, p, dec, reason in self.plans
            if dec == PolicyDecision.DENY
        ]


@dataclass
class AgentRunReport:
    """
    Full run report returned by VulnFixAgent.run().
    Contains one VmAnalysisReport per VM, plus execution results.

    Phase 6: llm_summary holds the executive summary from LlmAdvisor.
    """
    vm_reports: list[VmAnalysisReport] = field(default_factory=list)
    execution_results: list[RemediationResult] = field(default_factory=list)
    dry_run: bool = True
    llm_summary: str = ""   # Executive summary from LlmAdvisor (empty if disabled)

    @property
    def total_findings(self) -> int:
        return sum(len(r.findings) for r in self.vm_reports)

    @property
    def total_auto_fixable(self) -> int:
        return sum(len(r.auto_fixable) for r in self.vm_reports)

    @property
    def total_needs_approval(self) -> int:
        return sum(len(r.needs_approval) for r in self.vm_reports)

    @property
    def total_no_fix(self) -> int:
        return sum(len(r.no_fix) for r in self.vm_reports)

    @property
    def fixed_count(self) -> int:
        return sum(
            1 for r in self.execution_results
            if r.status == RemediationStatus.FIXED
        )

    @property
    def failed_count(self) -> int:
        return sum(
            1 for r in self.execution_results
            if r.status == RemediationStatus.FAILED
        )


# ---------------------------------------------------------------------------
# VulnFixAgent
# ---------------------------------------------------------------------------

class VulnFixAgent:
    """
    Top-level orchestrator for VulnFix AI.

    Responsibilities:
      1. Scan all registered cloud VMs for vulnerabilities (via TrivyScanner)
      2. For each finding, build a RemediationPlan (via RemediationPlanner)
      3. Validate each plan through the PolicyValidator
      4. Execute approved plans via RemediationExecutor (dry-run by default)
      5. (Phase 8) Re-scan to verify fix and rollback on failure
    """

    def __init__(
        self,
        providers:     list[CloudProvider],
        scanner:       Optional[TrivyScanner]       = None,
        planner:       Optional[RemediationPlanner] = None,
        validator:     Optional[PolicyValidator]    = None,
        policy_config  = None,   # Optional[PolicyConfig] — builds validator when given
        llm_advisor    = None,   # Optional[LlmAdvisor]
        dry_run:       bool = True,
    ) -> None:
        from app.agent.policy_config import PolicyConfig  # local import avoids circular
        self.providers   = providers
        self.scanner     = scanner or TrivyScanner()
        self.planner     = planner or RemediationPlanner()
        if validator is not None:
            self.validator = validator
        elif policy_config is not None:
            self.validator = PolicyValidator(policy=policy_config)
        else:
            self.validator = PolicyValidator()
        self.llm_advisor = llm_advisor
        self.dry_run     = dry_run

    # ------------------------------------------------------------------ #
    # Scan
    # ------------------------------------------------------------------ #

    def run_scan(self) -> list[Vulnerability]:
        """Scan all registered VMs and return deduplicated findings."""
        findings: list[Vulnerability] = []
        seen: set[tuple] = set()

        for provider in self.providers:
            for vm in provider.list_vms():
                for vuln in self.scanner.scan(vm=vm, provider=provider):
                    key = (vuln.vm_id, vuln.cve, vuln.package)
                    if key not in seen:
                        seen.add(key)
                        findings.append(vuln)

        return findings

    # ------------------------------------------------------------------ #
    # Analyze (scan + plan + validate, no execution)
    # ------------------------------------------------------------------ #

    def analyze(
        self,
        findings: Optional[list[Vulnerability]] = None,
    ) -> list[VmAnalysisReport]:
        """
        Build and validate remediation plans for each finding, grouped by VM.

        Args:
            findings: Pre-existing scan results. If None, performs a live scan.

        Returns:
            One VmAnalysisReport per VM that has findings.
        """
        if findings is None:
            findings = self.run_scan()

        # Group by VM
        by_vm: dict[str, list[Vulnerability]] = defaultdict(list)
        vm_info: dict[str, VMInfo] = {}

        for vuln in findings:
            by_vm[vuln.vm_id].append(vuln)
            if vuln.vm_id not in vm_info:
                # Reconstruct a minimal VMInfo from the vulnerability record
                vm_info[vuln.vm_id] = VMInfo(
                    vm_id=vuln.vm_id,
                    name=vuln.vm_id,
                    cloud=str(vuln.cloud),
                    region="unknown",
                    status="running",
                    os=vuln.os,
                )

        reports: list[VmAnalysisReport] = []

        for vm_id, vm_vulns in by_vm.items():
            vm = vm_info[vm_id]
            plan_pairs = self.planner.plan_all(vm_vulns)

            analyzed: list[tuple[Vulnerability, RemediationPlan, PolicyDecision, str]] = []
            for vuln, plan in plan_pairs:
                result = self.validator.validate(plan, vuln=vuln)   # Phase 7: pass vuln
                analyzed.append((vuln, plan, result.decision, result.reason))
                logger.debug(
                    "vm=%s cve=%s action=%s decision=%s layer=%s tier=%s",
                    vm_id, vuln.cve, plan.action,
                    result.decision.value,
                    getattr(result, "layer", "-"),
                    getattr(result, "env_tier", "-"),
                )

            # Phase 6: LLM advisory enrichment (per-CVE insights)
            llm_insights: dict[str, str] = {}
            if self.llm_advisor is not None:
                for vuln, plan, decision, _ in analyzed:
                    try:
                        if plan.action == "NO_FIX_AVAILABLE":
                            resp = self.llm_advisor.suggest_mitigation(vuln)
                        else:
                            resp = self.llm_advisor.analyze_cve(vuln)
                        llm_insights[vuln.cve] = str(resp)
                    except Exception as exc:
                        logger.warning("LLM advisory failed for %s: %s", vuln.cve, exc)
                        llm_insights[vuln.cve] = f"[LLM unavailable: {exc}]"

            reports.append(VmAnalysisReport(
                vm=vm,
                findings=vm_vulns,
                plans=analyzed,
                llm_insights=llm_insights,
            ))

        return reports

    # ------------------------------------------------------------------ #
    # Execute
    # ------------------------------------------------------------------ #

    def execute(
        self,
        reports: list[VmAnalysisReport],
    ) -> list[RemediationResult]:
        """
        Execute auto-fixable plans from the analysis reports.

        Only plans with PolicyDecision.ALLOW are executed.
        REQUIRE_APPROVAL plans produce AWAITING_APPROVAL results.
        DENY plans are skipped.

        Args:
            reports: Output of self.analyze().

        Returns:
            List of RemediationResult objects.
        """
        all_results: list[RemediationResult] = []

        for report in reports:
            # Find the matching provider for this VM's cloud
            provider = self._provider_for_cloud(report.vm.cloud)
            if provider is None:
                logger.warning(
                    "No provider registered for cloud '%s' — skipping %s",
                    report.vm.cloud, report.vm.vm_id
                )
                continue

            executor = RemediationExecutor(
                provider=provider,
                validator=self.validator,
                dry_run=self.dry_run,
                take_snapshot=True,
            )

            for _vuln, plan, decision, reason in report.plans:
                if decision == PolicyDecision.DENY:
                    logger.info(
                        "Skipping DENIED plan: %s on %s (%s)",
                        plan.action, report.vm.vm_id, reason
                    )
                    continue

                try:
                    result = executor.execute(plan, report.vm)
                    all_results.append(result)
                except Exception as exc:
                    logger.error(
                        "Executor error on %s: %s", report.vm.vm_id, exc
                    )

        return all_results

    # ------------------------------------------------------------------ #
    # Full loop
    # ------------------------------------------------------------------ #

    def run(self) -> AgentRunReport:
        """
        Full agent loop: Scan → Analyze → Execute.

        Returns:
            AgentRunReport with per-VM analysis and execution results.
        """
        logger.info(
            "Agent run starting (dry_run=%s, providers=%d)",
            self.dry_run, len(self.providers)
        )

        findings     = self.run_scan()
        vm_reports   = self.analyze(findings)
        exec_results = self.execute(vm_reports)

        report = AgentRunReport(
            vm_reports=vm_reports,
            execution_results=exec_results,
            dry_run=self.dry_run,
        )

        # Phase 6: LLM executive summary
        if self.llm_advisor is not None:
            try:
                stats = {
                    "total":   report.total_findings,
                    "vms":     len(vm_reports),
                    "auto":    report.total_auto_fixable,
                    "approval": report.total_needs_approval,
                    "no_fix":  report.total_no_fix,
                    "fixed":   report.fixed_count,
                    "failed":  report.failed_count,
                    "rolled_back": 0,
                    "overall_status": "DRY_RUN" if self.dry_run else "LIVE",
                    "dry_run": self.dry_run,
                }
                summary_resp    = self.llm_advisor.summarize_report(stats)
                report.llm_summary = str(summary_resp)
            except Exception as exc:
                logger.warning("LLM summary failed: %s", exc)
                report.llm_summary = f"[LLM summary unavailable: {exc}]"

        logger.info(
            "Agent run complete: findings=%d auto_fix=%d approval=%d fixed=%d failed=%d",
            report.total_findings,
            report.total_auto_fixable,
            report.total_needs_approval,
            report.fixed_count,
            report.failed_count,
        )

        return report

    # ------------------------------------------------------------------ #
    # Internal helpers
    # ------------------------------------------------------------------ #

    def _provider_for_cloud(self, cloud: str) -> Optional[CloudProvider]:
        """Return the first provider matching the given cloud name."""
        cloud_lower = cloud.lower()
        for p in self.providers:
            if p.cloud_name.lower() == cloud_lower:
                return p
        return None
