"""
VulnFix AI Agent — orchestrates the full Observe→Analyze→Plan→Execute loop.

Phase 1: stub only — wires scanner → planner → validator together and
         prints what *would* happen without touching any real infrastructure.
Phase 6: replaces the deterministic planner call with an LLM call and adds
         tool-use / ReAct-style reasoning.
"""

from __future__ import annotations

import json

from app.agent.planner import RemediationPlanner
from app.agent.validator import PolicyDecision, PolicyValidator
from app.cloud.base import CloudProvider
from app.models.vulnerability import RemediationPlan, RemediationResult, RemediationStatus, Vulnerability
from app.scanners.trivy_scanner import TrivyScanner


class VulnFixAgent:
    """
    Top-level orchestrator for VulnFix AI.

    Responsibilities:
        1. Scan cloud VMs for vulnerabilities.
        2. For each finding, ask the planner to build a remediation plan.
        3. Submit the plan to the policy engine.
        4. (Phase 4+) Execute approved plans via the cloud provider.
        5. (Phase 8+) Verify and rollback if needed.
    """

    def __init__(
        self,
        providers: list[CloudProvider],
        scanner: TrivyScanner | None = None,
        planner: RemediationPlanner | None = None,
        validator: PolicyValidator | None = None,
        dry_run: bool = True,
    ) -> None:
        self.providers = providers
        self.scanner = scanner or TrivyScanner()
        self.planner = planner or RemediationPlanner()
        self.validator = validator or PolicyValidator()
        self.dry_run = dry_run  # Phase 4: set to False to execute for real

    # ------------------------------------------------------------------ #
    # Public API
    # ------------------------------------------------------------------ #

    def run_scan(self) -> list[Vulnerability]:
        """Scan all registered VMs and return findings."""
        findings: list[Vulnerability] = []
        for provider in self.providers:
            vms = provider.list_vms()
            for vm in vms:
                vm_findings = self.scanner.scan(vm=vm)
                findings.extend(vm_findings)
        return findings

    def analyze(self, findings: list[Vulnerability]) -> list[tuple[RemediationPlan, str]]:
        """
        Build and validate a remediation plan for each finding.

        Returns:
            List of (plan, decision_reason) tuples.
        """
        results = []
        for vuln in findings:
            plan = self.planner.plan(vuln)
            validation = self.validator.validate(plan)
            results.append((plan, f"{validation.decision.value}: {validation.reason}"))
        return results

    def run(self) -> list[RemediationResult]:
        """
        Full agent loop (Observe → Analyze → Plan → [Execute]).

        In Phase 1 this is a dry run that prints plans without executing.
        """
        findings = self.run_scan()
        analyzed = self.analyze(findings)

        results: list[RemediationResult] = []
        for plan, decision_str in analyzed:
            if self.dry_run:
                status = RemediationStatus.PENDING
                output = f"[DRY RUN] Would execute: {plan.action}"
            else:
                # Phase 4: real execution goes here
                status = RemediationStatus.PENDING
                output = "Execution not yet implemented (Phase 4)"

            results.append(
                RemediationResult(
                    plan=plan,
                    status=status,
                    output=output,
                )
            )
        return results
