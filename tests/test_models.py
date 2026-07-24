"""
Phase 1 unit tests — data models and business logic.

Run with:
    pytest tests/ -v
    pytest tests/ -v --cov=app --cov-report=term-missing
"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from app.models.vulnerability import (
    Cloud,
    RemediationPlan,
    RemediationResult,
    RemediationStatus,
    Severity,
    Vulnerability,
)
from app.agent.planner import RemediationPlanner
from app.agent.validator import PolicyDecision, PolicyValidator


# ===========================================================================
# Vulnerability model tests
# ===========================================================================

class TestVulnerabilityModel:
    """Tests for the Vulnerability Pydantic model."""

    def _make_vuln(self, **overrides) -> Vulnerability:
        defaults = dict(
            cloud=Cloud.AWS,
            vm_id="i-0abc123",
            os="ubuntu",
            cve="CVE-2024-0001",
            package="openssl",
            installed_version="3.0.2",
            fixed_version="3.0.3",
            severity=Severity.HIGH,
        )
        defaults.update(overrides)
        return Vulnerability(**defaults)

    def test_valid_vulnerability(self):
        v = self._make_vuln()
        assert v.cve == "CVE-2024-0001"
        assert v.severity == Severity.HIGH
        assert v.cloud == Cloud.AWS

    def test_severity_enum_values(self):
        for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]:
            v = self._make_vuln(severity=sev)
            assert v.severity == sev  # use_enum_values=True returns str

    def test_cloud_enum_values(self):
        for cloud in [Cloud.AWS, Cloud.GCP, Cloud.LOCAL]:
            v = self._make_vuln(cloud=cloud)
            assert v.cloud == cloud

    def test_optional_fixed_version_is_none(self):
        v = self._make_vuln(fixed_version=None)
        assert v.fixed_version is None

    def test_cvss_score_bounds(self):
        # Valid boundary values
        v_low = self._make_vuln(cvss_score=0.0)
        assert v_low.cvss_score == 0.0

        v_high = self._make_vuln(cvss_score=10.0)
        assert v_high.cvss_score == 10.0

    def test_cvss_score_out_of_range_raises(self):
        with pytest.raises(ValidationError):
            self._make_vuln(cvss_score=10.1)

        with pytest.raises(ValidationError):
            self._make_vuln(cvss_score=-0.1)

    def test_missing_required_fields_raises(self):
        with pytest.raises(ValidationError):
            Vulnerability(
                cloud=Cloud.AWS,
                vm_id="i-123",
                # os missing
                cve="CVE-2024-0001",
                package="openssl",
                installed_version="3.0.2",
                severity=Severity.HIGH,
            )

    def test_references_defaults_to_empty_list(self):
        v = self._make_vuln()
        assert v.references == []

    def test_model_dump_json(self):
        v = self._make_vuln()
        data = v.model_dump(mode="json")
        assert data["cve"] == "CVE-2024-0001"
        assert "scanned_at" in data


# ===========================================================================
# RemediationPlan model tests
# ===========================================================================

class TestRemediationPlanModel:
    def test_valid_plan(self):
        plan = RemediationPlan(
            action="PACKAGE_UPDATE",
            package="openssl",
            target_version="3.0.3",
            risk="HIGH",
            requires_reboot=False,
            reason="Vendor patch available",
        )
        assert plan.action == "PACKAGE_UPDATE"
        assert plan.requires_reboot is False

    def test_requires_approval_defaults_false(self):
        plan = RemediationPlan(
            action="PACKAGE_UPDATE",
            risk="LOW",
            reason="Test",
        )
        assert plan.requires_approval is False


# ===========================================================================
# Planner tests
# ===========================================================================

class TestRemediationPlanner:
    def _make_vuln(self, severity=Severity.HIGH, fixed_version="3.0.3") -> Vulnerability:
        return Vulnerability(
            cloud=Cloud.AWS,
            vm_id="i-0abc123",
            os="ubuntu",
            cve="CVE-2024-0001",
            package="openssl",
            installed_version="3.0.2",
            fixed_version=fixed_version,
            severity=severity,
        )

    def test_package_update_when_fix_available(self):
        planner = RemediationPlanner()
        vuln = self._make_vuln(fixed_version="3.0.3")
        plan = planner.plan(vuln)
        assert plan.action == "PACKAGE_UPDATE"
        assert plan.package == "openssl"
        assert plan.target_version == "3.0.3"

    def test_no_fix_when_no_fixed_version(self):
        planner = RemediationPlanner()
        vuln = self._make_vuln(fixed_version=None)
        plan = planner.plan(vuln)
        assert plan.action == "NO_FIX_AVAILABLE"

    def test_critical_requires_approval(self):
        planner = RemediationPlanner()
        vuln = self._make_vuln(severity=Severity.CRITICAL)
        plan = planner.plan(vuln)
        assert plan.requires_approval is True

    def test_high_does_not_require_approval(self):
        planner = RemediationPlanner()
        # Use a non-reboot, non-CRITICAL package so approval is NOT needed
        vuln = Vulnerability(
            cloud=Cloud.AWS,
            vm_id="i-0test",
            os="ubuntu",
            cve="CVE-2023-9999",
            package="libncurses6",        # not in reboot list
            installed_version="6.3-2",
            fixed_version="6.3-3",
            severity=Severity.HIGH,
        )
        plan = planner.plan(vuln)
        # PACKAGE_UPDATE + HIGH + non-reboot-pkg → no approval needed
        assert plan.requires_approval is False

    def test_libc6_triggers_reboot_flag(self):
        planner = RemediationPlanner()
        vuln = Vulnerability(
            cloud=Cloud.GCP,
            vm_id="gcp-vm-001",
            os="ubuntu",
            cve="CVE-2023-4911",
            package="libc6",
            installed_version="2.35-0ubuntu3.3",
            fixed_version="2.35-0ubuntu3.4",
            severity=Severity.HIGH,
        )
        plan = planner.plan(vuln)
        assert plan.requires_reboot is True


# ===========================================================================
# Policy validator tests
# ===========================================================================

class TestPolicyValidator:
    def _make_plan(self, action: str, requires_approval: bool = False) -> RemediationPlan:
        return RemediationPlan(
            action=action,
            risk="MEDIUM",
            reason="test",
            requires_approval=requires_approval,
        )

    def test_package_update_is_allowed(self):
        v = PolicyValidator()
        result = v.validate(self._make_plan("PACKAGE_UPDATE"))
        assert result.decision == PolicyDecision.ALLOW

    def test_vm_reboot_requires_approval(self):
        v = PolicyValidator()
        result = v.validate(self._make_plan("VM_REBOOT"))
        assert result.decision == PolicyDecision.REQUIRE_APPROVAL

    def test_service_restart_requires_approval(self):
        v = PolicyValidator()
        result = v.validate(self._make_plan("SERVICE_RESTART"))
        assert result.decision == PolicyDecision.REQUIRE_APPROVAL

    def test_firewall_modify_is_denied(self):
        v = PolicyValidator()
        result = v.validate(self._make_plan("FIREWALL_MODIFY"))
        assert result.decision == PolicyDecision.DENY

    def test_user_modify_is_denied(self):
        v = PolicyValidator()
        result = v.validate(self._make_plan("USER_MODIFY"))
        assert result.decision == PolicyDecision.DENY

    def test_shell_exec_is_denied(self):
        v = PolicyValidator()
        result = v.validate(self._make_plan("SHELL_EXEC"))
        assert result.decision == PolicyDecision.DENY

    def test_unknown_action_is_denied_by_default(self):
        v = PolicyValidator()
        result = v.validate(self._make_plan("DO_SOMETHING_WEIRD"))
        assert result.decision == PolicyDecision.DENY

    def test_no_fix_available_is_allowed(self):
        v = PolicyValidator()
        result = v.validate(self._make_plan("NO_FIX_AVAILABLE"))
        assert result.decision == PolicyDecision.ALLOW

    def test_plan_with_requires_approval_flag_escalates(self):
        v = PolicyValidator()
        # Even a PACKAGE_UPDATE should escalate if planner set requires_approval
        result = v.validate(self._make_plan("PACKAGE_UPDATE", requires_approval=True))
        assert result.decision == PolicyDecision.REQUIRE_APPROVAL


# ===========================================================================
# Scanner stub tests
# ===========================================================================

class TestTrivyScannerStub:
    def test_scan_returns_list_of_vulnerabilities(self):
        from app.scanners.trivy_scanner import TrivyScanner
        scanner = TrivyScanner()
        findings = scanner.scan()
        assert len(findings) > 0
        assert all(isinstance(f, Vulnerability) for f in findings)

    def test_scan_results_are_sorted_by_severity(self):
        from app.scanners.trivy_scanner import TrivyScanner
        scanner = TrivyScanner()
        findings = scanner.scan()
        sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}
        scores = [sev_order.get(f.severity.upper(), 99) for f in findings]
        assert scores == sorted(scores)

    def test_cloud_filter_works(self):
        from app.scanners.trivy_scanner import TrivyScanner
        scanner = TrivyScanner()
        aws_findings = scanner.scan(cloud_filter="aws")
        assert all(f.cloud == "aws" for f in aws_findings)

        gcp_findings = scanner.scan(cloud_filter="gcp")
        assert all(f.cloud == "gcp" for f in gcp_findings)
