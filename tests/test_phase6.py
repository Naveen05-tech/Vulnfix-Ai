"""
Phase 6 tests — LlmAdvisor.

Tests cover:
  - Stub mode activates when GEMINI_API_KEY is absent
  - analyze_cve returns LlmResponse with text + stub flag
  - suggest_mitigation for NO_FIX_AVAILABLE CVEs
  - draft_approval_request includes VM and plan details
  - summarize_report includes stats
  - LlmResponse __str__ returns text
  - LlmResponse.stub == True in stub mode
  - LlmAdvisor.is_stub and .available properties
  - Mocked live mode: correct prompt sent, response parsed
  - Mocked live mode: API error falls back to error LlmResponse
  - VulnFixAgent.analyze() populates llm_insights when advisor provided
  - VulnFixAgent.analyze() llm_insights empty when advisor is None
  - VulnFixAgent.run() populates llm_summary when advisor provided
  - VulnFixAgent.run() llm_summary empty when advisor is None
  - LLM error in analyze() does not crash agent (graceful degradation)
  - LLM error in run() does not crash agent

Run with:
    pytest tests/test_phase6.py -v
"""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from app.agent.agent import VulnFixAgent
from app.agent.llm_advisor import LlmAdvisor, LlmResponse
from app.cloud.base import VMInfo
from app.models.vulnerability import (
    Cloud,
    RemediationPlan,
    Severity,
    Vulnerability,
)


# ===========================================================================
# Helpers
# ===========================================================================

def _vuln(
    cve="CVE-2023-0001",
    package="libncurses6",
    installed="6.3-2",
    fixed="6.3-3",
    severity=Severity.HIGH,
    cvss_score=7.5,
    os="ubuntu",
) -> Vulnerability:
    return Vulnerability(
        cloud=Cloud.AWS,
        vm_id="i-0test",
        os=os,
        cve=cve,
        package=package,
        installed_version=installed,
        fixed_version=fixed,
        severity=severity,
        cvss_score=cvss_score,
    )


def _vm() -> VMInfo:
    return VMInfo(
        vm_id="i-0test", name="test-vm", cloud="aws",
        region="us-east-1", status="running", os="ubuntu",
    )


def _plan() -> RemediationPlan:
    return RemediationPlan(
        action="PACKAGE_UPDATE",
        package="libncurses6",
        target_version="6.3-3",
        risk="HIGH",
        requires_reboot=False,
        requires_approval=False,
        reason="Fix CVE-2023-0001",
        shell_command="apt-get install --only-upgrade -y libncurses6=6.3-3",
        pkg_manager="apt-get",
    )


def _no_fix_vuln() -> Vulnerability:
    return Vulnerability(
        cloud=Cloud.AWS,
        vm_id="i-0test",
        os="ubuntu",
        cve="CVE-2023-9999",
        package="libwhatever",
        installed_version="1.0",
        fixed_version=None,
        severity=Severity.CRITICAL,
    )


# ===========================================================================
# LlmAdvisor — stub mode (no API key)
# ===========================================================================

class TestLlmAdvisorStubMode:
    """Tests that run with no API key — all responses come from offline stubs."""

    def setup_method(self):
        # Force stub mode by providing empty API key
        self.advisor = LlmAdvisor(api_key="")

    def test_is_stub_true_with_no_key(self):
        assert self.advisor.is_stub is True

    def test_available_false_with_no_key(self):
        assert self.advisor.available is False

    def test_analyze_cve_returns_llm_response(self):
        resp = self.advisor.analyze_cve(_vuln())
        assert isinstance(resp, LlmResponse)

    def test_analyze_cve_stub_flag_true(self):
        resp = self.advisor.analyze_cve(_vuln())
        assert resp.stub is True

    def test_analyze_cve_text_contains_cve(self):
        resp = self.advisor.analyze_cve(_vuln(cve="CVE-2023-0001"))
        assert "CVE-2023-0001" in resp.text

    def test_analyze_cve_text_contains_package(self):
        resp = self.advisor.analyze_cve(_vuln(package="libncurses6"))
        assert "libncurses6" in resp.text

    def test_analyze_cve_str_returns_text(self):
        resp = self.advisor.analyze_cve(_vuln())
        assert str(resp) == resp.text

    def test_suggest_mitigation_returns_llm_response(self):
        resp = self.advisor.suggest_mitigation(_no_fix_vuln())
        assert isinstance(resp, LlmResponse)

    def test_suggest_mitigation_stub_flag(self):
        resp = self.advisor.suggest_mitigation(_no_fix_vuln())
        assert resp.stub is True

    def test_suggest_mitigation_text_contains_package(self):
        resp = self.advisor.suggest_mitigation(_no_fix_vuln())
        assert "libwhatever" in resp.text

    def test_suggest_mitigation_text_not_empty(self):
        resp = self.advisor.suggest_mitigation(_no_fix_vuln())
        assert len(resp.text) > 20

    def test_draft_approval_request_returns_llm_response(self):
        resp = self.advisor.draft_approval_request(_plan(), _vm())
        assert isinstance(resp, LlmResponse)

    def test_draft_approval_request_stub_flag(self):
        resp = self.advisor.draft_approval_request(_plan(), _vm())
        assert resp.stub is True

    def test_draft_approval_request_text_contains_vm_id(self):
        resp = self.advisor.draft_approval_request(_plan(), _vm())
        assert "i-0test" in resp.text

    def test_draft_approval_request_text_contains_package(self):
        resp = self.advisor.draft_approval_request(_plan(), _vm())
        assert "libncurses6" in resp.text

    def test_draft_approval_request_reboot_note_present(self):
        plan = _plan()
        plan.requires_reboot = True
        resp = self.advisor.draft_approval_request(plan, _vm())
        assert "reboot" in resp.text.lower()

    def test_summarize_report_returns_llm_response(self):
        stats = {
            "total": 6, "vms": 2, "auto": 1, "approval": 4,
            "no_fix": 0, "fixed": 0, "failed": 0,
            "rolled_back": 0, "overall_status": "DRY_RUN", "dry_run": True,
        }
        resp = self.advisor.summarize_report(stats)
        assert isinstance(resp, LlmResponse)

    def test_summarize_report_stub_flag(self):
        stats = {"total": 3, "vms": 1, "auto": 1, "approval": 2,
                 "no_fix": 0, "fixed": 0, "failed": 0,
                 "rolled_back": 0, "overall_status": "DRY_RUN", "dry_run": True}
        resp = self.advisor.summarize_report(stats)
        assert resp.stub is True

    def test_summarize_report_text_not_empty(self):
        stats = {"total": 3, "vms": 1, "auto": 1, "approval": 2,
                 "no_fix": 0, "fixed": 0, "failed": 0,
                 "rolled_back": 0, "overall_status": "DRY_RUN", "dry_run": True}
        resp = self.advisor.summarize_report(stats)
        assert len(resp.text) > 10

    def test_model_defaults_to_gemini_flash(self):
        assert self.advisor.model_name == LlmAdvisor.DEFAULT_MODEL


# ===========================================================================
# LlmAdvisor — live mode (mocked Gemini client)
# ===========================================================================

class TestLlmAdvisorLiveMode:
    """Tests with a mocked Gemini client to verify prompt dispatch and parsing."""

    def _make_advisor_with_mock(self, response_text: str) -> tuple[LlmAdvisor, MagicMock]:
        """Create an LlmAdvisor with a mocked _client."""
        advisor = LlmAdvisor(api_key="")   # start in stub mode
        mock_client = MagicMock()
        mock_resp   = MagicMock()
        mock_resp.text = response_text
        mock_resp.usage_metadata = None
        mock_client.generate_content.return_value = mock_resp
        advisor._client = mock_client
        advisor._stub   = False
        return advisor, mock_client

    def test_live_analyze_cve_returns_model_text(self):
        advisor, _ = self._make_advisor_with_mock("This CVE exploits a buffer overflow.")
        resp = advisor.analyze_cve(_vuln())
        assert resp.text == "This CVE exploits a buffer overflow."
        assert resp.stub is False

    def test_live_analyze_cve_model_field_set(self):
        advisor, _ = self._make_advisor_with_mock("Text.")
        resp = advisor.analyze_cve(_vuln())
        assert resp.model == LlmAdvisor.DEFAULT_MODEL

    def test_live_generate_content_called_once(self):
        advisor, mock_client = self._make_advisor_with_mock("Text.")
        advisor.analyze_cve(_vuln())
        mock_client.generate_content.assert_called_once()

    def test_live_prompt_contains_cve(self):
        advisor, mock_client = self._make_advisor_with_mock("Text.")
        advisor.analyze_cve(_vuln(cve="CVE-2023-1234"))
        call_args = mock_client.generate_content.call_args[0][0]
        assert "CVE-2023-1234" in call_args

    def test_live_suggest_mitigation_prompt_contains_package(self):
        advisor, mock_client = self._make_advisor_with_mock("Mitigation advice.")
        advisor.suggest_mitigation(_no_fix_vuln())
        call_args = mock_client.generate_content.call_args[0][0]
        assert "libwhatever" in call_args

    def test_live_draft_approval_prompt_contains_vm_id(self):
        advisor, mock_client = self._make_advisor_with_mock("Approval draft.")
        advisor.draft_approval_request(_plan(), _vm())
        call_args = mock_client.generate_content.call_args[0][0]
        assert "i-0test" in call_args

    def test_live_api_error_returns_error_response(self):
        advisor, mock_client = self._make_advisor_with_mock("")
        mock_client.generate_content.side_effect = Exception("API rate limit exceeded")
        resp = advisor.analyze_cve(_vuln())
        assert resp.error is not None
        assert "rate limit" in resp.error
        assert resp.stub is True   # error path falls back to stub flag

    def test_live_api_error_does_not_raise(self):
        advisor, mock_client = self._make_advisor_with_mock("")
        mock_client.generate_content.side_effect = RuntimeError("Network error")
        # Must not raise
        resp = advisor.analyze_cve(_vuln())
        assert isinstance(resp, LlmResponse)

    def test_live_summarize_report_prompt_contains_vm_count(self):
        advisor, mock_client = self._make_advisor_with_mock("Summary.")
        stats = {"total": 6, "vms": 3, "auto": 1, "approval": 4,
                 "no_fix": 0, "fixed": 0, "failed": 0,
                 "rolled_back": 0, "overall_status": "DRY_RUN", "dry_run": True}
        advisor.summarize_report(stats)
        call_args = mock_client.generate_content.call_args[0][0]
        assert "3" in call_args   # vms=3 appears in prompt


# ===========================================================================
# VulnFixAgent — LLM integration
# ===========================================================================

class TestAgentLlmIntegration:
    """Tests that VulnFixAgent correctly threads the LLM advisor through analyze/run."""

    def _make_stub_advisor(self) -> LlmAdvisor:
        return LlmAdvisor(api_key="")

    def test_analyze_populates_llm_insights_when_advisor_given(self):
        advisor = self._make_stub_advisor()
        agent   = VulnFixAgent(providers=[], llm_advisor=advisor, dry_run=True)
        vulns = [_vuln(cve="CVE-2023-0001")]
        reports = agent.analyze(vulns)
        assert len(reports) == 1
        assert "CVE-2023-0001" in reports[0].llm_insights
        assert len(reports[0].llm_insights["CVE-2023-0001"]) > 0

    def test_analyze_llm_insights_empty_when_no_advisor(self):
        agent = VulnFixAgent(providers=[], llm_advisor=None, dry_run=True)
        vulns = [_vuln(cve="CVE-2023-0001")]
        reports = agent.analyze(vulns)
        assert reports[0].llm_insights == {}

    def test_analyze_uses_suggest_mitigation_for_no_fix(self):
        advisor      = self._make_stub_advisor()
        vuln_no_fix  = _no_fix_vuln()
        agent        = VulnFixAgent(providers=[], llm_advisor=advisor, dry_run=True)
        reports      = agent.analyze([vuln_no_fix])
        insight      = reports[0].llm_insights.get("CVE-2023-9999", "")
        # Stub mitigation text should mention the package
        assert "libwhatever" in insight

    def test_run_populates_llm_summary_when_advisor_given(self):
        advisor = self._make_stub_advisor()
        agent   = VulnFixAgent(providers=[], llm_advisor=advisor, dry_run=True)
        with patch.object(agent, "run_scan", return_value=[_vuln()]):
            report = agent.run()
        assert len(report.llm_summary) > 0

    def test_run_llm_summary_empty_when_no_advisor(self):
        agent = VulnFixAgent(providers=[], llm_advisor=None, dry_run=True)
        with patch.object(agent, "run_scan", return_value=[_vuln()]):
            report = agent.run()
        assert report.llm_summary == ""

    def test_llm_error_in_analyze_does_not_crash(self):
        """If LLM raises during analyze, the agent should log and continue."""
        advisor = self._make_stub_advisor()
        advisor.analyze_cve = MagicMock(side_effect=Exception("Network down"))
        advisor.suggest_mitigation = MagicMock(side_effect=Exception("Network down"))

        agent   = VulnFixAgent(providers=[], llm_advisor=advisor, dry_run=True)
        vulns   = [_vuln()]
        # Must not raise
        reports = agent.analyze(vulns)
        assert len(reports) == 1
        # Insight should be an error message, not an exception
        insight = reports[0].llm_insights.get("CVE-2023-0001", "")
        assert "LLM unavailable" in insight

    def test_llm_error_in_run_does_not_crash(self):
        """If LLM summarize_report raises, agent.run() should still return a report."""
        advisor = self._make_stub_advisor()
        advisor.summarize_report = MagicMock(side_effect=Exception("Quota exceeded"))

        agent   = VulnFixAgent(providers=[], llm_advisor=advisor, dry_run=True)
        with patch.object(agent, "run_scan", return_value=[_vuln()]):
            report = agent.run()

        assert "LLM summary unavailable" in report.llm_summary

    def test_multiple_vms_each_get_insights(self):
        advisor = self._make_stub_advisor()
        agent   = VulnFixAgent(providers=[], llm_advisor=advisor, dry_run=True)
        vulns   = [
            _vuln(cve="CVE-A"),
            Vulnerability(
                cloud=Cloud.AWS, vm_id="i-0other", os="ubuntu",
                cve="CVE-B", package="curl",
                installed_version="7.8", fixed_version="7.9",
                severity=Severity.MEDIUM,
            ),
        ]
        reports = agent.analyze(vulns)
        assert len(reports) == 2
        for r in reports:
            assert len(r.llm_insights) >= 1
