"""
LLM Advisor — Phase 6.

Integrates Google Gemini as a read-only advisory layer. The advisor
enriches vulnerability analysis with plain-English summaries, mitigation
suggestions, and approval-request drafts.

Safety contract (enforced by design, not just policy):
  - The LLM NEVER generates shell commands for execution.
  - All LLM output is text/advisory only.
  - No LLM output bypasses PolicyValidator or RemediationExecutor.
  - The advisor is optional; every caller must work without it.

Credential priority:
  1. GEMINI_API_KEY environment variable (or .env file)
  2. No key → STUB mode (deterministic, offline, no network calls)

Usage:
    advisor = LlmAdvisor()

    # CVE risk summary
    summary = advisor.analyze_cve(vuln)

    # Mitigation for a package with no known fix
    workaround = advisor.suggest_mitigation(vuln)

    # Draft approval request for a human approver
    request = advisor.draft_approval_request(plan, vm)

    # Executive summary of a full run report
    exec_summary = advisor.summarize_report(report)
"""

from __future__ import annotations

import logging
import os
import textwrap
from dataclasses import dataclass
from typing import Optional

from app.cloud.base import VMInfo
from app.models.vulnerability import RemediationPlan, Vulnerability

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# LlmResponse — typed wrapper around raw LLM text
# ---------------------------------------------------------------------------

@dataclass
class LlmResponse:
    """
    Typed container for a single LLM advisory response.

    Attributes:
        text:       The advisory text from the model (or stub).
        model:      Model identifier used (e.g. 'gemini-2.0-flash').
        stub:       True if the response came from the offline stub.
        tokens_used: Approximate token count (0 for stubs).
        error:      Error string if the call failed (text will be a fallback).
    """
    text:        str
    model:       str  = "stub"
    stub:        bool = True
    tokens_used: int  = 0
    error:       Optional[str] = None

    def __str__(self) -> str:
        return self.text


# ---------------------------------------------------------------------------
# Stub responses (used when GEMINI_API_KEY is absent)
# ---------------------------------------------------------------------------

def _stub_cve_analysis(vuln: Vulnerability) -> str:
    lines = [
        f"[STUB] CVE Analysis: {vuln.cve}",
        f"  Package          : {vuln.package} {vuln.installed_version} -> {vuln.fixed_version or 'no fix'}",
        f"  Severity         : {vuln.severity}",
    ]
    if vuln.cvss_score:
        lines.append(f"  CVSS Score       : {vuln.cvss_score:.1f}")
    lines += [
        f"  Affected VM      : {vuln.vm_id} ({vuln.cloud})",
        "",
        "  This is a STUB response. Add GEMINI_API_KEY to .env for real LLM analysis.",
        "  A real response would include: CVE background, exploitability context,",
        "  blast radius assessment, and patch priority recommendation.",
    ]
    return "\n".join(lines)


def _stub_mitigation(vuln: Vulnerability) -> str:
    return (
        f"[STUB] Mitigation for {vuln.package} ({vuln.cve}):\n"
        f"  No fixed version is available. Suggested workarounds (STUB):\n"
        f"  1. Restrict network access to services using {vuln.package}.\n"
        f"  2. Apply WAF rules to block known exploit patterns.\n"
        f"  3. Monitor for exploitation indicators in system logs.\n"
        f"  4. Subscribe to {vuln.package} upstream security advisories.\n"
        f"  (Add GEMINI_API_KEY to .env for real LLM-generated mitigations.)"
    )


def _stub_approval_request(plan: RemediationPlan, vm: VMInfo) -> str:
    reboot = "YES — VM will require a reboot" if plan.requires_reboot else "No"
    return textwrap.dedent(f"""
        [STUB] Approval Request
        =======================
        VM:       {vm.vm_id} ({vm.cloud} / {vm.os})
        Package:  {plan.package}  {plan.target_version or ''}
        Action:   {plan.action}
        Risk:     {plan.risk}
        Reboot:   {reboot}
        Command:  {plan.shell_command or '(none)'}

        Reason:   {plan.reason}

        Please review and approve this remediation plan.
        Approving will execute the command above on the target VM.

        (Add GEMINI_API_KEY to .env for an AI-drafted approval request.)
    """).strip()


def _stub_executive_summary(stats: dict) -> str:
    return (
        f"[STUB] Executive Summary\n"
        f"  {stats.get('total', 0)} vulnerabilities found across "
        f"{stats.get('vms', 0)} VM(s). "
        f"{stats.get('auto', 0)} can be auto-remediated; "
        f"{stats.get('approval', 0)} require human approval; "
        f"{stats.get('no_fix', 0)} have no available fix.\n"
        f"  (Add GEMINI_API_KEY to .env for a real LLM-generated summary.)"
    )


# ---------------------------------------------------------------------------
# LlmAdvisor
# ---------------------------------------------------------------------------

_STUB_MODE_WARNED = False


class LlmAdvisor:
    """
    Google Gemini advisory layer for VulnFix AI.

    All methods return LlmResponse objects. In stub mode (no API key),
    all responses are deterministic and require no network access.

    Args:
        model:     Gemini model name (default: gemini-2.0-flash).
        api_key:   Override API key (default: reads GEMINI_API_KEY env var).
        max_tokens: Max output tokens per request (default: 512).
    """

    DEFAULT_MODEL = "gemini-2.0-flash"

    def __init__(
        self,
        model:      str  = DEFAULT_MODEL,
        api_key:    Optional[str] = None,
        max_tokens: int  = 512,
    ) -> None:
        self.model_name = model
        self.max_tokens = max_tokens
        self._client    = None
        self._stub      = False
        self._api_key   = api_key or os.getenv("GEMINI_API_KEY", "")
        self._init_client()

    # ------------------------------------------------------------------ #
    # Internal: client initialisation
    # ------------------------------------------------------------------ #

    def _init_client(self) -> None:
        """Try to initialise the Gemini client; fall back to stub mode."""
        global _STUB_MODE_WARNED

        if not self._api_key:
            self._stub = True
            if not _STUB_MODE_WARNED:
                logger.warning(
                    "LlmAdvisor: GEMINI_API_KEY not set — using STUB mode.\n"
                    "  Add GEMINI_API_KEY=<key> to your .env file for real LLM responses."
                )
                _STUB_MODE_WARNED = True
            return

        try:
            import google.generativeai as genai  # type: ignore
            genai.configure(api_key=self._api_key)
            self._client = genai.GenerativeModel(self.model_name)
            self._stub   = False
            logger.info("LlmAdvisor: Gemini client initialised (model=%s)", self.model_name)
        except ImportError:
            self._stub = True
            logger.warning(
                "LlmAdvisor: google-generativeai not installed — using stub mode.\n"
                "  Run: pip install google-generativeai"
            )
        except Exception as exc:
            self._stub = True
            logger.warning("LlmAdvisor: client init failed (%s) — using stub mode.", exc)

    def _call(self, prompt: str) -> LlmResponse:
        """Make a single Gemini API call and return a typed LlmResponse."""
        if self._stub or self._client is None:
            return LlmResponse(text="[stub]", model="stub", stub=True)

        try:
            resp = self._client.generate_content(
                prompt,
                generation_config={"max_output_tokens": self.max_tokens, "temperature": 0.2},
            )
            text = resp.text.strip() if hasattr(resp, "text") else str(resp)
            tokens = 0
            if hasattr(resp, "usage_metadata") and resp.usage_metadata:
                tokens = getattr(resp.usage_metadata, "total_token_count", 0)
            return LlmResponse(text=text, model=self.model_name, stub=False, tokens_used=tokens)
        except Exception as exc:
            logger.error("LlmAdvisor._call failed: %s", exc)
            return LlmResponse(
                text=f"[LLM unavailable: {exc}]",
                model=self.model_name,
                stub=True,
                error=str(exc),
            )

    # ------------------------------------------------------------------ #
    # Public advisory methods
    # ------------------------------------------------------------------ #

    def analyze_cve(self, vuln: Vulnerability) -> LlmResponse:
        """
        Return a concise CVE risk analysis for *vuln*.

        Covers: what the CVE is, exploitability context, blast radius,
        and patch priority recommendation.
        Does NOT return any shell commands.
        """
        if self._stub:
            return LlmResponse(
                text=_stub_cve_analysis(vuln),
                model="stub", stub=True,
            )

        prompt = textwrap.dedent(f"""
            You are a cloud security expert assistant for VulnFix AI.
            Provide a concise, factual CVE risk analysis for a security engineer.

            CVE:               {vuln.cve}
            Affected package:  {vuln.package} {vuln.installed_version}
            Fixed version:     {vuln.fixed_version or 'NONE AVAILABLE'}
            Severity:          {vuln.severity}
            CVSS score:        {vuln.cvss_score or 'unknown'}
            Cloud/VM:          {vuln.cloud} / {vuln.vm_id}
            OS:                {vuln.os}

            Respond in 4 short bullet points:
            - What is this CVE? (1 sentence)
            - How is it exploited? (1 sentence, real-world context)
            - What is the impact on a cloud VM running this package?
            - Patch urgency: CRITICAL / HIGH / MEDIUM and why.

            Do NOT include shell commands, code, or remediation scripts.
            Keep total response under 200 words.
        """).strip()

        return self._call(prompt)

    def suggest_mitigation(self, vuln: Vulnerability) -> LlmResponse:
        """
        Suggest runtime mitigations for a CVE with no available fix.

        Returns workarounds (network restrictions, WAF rules, monitoring)
        but NEVER returns shell commands for execution.
        """
        if self._stub:
            return LlmResponse(
                text=_stub_mitigation(vuln),
                model="stub", stub=True,
            )

        prompt = textwrap.dedent(f"""
            You are a cloud security expert assistant for VulnFix AI.
            There is NO available fixed version for this CVE.
            Suggest practical runtime mitigations for a security engineer.

            CVE:               {vuln.cve}
            Affected package:  {vuln.package} {vuln.installed_version}
            Severity:          {vuln.severity}
            Cloud:             {vuln.cloud}
            OS:                {vuln.os}

            Respond with 3-5 concrete mitigation steps. Each step must be
            actionable and cloud-appropriate (AWS/GCP context).
            Focus on: network isolation, access control, monitoring, WAF rules.

            Do NOT include shell commands, scripts, or package manager commands.
            Keep total response under 150 words.
        """).strip()

        return self._call(prompt)

    def draft_approval_request(
        self,
        plan: RemediationPlan,
        vm:   VMInfo,
    ) -> LlmResponse:
        """
        Draft a human-readable approval request for a REQUIRE_APPROVAL plan.

        The draft is suitable for sending to a team lead or change management
        system. It summarises the risk, the proposed fix, and what will happen.
        It does NOT include raw shell commands in the body (they are referenced
        by ID only to prevent prompt injection).
        """
        if self._stub:
            return LlmResponse(
                text=_stub_approval_request(plan, vm),
                model="stub", stub=True,
            )

        reboot_note = (
            "This fix REQUIRES A VM REBOOT. Schedule a maintenance window."
            if plan.requires_reboot
            else "No reboot required."
        )

        prompt = textwrap.dedent(f"""
            You are a cloud security engineer writing a change-management
            approval request for an automated remediation system (VulnFix AI).

            Write a professional, concise approval request for the following:

            VM:          {vm.vm_id} ({vm.cloud.upper()} / {vm.os} / {vm.region})
            Package fix: {plan.package} → {plan.target_version or 'latest patched'}
            Risk level:  {plan.risk}
            Reboot:      {reboot_note}
            Reason:      {plan.reason}

            Structure the response as:
            - Subject line (one sentence)
            - 2-sentence background (why this needs to be done)
            - Risk if NOT patched (1 sentence)
            - What the automated system will do (1 sentence, no raw commands)
            - Reboot/downtime note if applicable
            - Sign-off line

            Keep total response under 200 words. Professional tone.
        """).strip()

        return self._call(prompt)

    def summarize_report(self, stats: dict) -> LlmResponse:
        """
        Generate an executive summary paragraph for a remediation run.

        Args:
            stats: Dictionary with keys: total, vms, auto, approval, no_fix,
                   fixed, failed, rolled_back, overall_status, dry_run.

        Returns:
            LlmResponse with a 3-4 sentence executive paragraph.
        """
        if self._stub:
            return LlmResponse(
                text=_stub_executive_summary(stats),
                model="stub", stub=True,
            )

        dry = "DRY RUN (no commands executed)" if stats.get("dry_run") else "LIVE execution"

        prompt = textwrap.dedent(f"""
            You are a cloud security executive writing a 3-4 sentence
            executive summary for a vulnerability remediation run.

            Run mode:          {dry}
            Overall status:    {stats.get('overall_status', 'UNKNOWN')}
            VMs scanned:       {stats.get('vms', 0)}
            Total CVEs found:  {stats.get('total', 0)}
            Auto-remediated:   {stats.get('auto', 0)}
            Awaiting approval: {stats.get('approval', 0)}
            No fix available:  {stats.get('no_fix', 0)}
            Fixed & verified:  {stats.get('fixed', 0)}
            Failed:            {stats.get('failed', 0)}
            Rolled back:       {stats.get('rolled_back', 0)}

            Write a professional 3-4 sentence executive summary suitable for
            a CISO or team lead. Include: current posture, what was done,
            what needs human attention, and next steps.
            Do NOT include technical commands or CVE numbers.
            Keep under 120 words.
        """).strip()

        return self._call(prompt)

    # ------------------------------------------------------------------ #
    # Convenience
    # ------------------------------------------------------------------ #

    @property
    def is_stub(self) -> bool:
        """True when running in offline stub mode (no API key)."""
        return self._stub

    @property
    def available(self) -> bool:
        """True when the real Gemini client is initialised and ready."""
        return not self._stub and self._client is not None
