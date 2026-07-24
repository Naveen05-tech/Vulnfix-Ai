"""
PolicyValidator v2 — Phase 7.

Applies a multi-layer policy decision pipeline to every RemediationPlan.
Each layer runs in priority order; the first matching rule wins.

Priority order (highest first):
  1. Hard deny  — actions unconditionally blocked (SHELL_EXEC etc.)
  2. CVE rule   — per-CVE overrides in policy config
  3. Package rule — glob-matched per-package overrides
  4. Severity rule — severity escalation for current env tier
  5. CVSS threshold — auto-gate plans above threshold for current tier
  6. Maintenance window — gate in staging/prod when outside window
  7. Action rule — per-action decision from policy config
  8. Fallback   — deny unknown actions (fail-safe)

Usage:
    from app.agent.policy_config import PolicyConfig
    from app.agent.validator import PolicyValidator

    cfg       = PolicyConfig.load(path="my-policy.yaml", env_tier="prod")
    validator = PolicyValidator(policy=cfg)
    result    = validator.validate(plan, vuln=vuln)   # vuln optional
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Optional

from app.agent.policy_config import PolicyConfig
from app.models.vulnerability import RemediationPlan, Vulnerability

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Public enums / result types
# ---------------------------------------------------------------------------

class PolicyDecision(str, Enum):
    ALLOW            = "ALLOW"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
    DENY             = "DENY"


@dataclass
class ValidationResult:
    """Result of a single plan validation."""
    decision:   PolicyDecision
    reason:     str
    layer:      str = ""    # which policy layer triggered the decision
    env_tier:   str = ""    # active environment tier at decision time

    @property
    def allowed(self) -> bool:
        return self.decision == PolicyDecision.ALLOW

    @property
    def needs_approval(self) -> bool:
        return self.decision == PolicyDecision.REQUIRE_APPROVAL


# ---------------------------------------------------------------------------
# Hard-deny list — cannot be overridden by YAML rules
# ---------------------------------------------------------------------------

_HARD_DENY = {
    "SHELL_EXEC":     "Arbitrary shell execution is unconditionally blocked.",
    "USER_MODIFY":    "User account modification is blocked — use IAM tooling.",
    "FIREWALL_MODIFY":"Firewall changes must be made via infrastructure-as-code.",
}

# Actions that are structurally safe to auto-allow even without a YAML rule
_FALLBACK_ALLOW = {"PACKAGE_UPDATE", "NO_FIX_AVAILABLE"}

# Actions that structurally need approval even without a YAML rule
_FALLBACK_APPROVAL = {"SERVICE_RESTART", "VM_REBOOT", "CONFIG_CHANGE"}


# ---------------------------------------------------------------------------
# PolicyValidator
# ---------------------------------------------------------------------------

class PolicyValidator:
    """
    Multi-layer remediation plan validator.

    Args:
        policy:   PolicyConfig instance. If None, loads the default config.
        now:      Override current UTC time (for testing maintenance windows).
    """

    def __init__(
        self,
        policy: Optional[PolicyConfig] = None,
        now:    Optional[datetime]     = None,
    ) -> None:
        self._policy = policy or PolicyConfig.load()
        self._now    = now    # if None, uses datetime.now(utc) at validation time

    # ------------------------------------------------------------------ #
    # Public API
    # ------------------------------------------------------------------ #

    @property
    def policy(self) -> PolicyConfig:
        return self._policy

    def validate(
        self,
        plan: RemediationPlan,
        vuln: Optional[Vulnerability] = None,
    ) -> ValidationResult:
        """
        Run the full policy pipeline against *plan*.

        Args:
            plan: The proposed remediation plan from the planner.
            vuln: Optional associated vulnerability (enables CVE/severity checks).

        Returns:
            ValidationResult with decision, reason, and triggering layer.
        """
        action   = plan.action.upper()
        tier     = self._policy.env_tier
        now      = self._now or datetime.now(timezone.utc)

        # ── Layer 0: NO_FIX_AVAILABLE shortcut ──────────────────────────
        if action == "NO_FIX_AVAILABLE":
            return self._result(
                PolicyDecision.ALLOW,
                "No action required — no fix available.",
                layer="NO_FIX_PASSTHROUGH",
                tier=tier,
            )

        # ── Layer 1: Hard deny ───────────────────────────────────────────
        if action in _HARD_DENY:
            return self._result(
                PolicyDecision.DENY,
                _HARD_DENY[action],
                layer="HARD_DENY",
                tier=tier,
            )

        # ── Layer 2: CVE-specific rule ───────────────────────────────────
        if vuln and vuln.cve:
            cve_rule = self._policy.lookup_cve(vuln.cve)
            if cve_rule:
                return self._result(
                    PolicyDecision(cve_rule.decision),
                    cve_rule.reason,
                    layer="CVE_RULE",
                    tier=tier,
                )

        # ── Layer 3: Package glob rule ───────────────────────────────────
        if plan.package:
            pkg_rule = self._policy.lookup_package(plan.package)
            if pkg_rule:
                return self._result(
                    PolicyDecision(pkg_rule.decision),
                    pkg_rule.reason,
                    layer="PACKAGE_RULE",
                    tier=tier,
                )

        # ── Layer 4: Severity escalation ─────────────────────────────────
        if vuln and vuln.severity:
            sev_str  = str(vuln.severity).replace("Severity.", "").upper()
            sev_rule = self._policy.lookup_severity(sev_str)
            if sev_rule:
                return self._result(
                    PolicyDecision(sev_rule.decision),
                    sev_rule.reason,
                    layer="SEVERITY_RULE",
                    tier=tier,
                )

        # ── Layer 5: CVSS threshold ───────────────────────────────────────
        if vuln and vuln.cvss_score is not None:
            max_cvss = self._policy.cvss_max()
            if vuln.cvss_score > max_cvss:
                return self._result(
                    PolicyDecision.REQUIRE_APPROVAL,
                    (
                        f"CVSS {vuln.cvss_score:.1f} exceeds auto-fix threshold "
                        f"{max_cvss:.1f} for '{tier}' tier."
                    ),
                    layer="CVSS_THRESHOLD",
                    tier=tier,
                )

        # ── Layer 6: Maintenance window (staging + prod) ──────────────────
        if self._policy.tier_gte("staging") and self._policy.maintenance_windows:
            if not self._policy.in_maintenance_window(now):
                return self._result(
                    PolicyDecision.REQUIRE_APPROVAL,
                    (
                        f"Execution blocked in '{tier}' tier: outside maintenance window "
                        f"(current UTC {now.strftime('%a %H:%M')})."
                    ),
                    layer="MAINTENANCE_WINDOW",
                    tier=tier,
                )

        # ── Layer 7: Plan flag (set by planner) ──────────────────────────
        # Checked BEFORE action rule so planner-level gates (e.g. CRITICAL
        # severity, reboot required) are honoured regardless of action type.
        if plan.requires_approval:
            return self._result(
                PolicyDecision.REQUIRE_APPROVAL,
                "Plan flagged requires_approval by planner.",
                layer="PLAN_FLAG",
                tier=tier,
            )

        # ── Layer 8: Action rule from policy config ───────────────────────
        action_rule = self._policy.lookup_action(action)
        if action_rule:
            return self._result(
                PolicyDecision(action_rule.decision),
                action_rule.reason,
                layer="ACTION_RULE",
                tier=tier,
            )

        # ── Layer 9: Structural fallback ─────────────────────────────────
        if action in _FALLBACK_APPROVAL:
            return self._result(
                PolicyDecision.REQUIRE_APPROVAL,
                f"Action '{action}' structurally requires approval (no explicit rule matched).",
                layer="FALLBACK_APPROVAL",
                tier=tier,
            )

        if action in _FALLBACK_ALLOW:
            return self._result(
                PolicyDecision.ALLOW,
                f"Action '{action}' cleared by structural fallback.",
                layer="FALLBACK_ALLOW",
                tier=tier,
            )

        # ── Layer 10: Unknown action — deny by default ────────────────────
        return self._result(
            PolicyDecision.DENY,
            (
                f"Action '{action}' is not recognised and not in any policy rule. "
                "Add it to the policy config explicitly."
            ),
            layer="UNKNOWN_DENY",
            tier=tier,
        )

    # ------------------------------------------------------------------ #
    # Internal helpers
    # ------------------------------------------------------------------ #

    @staticmethod
    def _result(
        decision: PolicyDecision,
        reason:   str,
        layer:    str,
        tier:     str,
    ) -> ValidationResult:
        logger.debug("Policy decision: %s via %s (tier=%s) | %s", decision, layer, tier, reason)
        return ValidationResult(
            decision=decision,
            reason=reason,
            layer=layer,
            env_tier=tier,
        )
