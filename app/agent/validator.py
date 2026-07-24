"""
Policy / safety engine (stub — Phase 7 fully implements allowlists & rules).

The validator receives a RemediationPlan proposed by the planner or the AI
agent and decides whether it may be executed, requires approval, or must be
rejected outright.

IMPORTANT: The LLM must NEVER be given unrestricted command execution.
Every proposed action flows through this gate.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from app.models.vulnerability import RemediationPlan


class PolicyDecision(str, Enum):
    ALLOW = "ALLOW"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
    DENY = "DENY"


@dataclass
class ValidationResult:
    decision: PolicyDecision
    reason: str

    @property
    def allowed(self) -> bool:
        return self.decision == PolicyDecision.ALLOW

    @property
    def needs_approval(self) -> bool:
        return self.decision == PolicyDecision.REQUIRE_APPROVAL


# ---------------------------------------------------------------------------
# Phase 7 policy table (stub version)
# ---------------------------------------------------------------------------

# Actions that are always permitted without human approval.
_ALLOWED_ACTIONS = {"PACKAGE_UPDATE"}

# Actions that are allowed but require a human to click "Approve" first.
_APPROVAL_REQUIRED_ACTIONS = {"SERVICE_RESTART", "VM_REBOOT", "CONFIG_CHANGE"}

# Actions that are unconditionally blocked.
_BLOCKED_ACTIONS = {"USER_MODIFY", "FIREWALL_MODIFY", "SHELL_EXEC", "UNKNOWN"}


class PolicyValidator:
    """
    Validates a RemediationPlan against the active policy set.

    Phase 1: simple allowlist/blocklist.
    Phase 7: adds per-service rules, risk-score thresholds, time-of-day
             windows, and integration with an approval workflow.
    """

    def validate(self, plan: RemediationPlan) -> ValidationResult:
        """
        Evaluate *plan* and return a ValidationResult.

        The executor must check `result.allowed` before proceeding.
        """
        action = plan.action.upper()

        if action == "NO_FIX_AVAILABLE":
            return ValidationResult(
                decision=PolicyDecision.ALLOW,
                reason="No action required — no fix available.",
            )

        if action in _BLOCKED_ACTIONS:
            return ValidationResult(
                decision=PolicyDecision.DENY,
                reason=f"Action '{action}' is unconditionally blocked by policy.",
            )

        if action in _APPROVAL_REQUIRED_ACTIONS or plan.requires_approval:
            return ValidationResult(
                decision=PolicyDecision.REQUIRE_APPROVAL,
                reason=(
                    f"Action '{action}' requires human approval before execution."
                ),
            )

        if action in _ALLOWED_ACTIONS:
            return ValidationResult(
                decision=PolicyDecision.ALLOW,
                reason=f"Action '{action}' is within policy — cleared for execution.",
            )

        # Unknown action — deny by default (fail-safe)
        return ValidationResult(
            decision=PolicyDecision.DENY,
            reason=(
                f"Action '{action}' is not recognized. "
                "Add it to the allowlist or approval list explicitly."
            ),
        )
