"""
Remediation planner (stub — Phase 4 adds deterministic logic, Phase 6 adds AI).

The planner receives a Vulnerability and returns a RemediationPlan that the
policy engine (validator.py) will then approve or reject.
"""

from __future__ import annotations

from app.models.vulnerability import RemediationPlan, Severity, Vulnerability

# Actions the deterministic planner knows how to handle.
# Phase 6: the LLM will propose actions; the planner will fall back here.
_PACKAGE_UPDATE_SEVERITIES = {Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM}


class RemediationPlanner:
    """
    Builds a RemediationPlan for a given Vulnerability.

    Phase 1: pure stub — always recommends PACKAGE_UPDATE if a fixed
             version is available.
    Phase 4: adds deterministic pre-checks (backup availability, service
             importance, known reboot requirements).
    Phase 6: delegates to the LLM for complex / novel findings.
    """

    def plan(self, vulnerability: Vulnerability) -> RemediationPlan:
        """
        Generate a remediation plan for *vulnerability*.

        Returns:
            A RemediationPlan (not yet approved or executed).
        """
        if vulnerability.fixed_version:
            return RemediationPlan(
                action="PACKAGE_UPDATE",
                package=vulnerability.package,
                target_version=vulnerability.fixed_version,
                risk=_map_severity_to_risk(vulnerability.severity),
                requires_reboot=_requires_reboot(vulnerability.package),
                requires_approval=vulnerability.severity == Severity.CRITICAL,
                reason=(
                    f"Vendor security update available: "
                    f"{vulnerability.package} "
                    f"{vulnerability.installed_version} → {vulnerability.fixed_version}"
                ),
                vulnerability=vulnerability,
            )

        return RemediationPlan(
            action="NO_FIX_AVAILABLE",
            risk="HIGH" if vulnerability.severity in _PACKAGE_UPDATE_SEVERITIES else "LOW",
            requires_reboot=False,
            requires_approval=False,
            reason=f"No fixed version known for {vulnerability.cve}",
            vulnerability=vulnerability,
        )


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _map_severity_to_risk(severity: str) -> str:
    mapping = {
        "CRITICAL": "CRITICAL",
        "HIGH": "HIGH",
        "MEDIUM": "MEDIUM",
        "LOW": "LOW",
        "UNKNOWN": "MEDIUM",
    }
    return mapping.get(severity.upper(), "MEDIUM")


def _requires_reboot(package: str) -> bool:
    """
    Heuristic: some packages require a reboot to fully apply.
    Phase 4: expand this list; Phase 6: let the LLM reason about it.
    """
    reboot_packages = {"linux", "linux-image", "glibc", "libc6", "systemd", "kernel"}
    return any(rb in package.lower() for rb in reboot_packages)
