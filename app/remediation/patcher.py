"""
Remediation patcher (stub — Phase 4 adds real execution logic).

Applies an approved RemediationPlan to a target VM via the cloud provider.
"""

from __future__ import annotations

from app.cloud.base import CloudProvider, VMInfo
from app.models.vulnerability import RemediationPlan, RemediationResult, RemediationStatus


class Patcher:
    """
    Executes an approved RemediationPlan on a VM.

    Phase 1: stub — logs what would happen.
    Phase 4: calls provider.execute_command() with pre-approved commands.
    """

    def apply(
        self, provider: CloudProvider, vm: VMInfo, plan: RemediationPlan
    ) -> RemediationResult:
        """
        Apply *plan* to *vm* using *provider*.

        Returns:
            RemediationResult capturing outcome (including snapshot ID).
        """
        print(f"  [PATCHER-STUB] Would apply {plan.action} on {vm.vm_id}")

        # Phase 4: create snapshot → execute → return real result
        return RemediationResult(
            plan=plan,
            status=RemediationStatus.PENDING,
            output="[Phase 1 stub] No command executed.",
        )
