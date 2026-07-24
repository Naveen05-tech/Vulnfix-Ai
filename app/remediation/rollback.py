"""
Rollback engine (stub — Phase 8 adds real snapshot restoration).

If post-fix verification fails, the rollback engine restores the VM to the
pre-fix snapshot created by the patcher.
"""

from __future__ import annotations

from app.cloud.base import CloudProvider, VMInfo
from app.models.vulnerability import RemediationResult, RemediationStatus


class RollbackEngine:
    """
    Restores a VM to its pre-fix state when remediation fails.

    Phase 1: stub.
    Phase 8: calls provider.rollback() and verifies restoration.
    """

    def rollback(
        self,
        provider: CloudProvider,
        vm: VMInfo,
        result: RemediationResult,
    ) -> RemediationResult:
        """
        Roll back *vm* to the snapshot referenced in *result*.

        Returns:
            Updated RemediationResult with ROLLED_BACK status.
        """
        snap_id = result.snapshot_id or "unknown-snapshot"
        print(
            f"  [ROLLBACK-STUB] Would restore {vm.vm_id} to snapshot {snap_id}"
        )

        # Phase 8: call provider.rollback(vm, snap_id) and verify
        return RemediationResult(
            plan=result.plan,
            status=RemediationStatus.ROLLED_BACK,
            output=f"[Phase 1 stub] Rollback to {snap_id} not yet implemented.",
            snapshot_id=snap_id,
        )
