"""
Post-fix verifier (stub — Phase 8 adds real re-scan and service checks).

After a remediation is applied, the verifier:
  1. Checks VM health (reachability, CPU, disk)
  2. Verifies the affected service is still running
  3. Re-runs the scanner to confirm the CVE is gone
"""

from __future__ import annotations

from app.cloud.base import CloudProvider, VMInfo
from app.models.vulnerability import RemediationResult, RemediationStatus, Vulnerability


class Verifier:
    """
    Confirms that a remediation actually fixed the vulnerability.

    Phase 1: stub — always returns True.
    Phase 8: runs real health checks + re-scan.
    """

    def verify(
        self,
        provider: CloudProvider,
        vm: VMInfo,
        result: RemediationResult,
        vulnerability: Vulnerability,
    ) -> bool:
        """
        Verify the fix for *vulnerability* on *vm*.

        Returns:
            True if the CVE is confirmed resolved, False otherwise.
        """
        print(f"  [VERIFIER-STUB] Would verify {vulnerability.cve} on {vm.vm_id}")
        # Phase 8: check VM health, re-scan, confirm CVE absent
        return True  # optimistic stub
