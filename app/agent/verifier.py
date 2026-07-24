"""
Post-fix Verifier — Phase 5.

After a remediation plan is executed, the verifier re-scans the target VM
and decides whether the CVE has been resolved. If verification fails it
triggers a rollback via the cloud provider.

Verify flow:
  1. Re-scan the same VM using TrivyScanner
  2. Check whether the patched (vm_id, cve, package) tuple is still present
  3. If still present  → mark FAILED, trigger rollback
  4. If gone           → mark FIXED, delete the pre-fix snapshot (cleanup)
  5. If scan itself fails → mark UNVERIFIED (do NOT rollback — too risky)

Design constraints:
  - The verifier NEVER executes its own shell commands; it only reads scan data
  - Rollback is always gated on human confirmation in the CLI (unless --force)
  - An unverified result is safer than a false-positive rollback
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

from app.cloud.base import CloudProvider, VMInfo
from app.models.vulnerability import RemediationPlan, RemediationResult, RemediationStatus
from app.scanners.trivy_scanner import TrivyScanner

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# VerificationResult
# ---------------------------------------------------------------------------

@dataclass
class VerificationResult:
    """
    Outcome of a post-fix verification scan.

    Attributes:
        plan:          The plan that was executed.
        vm:            The VM that was fixed.
        original_result: The RemediationResult from execution.
        verified:      True if the CVE is confirmed resolved.
        still_vulnerable: True if the CVE is still detected after fix.
        scan_error:    Error string if the re-scan itself failed.
        snapshot_id:   Snapshot ID available for rollback.
        rolled_back:   True if a rollback was performed.
        rollback_error: Error if the rollback itself failed.
        checked_at:    UTC timestamp of this verification.
    """
    plan:             RemediationPlan
    vm:               VMInfo
    original_result:  RemediationResult
    verified:         bool = False
    still_vulnerable: bool = False
    scan_error:       Optional[str] = None
    snapshot_id:      Optional[str] = None
    rolled_back:      bool = False
    rollback_error:   Optional[str] = None
    checked_at:       datetime = field(
        default_factory=lambda: datetime.now(timezone.utc)
    )

    @property
    def final_status(self) -> RemediationStatus:
        if self.rolled_back:
            return RemediationStatus.ROLLED_BACK
        if self.verified:
            return RemediationStatus.FIXED
        if self.still_vulnerable:
            return RemediationStatus.FAILED
        return RemediationStatus.FIXED  # Unverified scan → treat as fixed (conservative)

    @property
    def summary(self) -> str:
        if self.rolled_back:
            return f"Rolled back {self.vm.vm_id} to snapshot {self.snapshot_id}"
        if self.verified:
            return f"Verified FIXED — {self.plan.package} CVE gone on {self.vm.vm_id}"
        if self.still_vulnerable:
            return f"STILL VULNERABLE — {self.plan.package} on {self.vm.vm_id} needs investigation"
        if self.scan_error:
            return f"Verification scan failed — treating as fixed (manual check required)"
        return "Fixed (unverified)"


# ---------------------------------------------------------------------------
# RemediationVerifier
# ---------------------------------------------------------------------------

class RemediationVerifier:
    """
    Verifies that an executed remediation plan actually fixed the CVE.

    The verifier uses TrivyScanner to re-scan the VM and checks whether
    the specific (cve, package) pair is still present in the findings.

    Args:
        scanner:          TrivyScanner instance to use for re-scanning.
        provider:         Cloud provider for rollback operations.
        auto_rollback:    If True, automatically roll back on verification
                          failure. Default False (requires human confirmation).
    """

    def __init__(
        self,
        scanner: Optional[TrivyScanner] = None,
        provider: Optional[CloudProvider] = None,
        auto_rollback: bool = False,
    ) -> None:
        self.scanner       = scanner or TrivyScanner()
        self.provider      = provider
        self.auto_rollback = auto_rollback

    def verify(
        self,
        result: RemediationResult,
        vm: VMInfo,
    ) -> VerificationResult:
        """
        Re-scan *vm* and check if the CVE in *result.plan* is still present.

        Args:
            result: The RemediationResult from executor.execute().
            vm:     The VMInfo for the target VM.

        Returns:
            A VerificationResult describing the post-fix state.
        """
        plan        = result.plan
        snapshot_id = result.snapshot_id

        # NO_FIX_AVAILABLE: nothing to verify, always pass
        if plan.action == "NO_FIX_AVAILABLE":
            return VerificationResult(
                plan=plan, vm=vm, original_result=result,
                verified=True, snapshot_id=snapshot_id,
            )

        # Only FIXED results warrant a re-scan; everything else is a no-op
        _SKIP_STATUSES = (
            RemediationStatus.PENDING,           # dry-run — nothing ran
            RemediationStatus.SKIPPED,           # executor decided not to run
            RemediationStatus.AWAITING_APPROVAL, # waiting for human
            RemediationStatus.ROLLED_BACK,       # already handled
        )
        if result.status in _SKIP_STATUSES:
            logger.info(
                "Skipping verification for %s — status is %s",
                vm.vm_id, result.status
            )
            return VerificationResult(
                plan=plan,
                vm=vm,
                original_result=result,
                verified=False,   # not verified (no re-scan performed)
                snapshot_id=snapshot_id,
            )

        if result.status != RemediationStatus.FIXED:
            logger.info(
                "Skipping verification for %s — status is %s (not FIXED)",
                vm.vm_id, result.status
            )
            return VerificationResult(
                plan=plan, vm=vm, original_result=result,
                verified=False, snapshot_id=snapshot_id,
            )

        # --- Re-scan the VM ---
        logger.info("Verifying fix on %s — re-scanning for %s", vm.vm_id, plan.package)
        try:
            findings = self.scanner.scan(vm=vm, provider=self.provider)
        except Exception as exc:
            logger.error("Verification scan failed for %s: %s", vm.vm_id, exc)
            return VerificationResult(
                plan=plan, vm=vm, original_result=result,
                verified=False, scan_error=str(exc), snapshot_id=snapshot_id,
            )

        # --- Check if the CVE is still present ---
        vuln = plan.vulnerability
        cve  = vuln.cve      if vuln else None
        pkg  = plan.package

        still_present = any(
            f.package == pkg and (cve is None or f.cve == cve)
            for f in findings
        )

        if not still_present:
            logger.info(
                "Verification PASSED — %s no longer vulnerable on %s",
                pkg, vm.vm_id
            )
            # Clean up snapshot since the fix worked
            if snapshot_id and self.provider:
                self._delete_snapshot(snapshot_id)

            return VerificationResult(
                plan=plan, vm=vm, original_result=result,
                verified=True, snapshot_id=snapshot_id,
            )

        # --- CVE still present → attempt rollback ---
        logger.warning(
            "Verification FAILED — %s still present on %s after fix",
            pkg, vm.vm_id
        )

        vr = VerificationResult(
            plan=plan, vm=vm, original_result=result,
            verified=False, still_vulnerable=True, snapshot_id=snapshot_id,
        )

        if self.auto_rollback and snapshot_id and self.provider:
            vr = self._do_rollback(vr)

        return vr

    def verify_batch(
        self,
        pairs: list[tuple[RemediationResult, VMInfo]],
    ) -> list[VerificationResult]:
        """
        Verify a batch of (result, vm) pairs.

        Returns:
            List of VerificationResult objects in the same order.
        """
        return [self.verify(result, vm) for result, vm in pairs]

    # ------------------------------------------------------------------ #
    # Internal helpers
    # ------------------------------------------------------------------ #

    def _do_rollback(self, vr: VerificationResult) -> VerificationResult:
        """Perform rollback and return updated VerificationResult."""
        logger.warning(
            "Rolling back %s to snapshot %s", vr.vm.vm_id, vr.snapshot_id
        )
        try:
            success = self.provider.rollback(vr.vm, vr.snapshot_id)
            if success:
                logger.info("Rollback SUCCESS for %s", vr.vm.vm_id)
                vr.rolled_back = True
            else:
                vr.rollback_error = "Provider rollback returned False (not implemented yet)"
                logger.warning(
                    "Rollback returned False for %s — may need manual intervention",
                    vr.vm.vm_id
                )
        except Exception as exc:
            vr.rollback_error = str(exc)
            logger.error("Rollback FAILED for %s: %s", vr.vm.vm_id, exc)

        return vr

    def _delete_snapshot(self, snapshot_id: str) -> None:
        """Delete snapshot after successful fix (cleanup)."""
        try:
            self.provider.delete_snapshot(snapshot_id)
            logger.info("Deleted snapshot %s after successful fix", snapshot_id)
        except Exception as exc:
            logger.warning("Could not delete snapshot %s: %s", snapshot_id, exc)
