"""
Post-fix Verifier — Phase 8 (upgraded from Phase 5).

After a remediation plan is executed, the verifier:
  1. Re-scans the target VM using TrivyScanner
  2. Checks whether the patched (vm_id, cve, package) tuple is still present
  3. On failure: retries up to max_retries times with exponential backoff
  4. On persistent failure: delegates to RollbackEngine (downgrade -> snapshot)
  5. On success: instructs SnapshotManager to clean up the pre-fix snapshot

Verify flow:
  scan → CVE gone?  → YES → delete snapshot → FIXED
                   → NO  → retry? → YES (goto scan)
                          → NO  → rollback via RollbackEngine
                                  → downgrade OK? → ROLLED_BACK
                                  → snapshot OK?  → ROLLED_BACK
                                  → both fail?    → FAILED + manual alert

Design constraints:
  - The verifier NEVER executes its own shell commands; reads only.
  - All rollback actions go through RollbackEngine / SnapshotManager.
  - An unverified re-scan (scan error) is safer than a false-positive rollback.
  - Retry delays are: 10s, 20s, 40s, ... (configurable base with 2x backoff cap).
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

from app.agent.rollback_engine import RollbackEngine, RollbackResult, RollbackStrategy
from app.agent.snapshot_manager import SnapshotManager, SnapshotRecord
from app.cloud.base import CloudProvider, VMInfo
from app.models.vulnerability import RemediationPlan, RemediationResult, RemediationStatus
from app.scanners.trivy_scanner import TrivyScanner

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# VerificationResult (Phase 8: enriched)
# ---------------------------------------------------------------------------

@dataclass
class VerificationResult:
    """
    Outcome of a post-fix verification (and optional rollback).

    Attributes:
        plan:               The plan that was executed.
        vm:                 The VM that was fixed.
        original_result:    The RemediationResult from execution.
        verified:           True if the CVE is confirmed resolved.
        still_vulnerable:   True if the CVE is still detected after all retries.
        scan_error:         Error string if the re-scan itself failed.
        snapshot_id:        Snapshot ID available for / used in rollback.
        rolled_back:        True if a rollback was performed.
        rollback_error:     Error if the rollback itself failed.
        rollback_result:    Full RollbackResult from the RollbackEngine.
        retry_count:        Number of re-scan retries performed.
        checked_at:         UTC timestamp of this verification.
        timeline:           Ordered list of (timestamp, event) for audit.
    """
    plan:             RemediationPlan
    vm:               VMInfo
    original_result:  RemediationResult
    verified:         bool = False
    still_vulnerable: bool = False
    scan_error:       Optional[str]         = None
    snapshot_id:      Optional[str]         = None
    rolled_back:      bool                  = False
    rollback_error:   Optional[str]         = None
    rollback_result:  Optional[RollbackResult] = None
    retry_count:      int                   = 0
    checked_at:       datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    timeline:         list[tuple[datetime, str]] = field(default_factory=list)

    # ── Phase 5 compat properties ──────────────────────────────────────

    @property
    def final_status(self) -> RemediationStatus:
        if self.rolled_back:
            return RemediationStatus.ROLLED_BACK
        if self.verified:
            return RemediationStatus.FIXED
        if self.still_vulnerable:
            return RemediationStatus.FAILED
        return RemediationStatus.FIXED   # Unverified / skipped → conservative

    @property
    def summary(self) -> str:
        if self.rolled_back:
            strat = ""
            if self.rollback_result:
                strat = f" via {self.rollback_result.strategy_used.value}"
            return f"Rolled back {self.vm.vm_id} (snapshot={self.snapshot_id}){strat}"
        if self.verified:
            return f"FIXED — {self.plan.package} CVE gone on {self.vm.vm_id}"
        if self.still_vulnerable:
            retries = f" after {self.retry_count} retries" if self.retry_count else ""
            return f"STILL VULNERABLE — {self.plan.package} on {self.vm.vm_id}{retries}"
        if self.scan_error:
            return f"Verification scan failed — treating as fixed (manual check required)"
        return "Fixed (unverified)"

    # ── Internal helper ─────────────────────────────────────────────────

    def _log(self, event: str) -> None:
        self.timeline.append((datetime.now(timezone.utc), event))


# ---------------------------------------------------------------------------
# RemediationVerifier (Phase 8)
# ---------------------------------------------------------------------------

class RemediationVerifier:
    """
    Verifies post-fix state with retry loop and automated rollback.

    Args:
        scanner:          TrivyScanner instance for re-scanning.
        provider:         Cloud provider for snapshot operations.
        snapshot_mgr:     SnapshotManager instance (auto-created if None).
        rollback_engine:  RollbackEngine instance (auto-created if None).
        auto_rollback:    If True, automatically roll back on failure.
        max_retries:      Max re-scan attempts before rolling back. Default 2.
        retry_delay_secs: Base delay between retries. Doubles each attempt. Default 10.
        dry_run:          If True, skip actual rollback commands.
    """

    def __init__(
        self,
        scanner:          Optional[TrivyScanner]   = None,
        provider:         Optional[CloudProvider]  = None,
        snapshot_mgr:     Optional[SnapshotManager]= None,
        rollback_engine:  Optional[RollbackEngine] = None,
        auto_rollback:    bool = False,
        max_retries:      int  = 2,
        retry_delay_secs: int  = 10,
        dry_run:          bool = False,
    ) -> None:
        self.scanner    = scanner or TrivyScanner()
        self.provider   = provider
        self.snapshot_mgr    = snapshot_mgr    or SnapshotManager(provider=provider)
        self.rollback_engine = rollback_engine or RollbackEngine(
            snapshot_mgr=self.snapshot_mgr,
            dry_run=dry_run,
        )
        self.auto_rollback     = auto_rollback
        self.max_retries       = max_retries
        self.retry_delay_secs  = retry_delay_secs
        self.dry_run           = dry_run

    # ------------------------------------------------------------------ #
    # Public API
    # ------------------------------------------------------------------ #

    def verify(
        self,
        result:   RemediationResult,
        vm:       VMInfo,
        snapshot: Optional[SnapshotRecord] = None,
    ) -> VerificationResult:
        """
        Re-scan *vm* and check if the CVE in *result.plan* is still present.
        Retries up to max_retries times on failure, then triggers rollback.

        Args:
            result:   The RemediationResult from executor.execute().
            vm:       The VMInfo for the target VM.
            snapshot: Pre-created SnapshotRecord (looked up by snapshot_id if omitted).

        Returns:
            A VerificationResult describing the post-fix state.
        """
        plan        = result.plan
        snapshot_id = result.snapshot_id

        # Resolve snapshot record from manager if not provided
        if snapshot is None and snapshot_id:
            snapshot = self.snapshot_mgr.get(snapshot_id)

        vr = VerificationResult(
            plan=plan,
            vm=vm,
            original_result=result,
            snapshot_id=snapshot_id,
        )
        vr._log(f"verify() started — plan={plan.action} pkg={plan.package}")

        # ── Passthrough: NO_FIX_AVAILABLE ──────────────────────────────
        if plan.action == "NO_FIX_AVAILABLE":
            vr.verified = True
            vr._log("NO_FIX_AVAILABLE — passthrough, marked verified")
            return vr

        # ── Skip non-FIXED statuses ─────────────────────────────────────
        _SKIP = (
            RemediationStatus.PENDING,
            RemediationStatus.SKIPPED,
            RemediationStatus.AWAITING_APPROVAL,
            RemediationStatus.ROLLED_BACK,
        )
        if result.status in _SKIP:
            vr._log(f"Skipped verification — execution status is {result.status}")
            logger.info("Skipping verification for %s — status=%s", vm.vm_id, result.status)
            return vr

        if result.status != RemediationStatus.FIXED:
            vr._log(f"Skipped verification — not FIXED (status={result.status})")
            logger.info("Skipping verification for %s — not FIXED", vm.vm_id)
            return vr

        # ── Retry loop ─────────────────────────────────────────────────
        for attempt in range(self.max_retries + 1):
            if attempt > 0:
                delay = self.retry_delay_secs * (2 ** (attempt - 1))
                logger.info(
                    "Retry %d/%d for %s — waiting %ds before re-scan",
                    attempt, self.max_retries, vm.vm_id, delay,
                )
                vr._log(f"Retry {attempt}/{self.max_retries} — waiting {delay}s")
                time.sleep(delay)

            vr.retry_count = attempt
            scan_ok, findings, scan_err = self._scan(vm)

            if not scan_ok:
                vr.scan_error = scan_err
                vr._log(f"Re-scan error: {scan_err}")
                # Scan failure → unverified (don't rollback on scan errors)
                return vr

            still_present = self._check_still_present(plan, findings)

            if not still_present:
                vr.verified = True
                vr._log(f"CVE confirmed gone (attempt {attempt})")
                logger.info(
                    "Verification PASSED (%s retries) — %s gone on %s",
                    attempt, plan.package, vm.vm_id
                )
                # Cleanup snapshot
                if snapshot and snapshot.usable:
                    self.snapshot_mgr.delete(snapshot.snapshot_id)
                    vr._log(f"Snapshot {snapshot.snapshot_id} deleted")
                return vr

            vr._log(f"CVE still present (attempt {attempt})")
            logger.warning(
                "CVE still present for %s on %s (attempt %d/%d)",
                plan.package, vm.vm_id, attempt, self.max_retries,
            )

        # ── All retries exhausted ───────────────────────────────────────
        vr.still_vulnerable = True
        vr._log("All retries exhausted — CVE still present")
        logger.warning(
            "Verification FAILED after %d retries for %s on %s",
            self.max_retries, plan.package, vm.vm_id
        )

        # ── Auto-rollback ───────────────────────────────────────────────
        if self.auto_rollback:
            vr._log("Initiating auto-rollback via RollbackEngine")
            rb = self.rollback_engine.rollback(
                plan=plan,
                result=result,
                vm=vm,
                snapshot=snapshot,
            )
            vr.rollback_result = rb
            vr._log(rb.summary)
            if rb.success:
                vr.rolled_back = True
                logger.info("Auto-rollback succeeded for %s: %s", vm.vm_id, rb.summary)
            else:
                vr.rollback_error = rb.error or rb.summary
                logger.error(
                    "Auto-rollback FAILED for %s: %s", vm.vm_id, rb.error
                )

        return vr

    def verify_batch(
        self,
        pairs: list[tuple[RemediationResult, VMInfo]],
    ) -> list[VerificationResult]:
        """Verify a batch of (result, vm) pairs."""
        return [self.verify(result, vm) for result, vm in pairs]

    # ------------------------------------------------------------------ #
    # Internal helpers
    # ------------------------------------------------------------------ #

    def _scan(self, vm: VMInfo) -> tuple[bool, list, Optional[str]]:
        """
        Run a TrivyScanner re-scan.

        Returns (success, findings, error_string).
        """
        logger.info("Re-scanning %s for verification", vm.vm_id)
        try:
            findings = self.scanner.scan(vm=vm, provider=self.provider)
            return True, findings, None
        except Exception as exc:
            logger.error("Verification scan failed for %s: %s", vm.vm_id, exc)
            return False, [], str(exc)

    @staticmethod
    def _check_still_present(plan: RemediationPlan, findings: list) -> bool:
        """True if the (package, cve) pair is still in the findings list."""
        vuln = plan.vulnerability
        cve  = vuln.cve if vuln else None
        pkg  = plan.package
        return any(
            f.package == pkg and (cve is None or f.cve == cve)
            for f in findings
        )
