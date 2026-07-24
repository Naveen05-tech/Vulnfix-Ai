"""
Remediation Executor — Phase 4.

Takes an approved RemediationPlan and runs it on the target VM.

Execution flow:
  1. Pre-flight: validate plan is ALLOW (not REQUIRE_APPROVAL or DENY)
  2. Snapshot: create a disk snapshot for rollback capability
  3. Execute: run plan.shell_command via SSM (AWS) or SSH (GCP, Phase 5)
  4. Record:  write a RemediationResult with output, exit code, snapshot_id
  5. Verify:  (Phase 8) re-scan the VM and confirm the CVE is gone

Safety constraints (MUST NEVER be bypassed):
  - Executor always calls PolicyValidator.validate() before running
  - Dry-run mode is the default — set dry_run=False explicitly to execute
  - REQUIRE_APPROVAL plans are never auto-executed (require human sign-off)
  - DENY plans raise RemediationDeniedError immediately

Environment variables:
  VULNFIX_DRY_RUN    Set to '0' to allow real execution (default: '1')
  VULNFIX_SNAPSHOT   Set to '0' to skip pre-fix snapshots (default: '1')
"""

from __future__ import annotations

import logging
import os
from datetime import datetime, timezone
from typing import Optional

from app.agent.validator import PolicyDecision, PolicyValidator
from app.cloud.base import CloudProvider, VMInfo
from app.models.vulnerability import (
    RemediationPlan,
    RemediationResult,
    RemediationStatus,
)

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Custom exceptions
# ---------------------------------------------------------------------------

class RemediationDeniedError(Exception):
    """Raised when the policy engine denies a remediation plan."""


class RemediationApprovalRequired(Exception):
    """Raised when a plan requires human approval before execution."""


# ---------------------------------------------------------------------------
# RemediationExecutor
# ---------------------------------------------------------------------------

class RemediationExecutor:
    """
    Executes approved RemediationPlans against live VMs.

    Always operates in dry-run mode unless `dry_run=False` is explicitly set.
    Even in live mode, every plan is re-validated by PolicyValidator before
    any command runs.

    Usage (dry-run — safe default):
        executor = RemediationExecutor(provider=aws_provider)
        result = executor.execute(plan, vm)

    Usage (live execution — use only in lab/test environments):
        executor = RemediationExecutor(provider=aws_provider, dry_run=False)
        result = executor.execute(plan, vm)
    """

    def __init__(
        self,
        provider: CloudProvider,
        validator: Optional[PolicyValidator] = None,
        dry_run: bool = True,
        take_snapshot: bool = True,
    ) -> None:
        """
        Args:
            provider:      Cloud provider for SSM/SSH command execution.
            validator:     PolicyValidator instance (creates default if None).
            dry_run:       If True (default), log what WOULD happen without
                           actually running any commands on real VMs.
            take_snapshot: If True, create a disk snapshot before running
                           the fix command (for rollback capability).
        """
        self.provider  = provider
        self.validator = validator or PolicyValidator()
        # Explicit arg wins; env var VULNFIX_DRY_RUN=0 opts into live mode
        # (only consulted when the caller passes the default True)
        if not dry_run:
            self.dry_run = False
        else:
            self.dry_run = os.getenv("VULNFIX_DRY_RUN", "1") != "0"
        self.take_snapshot = take_snapshot and (
            os.getenv("VULNFIX_SNAPSHOT", "1") != "0"
        )

    # ------------------------------------------------------------------ #
    # Public API
    # ------------------------------------------------------------------ #

    def execute(
        self,
        plan: RemediationPlan,
        vm: VMInfo,
    ) -> RemediationResult:
        """
        Execute a single RemediationPlan against *vm*.

        Raises:
            RemediationDeniedError:    Plan is DENY — execution blocked.
            RemediationApprovalRequired: Plan is REQUIRE_APPROVAL — must
                                         be approved by a human first.

        Returns:
            RemediationResult recording what happened (or what would happen
            in dry-run mode).
        """
        now = datetime.now(timezone.utc)

        # --- Step 1: Re-validate (defense in depth) ---------------------
        validation = self.validator.validate(plan)

        if validation.decision == PolicyDecision.DENY:
            logger.error(
                "Plan DENIED for %s: %s", vm.vm_id, validation.reason
            )
            raise RemediationDeniedError(
                f"Policy denied plan '{plan.action}' on {vm.vm_id}: "
                f"{validation.reason}"
            )

        if validation.decision == PolicyDecision.REQUIRE_APPROVAL:
            logger.warning(
                "Plan AWAITING APPROVAL for %s: %s", vm.vm_id, validation.reason
            )
            return RemediationResult(
                plan=plan,
                status=RemediationStatus.AWAITING_APPROVAL,
                executed_at=now,
                output=f"[PENDING] Awaiting human approval: {validation.reason}",
            )

        if plan.action == "NO_FIX_AVAILABLE":
            return RemediationResult(
                plan=plan,
                status=RemediationStatus.SKIPPED,
                executed_at=now,
                output="No fix available — monitoring only.",
            )

        # --- Step 2: Dry-run short-circuit -----------------------------
        if self.dry_run:
            return self._dry_run_result(plan, vm, now)

        # --- Step 3: Pre-fix snapshot ----------------------------------
        snapshot_id: Optional[str] = None
        if self.take_snapshot:
            snapshot_id = self._take_snapshot(vm)

        # --- Step 4: Execute -------------------------------------------
        return self._run_command(plan, vm, snapshot_id, now)

    def execute_all(
        self,
        plans: list[tuple[RemediationPlan, VMInfo]],
        stop_on_error: bool = False,
    ) -> list[RemediationResult]:
        """
        Execute a batch of (plan, vm) pairs.

        Args:
            plans:         Ordered list of (plan, vm) tuples to execute.
            stop_on_error: If True, abort the batch on first failure.

        Returns:
            List of RemediationResult objects (one per plan).
        """
        results: list[RemediationResult] = []

        for plan, vm in plans:
            try:
                result = self.execute(plan, vm)
                results.append(result)

                if stop_on_error and result.status == RemediationStatus.FAILED:
                    logger.error(
                        "Stopping batch execution after failure on %s", vm.vm_id
                    )
                    break

            except RemediationDeniedError as exc:
                logger.error("Batch aborted — plan denied: %s", exc)
                if stop_on_error:
                    break
            except Exception as exc:
                logger.error(
                    "Unexpected error executing plan on %s: %s", vm.vm_id, exc
                )
                results.append(RemediationResult(
                    plan=plan,
                    status=RemediationStatus.FAILED,
                    error=str(exc),
                ))
                if stop_on_error:
                    break

        return results

    # ------------------------------------------------------------------ #
    # Internal helpers
    # ------------------------------------------------------------------ #

    def _dry_run_result(
        self,
        plan: RemediationPlan,
        vm: VMInfo,
        now: datetime,
    ) -> RemediationResult:
        """Return a PENDING result describing what WOULD happen."""
        cmd = plan.shell_command or f"[no command — action={plan.action}]"
        mode_note = (
            "\n  Set VULNFIX_DRY_RUN=0 (env) or dry_run=False to execute."
        )
        logger.info(
            "[DRY RUN] vm=%s action=%s pkg=%s cmd=%s",
            vm.vm_id, plan.action, plan.package, cmd
        )
        return RemediationResult(
            plan=plan,
            status=RemediationStatus.PENDING,
            executed_at=now,
            output=(
                f"[DRY RUN] Would execute on {vm.vm_id} ({vm.cloud}):\n"
                f"  Command : {cmd}\n"
                f"  Reboot  : {plan.requires_reboot}\n"
                f"  Mgr     : {plan.pkg_manager or 'N/A'}"
                f"{mode_note}"
            ),
        )

    def _take_snapshot(self, vm: VMInfo) -> Optional[str]:
        """
        Create a disk snapshot before applying the fix.
        Returns the snapshot ID on success, or None on failure (non-fatal).
        """
        try:
            snap_id = self.provider.create_snapshot(vm)
            logger.info("Snapshot created for %s: %s", vm.vm_id, snap_id)
            return snap_id
        except Exception as exc:
            # Non-fatal: log and continue. Rollback will be impossible though.
            logger.warning(
                "Failed to create snapshot for %s: %s — proceeding without backup",
                vm.vm_id, exc
            )
            return None

    def _run_command(
        self,
        plan: RemediationPlan,
        vm: VMInfo,
        snapshot_id: Optional[str],
        now: datetime,
    ) -> RemediationResult:
        """
        Run plan.shell_command on the VM via the cloud provider.
        Returns a RemediationResult reflecting the actual outcome.
        """
        cmd = plan.shell_command
        if not cmd:
            return RemediationResult(
                plan=plan,
                status=RemediationStatus.SKIPPED,
                executed_at=now,
                snapshot_id=snapshot_id,
                output="No shell command in plan — action skipped.",
            )

        logger.info(
            "Executing on %s: %s", vm.vm_id, cmd[:120]
        )

        try:
            result = self.provider.execute_command(vm, cmd)
        except Exception as exc:
            logger.error("Command dispatch failed for %s: %s", vm.vm_id, exc)
            return RemediationResult(
                plan=plan,
                status=RemediationStatus.FAILED,
                executed_at=now,
                snapshot_id=snapshot_id,
                error=str(exc),
                output="Command dispatch raised an exception.",
            )

        if result.exit_code == 0:
            logger.info(
                "Remediation SUCCESS on %s — exit 0", vm.vm_id
            )
            return RemediationResult(
                plan=plan,
                status=RemediationStatus.FIXED,
                executed_at=now,
                snapshot_id=snapshot_id,
                output=result.stdout[:2000],
                verified=False,   # Phase 8: re-scan to confirm
            )

        # Non-zero exit — command ran but failed
        logger.error(
            "Remediation FAILED on %s — exit %d: %s",
            vm.vm_id, result.exit_code, result.stderr[:300]
        )
        return RemediationResult(
            plan=plan,
            status=RemediationStatus.FAILED,
            executed_at=now,
            snapshot_id=snapshot_id,
            output=result.stdout[:1000],
            error=f"Exit code {result.exit_code}: {result.stderr[:500]}",
        )
