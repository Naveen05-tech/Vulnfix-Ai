"""
RollbackEngine — Phase 8.

Implements a two-stage rollback strategy after a verification failure:

  Stage 1 (PACKAGE_DOWNGRADE):
    Re-run the package manager to downgrade/reinstall the previous version.
    Fast, in-place, minimal disruption. Works only when the old version is
    still available in the package cache or repository.

  Stage 2 (SNAPSHOT_RESTORE):
    Restore the VM to the pre-fix disk snapshot. Slower but reliable.
    Requires a valid SnapshotRecord with .usable == True.

Strategy selection:
  - If stage 1 succeeds → DONE (snapshot is deleted as cleanup)
  - If stage 1 fails or is not possible → attempt stage 2
  - If both fail → return RollbackResult with success=False

Safety constraints:
  - The engine NEVER generates arbitrary shell commands.
  - Downgrade commands are constructed ONLY from the planner's stored
    plan.shell_command and plan.pkg_manager — already safety-validated.
  - Snapshot restore is delegated to SnapshotManager.restore().
"""

from __future__ import annotations

import logging
import shlex
import subprocess
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Optional

from app.agent.snapshot_manager import SnapshotManager, SnapshotRecord
from app.cloud.base import VMInfo
from app.models.vulnerability import RemediationPlan, RemediationResult

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# RollbackStrategy / RollbackResult
# ---------------------------------------------------------------------------

class RollbackStrategy(str, Enum):
    PACKAGE_DOWNGRADE = "PACKAGE_DOWNGRADE"   # re-run pkg manager to revert
    SNAPSHOT_RESTORE  = "SNAPSHOT_RESTORE"    # restore disk snapshot
    NONE              = "NONE"                # no rollback possible


@dataclass
class RollbackResult:
    """
    Outcome of a rollback attempt.

    Attributes:
        success:         True if the rollback was completed.
        strategy_used:   Which rollback stage succeeded (or NONE).
        attempted:       All strategies that were tried, in order.
        error:           Error message if all strategies failed.
        downgrade_output: stdout/stderr from the package downgrade command.
        snapshot_id:     Snapshot used for restore (if SNAPSHOT_RESTORE).
        executed_at:     UTC timestamp of rollback completion.
    """
    success:          bool
    strategy_used:    RollbackStrategy
    attempted:        list[RollbackStrategy] = field(default_factory=list)
    error:            Optional[str]  = None
    downgrade_output: Optional[str]  = None
    snapshot_id:      Optional[str]  = None
    executed_at:      datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    @property
    def summary(self) -> str:
        if self.success:
            return f"Rollback SUCCESS via {self.strategy_used.value}"
        tried = ", ".join(s.value for s in self.attempted)
        return f"Rollback FAILED (tried: {tried}): {self.error or 'unknown error'}"


# ---------------------------------------------------------------------------
# RollbackEngine
# ---------------------------------------------------------------------------

class RollbackEngine:
    """
    Executes a two-stage rollback when a fix verification fails.

    Args:
        snapshot_mgr:        SnapshotManager instance.
        timeout:             Timeout in seconds for package downgrade commands.
        prefer_downgrade:    If True (default), tries package downgrade first.
                             If False, goes straight to snapshot restore.
        dry_run:             If True, logs the rollback plan without executing it.
    """

    def __init__(
        self,
        snapshot_mgr:     Optional[SnapshotManager] = None,
        timeout:          int  = 120,
        prefer_downgrade: bool = True,
        dry_run:          bool = False,
    ) -> None:
        self.snapshot_mgr     = snapshot_mgr or SnapshotManager()
        self.timeout          = timeout
        self.prefer_downgrade = prefer_downgrade
        self.dry_run          = dry_run

    def rollback(
        self,
        plan:     RemediationPlan,
        result:   RemediationResult,
        vm:       VMInfo,
        snapshot: Optional[SnapshotRecord] = None,
    ) -> RollbackResult:
        """
        Attempt rollback using the configured strategy cascade.

        Args:
            plan:     The remediation plan that failed verification.
            result:   The execution result (carries snapshot_id).
            vm:       The VM to roll back.
            snapshot: Pre-fetched SnapshotRecord (optional — looked up by snapshot_id
                      from result if not provided).

        Returns:
            RollbackResult describing the outcome.
        """
        # Resolve snapshot record
        if snapshot is None and result.snapshot_id:
            snapshot = self.snapshot_mgr.get(result.snapshot_id)

        # Determine ordered strategy list
        strategies: list[RollbackStrategy] = []
        if self.prefer_downgrade and self._can_downgrade(plan):
            strategies.append(RollbackStrategy.PACKAGE_DOWNGRADE)
        if snapshot and snapshot.usable:
            strategies.append(RollbackStrategy.SNAPSHOT_RESTORE)

        if not strategies:
            return RollbackResult(
                success=False,
                strategy_used=RollbackStrategy.NONE,
                error="No rollback strategy available (no downgrade path and no usable snapshot).",
            )

        if self.dry_run:
            logger.info(
                "[DRY-RUN] Rollback plan for %s: would try %s",
                vm.vm_id,
                [s.value for s in strategies],
            )
            return RollbackResult(
                success=False,
                strategy_used=RollbackStrategy.NONE,
                attempted=strategies,
                error="Dry-run: rollback not executed.",
            )

        attempted: list[RollbackStrategy] = []

        # ── Stage 1: Package downgrade ───────────────────────────────────
        if RollbackStrategy.PACKAGE_DOWNGRADE in strategies:
            attempted.append(RollbackStrategy.PACKAGE_DOWNGRADE)
            output, ok = self._run_downgrade(plan, vm)
            if ok:
                # Downgrade worked — clean up snapshot
                if snapshot and snapshot.snapshot_id:
                    self.snapshot_mgr.delete(snapshot.snapshot_id)
                return RollbackResult(
                    success=True,
                    strategy_used=RollbackStrategy.PACKAGE_DOWNGRADE,
                    attempted=attempted,
                    downgrade_output=output,
                )
            logger.warning(
                "Package downgrade failed for %s, falling through to snapshot restore",
                vm.vm_id,
            )

        # ── Stage 2: Snapshot restore ────────────────────────────────────
        if RollbackStrategy.SNAPSHOT_RESTORE in strategies and snapshot:
            attempted.append(RollbackStrategy.SNAPSHOT_RESTORE)
            ok = self.snapshot_mgr.restore(snapshot.snapshot_id, vm)
            if ok:
                return RollbackResult(
                    success=True,
                    strategy_used=RollbackStrategy.SNAPSHOT_RESTORE,
                    attempted=attempted,
                    snapshot_id=snapshot.snapshot_id,
                )

        return RollbackResult(
            success=False,
            strategy_used=RollbackStrategy.NONE,
            attempted=attempted,
            error=f"All rollback strategies exhausted for {vm.vm_id}.",
        )

    # ------------------------------------------------------------------ #
    # Internal helpers
    # ------------------------------------------------------------------ #

    def _can_downgrade(self, plan: RemediationPlan) -> bool:
        """True if we have enough info to attempt a package downgrade."""
        return bool(
            plan.pkg_manager
            and plan.package
            and plan.vulnerability
            and plan.vulnerability.installed_version
        )

    def _build_downgrade_command(self, plan: RemediationPlan) -> Optional[list[str]]:
        """
        Build a safe package downgrade command from plan metadata.

        Returns None if the command cannot be safely constructed.
        """
        pkg     = plan.package
        version = plan.vulnerability.installed_version if plan.vulnerability else None
        mgr     = plan.pkg_manager

        if not (pkg and version and mgr):
            return None

        # Only support known-safe package managers to prevent injection
        if mgr == "apt-get":
            return [
                "apt-get", "install", "--only-upgrade", "-y",
                f"{pkg}={version}",
            ]
        elif mgr in ("yum", "dnf"):
            return [
                mgr, "downgrade", "-y",
                f"{pkg}-{version}",
            ]
        else:
            logger.debug("Unsupported pkg_manager for downgrade: %s", mgr)
            return None

    def _run_downgrade(self, plan: RemediationPlan, vm: VMInfo) -> tuple[str, bool]:
        """
        Execute the package downgrade command locally (for stub VMs).

        Returns (output, success).
        """
        cmd = self._build_downgrade_command(plan)
        if cmd is None:
            return ("No downgrade command constructed.", False)

        logger.info("Attempting package downgrade on %s: %s", vm.vm_id, shlex.join(cmd))

        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.timeout,
            )
            output = (proc.stdout + proc.stderr).strip()
            success = proc.returncode == 0
            if success:
                logger.info("Package downgrade succeeded for %s", vm.vm_id)
            else:
                logger.warning(
                    "Package downgrade failed (rc=%d) for %s: %s",
                    proc.returncode, vm.vm_id, output[:200],
                )
            return (output, success)
        except subprocess.TimeoutExpired:
            return (f"Downgrade timed out after {self.timeout}s", False)
        except FileNotFoundError:
            return (f"Package manager '{cmd[0]}' not found on this host", False)
        except Exception as exc:
            return (str(exc), False)
