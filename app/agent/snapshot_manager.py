"""
SnapshotManager — Phase 8.

Manages the full lifecycle of pre-fix snapshots:
  create → track → restore (rollback) → delete (cleanup)

Design constraints:
  - Every snapshot is associated with a single (vm_id, plan_id) pair.
  - Snapshots are created BEFORE the executor runs any command.
  - A snapshot is deleted on successful verification.
  - A snapshot is used for restore on verification failure + auto_rollback.
  - If the cloud provider does not support snapshots, all operations are no-ops
    (graceful degradation — the agent still runs, just without rollback ability).

The SnapshotManager is provider-agnostic; it calls the CloudProvider interface
methods create_snapshot / delete_snapshot / rollback which each provider
must implement.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

from app.cloud.base import CloudProvider, VMInfo

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# SnapshotRecord — one entry in the tracking registry
# ---------------------------------------------------------------------------

@dataclass
class SnapshotRecord:
    """
    Tracks a single pre-fix snapshot.

    Attributes:
        snapshot_id:   Cloud-native snapshot ID (e.g. snap-0abc123 for AWS).
        vm_id:         ID of the VM the snapshot was taken from.
        plan_id:       Synthetic ID identifying the plan that triggered it.
        cloud:         Cloud provider name (aws / gcp).
        created_at:    UTC timestamp of snapshot creation.
        deleted:       True once the snapshot has been cleaned up.
        restored:      True once the snapshot has been used for rollback.
        error:         Error string if creation failed (snapshot_id will be empty).
    """
    snapshot_id: str
    vm_id:       str
    plan_id:     str
    cloud:       str
    created_at:  datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    deleted:     bool = False
    restored:    bool = False
    error:       Optional[str] = None

    @property
    def usable(self) -> bool:
        """True if the snapshot exists and can be used for rollback."""
        return bool(self.snapshot_id) and not self.deleted and not self.restored


# ---------------------------------------------------------------------------
# SnapshotManager
# ---------------------------------------------------------------------------

class SnapshotManager:
    """
    Manages pre-fix snapshot creation, tracking, restoration, and cleanup.

    Usage:
        mgr = SnapshotManager(provider=aws_provider)

        # Before executing a plan:
        record = mgr.create(vm, plan_id="plan-001")

        # After successful verification:
        mgr.delete(record.snapshot_id)

        # After verification failure + auto_rollback:
        success = mgr.restore(record.snapshot_id, vm)

    All operations are no-ops (return stub records / False) when:
        - provider is None
        - provider.create_snapshot raises an exception

    Args:
        provider:     Cloud provider (None → stub/no-op mode).
        max_tracked:  Maximum number of snapshots to track in memory.
                      Oldest are evicted if exceeded. Default 500.
    """

    def __init__(
        self,
        provider:    Optional[CloudProvider] = None,
        max_tracked: int = 500,
    ) -> None:
        self.provider    = provider
        self.max_tracked = max_tracked
        self._registry:  dict[str, SnapshotRecord] = {}   # snapshot_id -> record

    # ------------------------------------------------------------------ #
    # Public API
    # ------------------------------------------------------------------ #

    def create(
        self,
        vm:      VMInfo,
        plan_id: str,
        tags:    Optional[dict[str, str]] = None,
    ) -> SnapshotRecord:
        """
        Create a snapshot of *vm* before executing the associated plan.

        Args:
            vm:      The VM to snapshot.
            plan_id: A synthetic ID for the plan being executed.
            tags:    Optional key/value tags to attach to the snapshot.

        Returns:
            A SnapshotRecord. If creation fails, the record has snapshot_id=""
            and error is set — callers should check .usable before relying on it.
        """
        if self.provider is None:
            return self._stub_record(vm.vm_id, plan_id, "no-provider")

        logger.info("Creating pre-fix snapshot for %s (plan=%s)", vm.vm_id, plan_id)
        try:
            snapshot_id = self.provider.create_snapshot(
                vm,
                description=f"VulnFix pre-fix: plan={plan_id}",
                tags=tags or {"vulnfix": "pre-fix", "plan_id": plan_id},
            )
            record = SnapshotRecord(
                snapshot_id=snapshot_id or "",
                vm_id=vm.vm_id,
                plan_id=plan_id,
                cloud=vm.cloud,
            )
            if snapshot_id:
                logger.info(
                    "Snapshot created: %s for vm=%s plan=%s",
                    snapshot_id, vm.vm_id, plan_id
                )
            else:
                record.error = "Provider returned empty snapshot_id"
                logger.warning("Snapshot creation returned no ID for %s", vm.vm_id)
        except Exception as exc:
            logger.warning(
                "Snapshot creation failed for %s: %s — rollback unavailable",
                vm.vm_id, exc
            )
            record = SnapshotRecord(
                snapshot_id="",
                vm_id=vm.vm_id,
                plan_id=plan_id,
                cloud=vm.cloud,
                error=str(exc),
            )

        self._track(record)
        return record

    def delete(self, snapshot_id: str) -> bool:
        """
        Delete a snapshot after a successful fix (cleanup).

        Args:
            snapshot_id: The snapshot to delete.

        Returns:
            True on success, False on failure or if no-op.
        """
        if not snapshot_id or self.provider is None:
            return False

        record = self._registry.get(snapshot_id)
        if record and record.deleted:
            logger.debug("Snapshot %s already deleted", snapshot_id)
            return True

        try:
            self.provider.delete_snapshot(snapshot_id)
            if record:
                record.deleted = True
            logger.info("Snapshot %s deleted (fix verified)", snapshot_id)
            return True
        except Exception as exc:
            logger.warning("Could not delete snapshot %s: %s", snapshot_id, exc)
            return False

    def restore(self, snapshot_id: str, vm: VMInfo) -> bool:
        """
        Restore *vm* to the state captured in *snapshot_id* (rollback).

        Args:
            snapshot_id: The snapshot to restore from.
            vm:          The VM to roll back.

        Returns:
            True on success, False on failure or if no-op.
        """
        if not snapshot_id or self.provider is None:
            logger.warning(
                "Cannot restore %s — no snapshot_id or no provider", vm.vm_id
            )
            return False

        record = self._registry.get(snapshot_id)
        if record and record.restored:
            logger.warning("Snapshot %s already restored — skipping duplicate rollback", snapshot_id)
            return False

        logger.warning(
            "Rolling back %s to snapshot %s", vm.vm_id, snapshot_id
        )
        try:
            success = self.provider.rollback(vm, snapshot_id)
            if record:
                record.restored = bool(success)
            if success:
                logger.info("Rollback SUCCESS: %s restored to %s", vm.vm_id, snapshot_id)
            else:
                logger.warning(
                    "Rollback returned False for %s — may need manual intervention",
                    vm.vm_id
                )
            return bool(success)
        except Exception as exc:
            logger.error("Rollback FAILED for %s: %s", vm.vm_id, exc)
            return False

    # ------------------------------------------------------------------ #
    # Registry helpers
    # ------------------------------------------------------------------ #

    def get(self, snapshot_id: str) -> Optional[SnapshotRecord]:
        """Look up a snapshot record by ID."""
        return self._registry.get(snapshot_id)

    def list_active(self) -> list[SnapshotRecord]:
        """Return all snapshots that are still usable."""
        return [r for r in self._registry.values() if r.usable]

    def list_all(self) -> list[SnapshotRecord]:
        """Return all tracked snapshots (including deleted/restored)."""
        return list(self._registry.values())

    # ------------------------------------------------------------------ #
    # Internal helpers
    # ------------------------------------------------------------------ #

    def _track(self, record: SnapshotRecord) -> None:
        """Add a record to the in-memory registry, evicting oldest if needed."""
        if len(self._registry) >= self.max_tracked:
            # Evict the oldest entry
            oldest_key = next(iter(self._registry))
            self._registry.pop(oldest_key)
        if record.snapshot_id:
            self._registry[record.snapshot_id] = record
        else:
            # Still track error records with a synthetic key
            self._registry[f"err-{record.vm_id}-{record.plan_id}"] = record

    def _stub_record(self, vm_id: str, plan_id: str, reason: str) -> SnapshotRecord:
        return SnapshotRecord(
            snapshot_id="",
            vm_id=vm_id,
            plan_id=plan_id,
            cloud="unknown",
            error=f"No-op: {reason}",
        )
