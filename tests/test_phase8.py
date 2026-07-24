"""
Phase 8 tests — Rollback & Verification Automation.

Tests cover:

  SnapshotManager:
    - create() with provider mock → returns SnapshotRecord with snapshot_id
    - create() with no provider → stub record with usable=False
    - create() when provider raises → error record with usable=False
    - delete() removes snapshot via provider
    - delete() marks record.deleted=True
    - delete() is no-op when no provider
    - restore() calls provider.rollback
    - restore() returns False when snapshot already restored (duplicate guard)
    - restore() returns False when no provider
    - list_active() returns only usable records
    - registry eviction when max_tracked exceeded
    - get() by snapshot_id

  RollbackEngine:
    - rollback() in dry_run returns success=False, no commands run
    - rollback() with no snapshot and no downgrade path → NONE strategy
    - _can_downgrade() True when plan has pkg_manager, package, vuln
    - _can_downgrade() False when pkg_manager is missing
    - _build_downgrade_command() apt-get returns correct command
    - _build_downgrade_command() yum returns correct command
    - _build_downgrade_command() unknown mgr returns None
    - rollback() prefers PACKAGE_DOWNGRADE when prefer_downgrade=True
    - rollback() falls back to SNAPSHOT_RESTORE when downgrade fails
    - RollbackResult.summary contains strategy name

  RemediationVerifier (Phase 8 upgrade):
    - verify() with NO_FIX_AVAILABLE → verified=True, no scan
    - verify() skips PENDING / AWAITING_APPROVAL statuses
    - verify() on FIXED status: CVE gone → verified=True
    - verify() on FIXED status: CVE present once → retries
    - verify() CVE still present after all retries → still_vulnerable=True
    - verify() with auto_rollback=True: rollback called on failure
    - verify() auto_rollback success → rolled_back=True
    - verify() auto_rollback failure → rolled_back=False, rollback_error set
    - verify() scan error → unverified, no rollback
    - verify() snapshot cleaned up after successful fix
    - verify() timeline populated with events
    - VerificationResult.final_status mappings
    - verify_batch() processes multiple pairs

Run with:
    pytest tests/test_phase8.py -v
"""

from __future__ import annotations

from unittest.mock import MagicMock, patch, call
from datetime import datetime, timezone
from typing import Optional

import pytest

from app.agent.snapshot_manager import SnapshotManager, SnapshotRecord
from app.agent.rollback_engine import RollbackEngine, RollbackResult, RollbackStrategy
from app.agent.verifier import RemediationVerifier, VerificationResult
from app.cloud.base import VMInfo
from app.models.vulnerability import (
    Cloud,
    RemediationPlan,
    RemediationResult,
    RemediationStatus,
    Severity,
    Vulnerability,
)


# ===========================================================================
# Helpers / fixtures
# ===========================================================================

def _vm(vm_id: str = "i-0test", cloud: str = "aws") -> VMInfo:
    return VMInfo(
        vm_id=vm_id, name=vm_id, cloud=cloud,
        region="us-east-1", status="running", os="ubuntu",
    )


def _vuln(
    cve: str = "CVE-2023-0001",
    package: str = "libssl3",
    cloud: Cloud = Cloud.AWS,
) -> Vulnerability:
    return Vulnerability(
        cloud=cloud,
        vm_id="i-0test",
        os="ubuntu",
        cve=cve,
        package=package,
        installed_version="3.0.0-1",
        fixed_version="3.0.1-1",
        severity=Severity.HIGH,
        cvss_score=7.5,
    )


def _plan(
    package: str = "libssl3",
    action: str = "PACKAGE_UPDATE",
    vuln: Optional[Vulnerability] = None,
    pkg_manager: str = "apt-get",
) -> RemediationPlan:
    v = vuln or _vuln(package=package)
    p = RemediationPlan(
        action=action,
        package=package,
        target_version="3.0.1-1",
        risk="HIGH",
        requires_reboot=False,
        requires_approval=False,
        reason="Fix CVE",
        shell_command=f"apt-get install --only-upgrade -y {package}",
        pkg_manager=pkg_manager,
    )
    p.vulnerability = v
    return p


def _result(
    plan: Optional[RemediationPlan] = None,
    status: RemediationStatus = RemediationStatus.FIXED,
    snapshot_id: str = "snap-0abc123",
) -> RemediationResult:
    p = plan or _plan()
    return RemediationResult(
        plan=p,
        status=status,
        snapshot_id=snapshot_id,
        output="",
    )


def _mock_provider(snapshot_id: str = "snap-0mock", rollback_ok: bool = True) -> MagicMock:
    prov = MagicMock()
    prov.create_snapshot.return_value = snapshot_id
    prov.delete_snapshot.return_value = None
    prov.rollback.return_value = rollback_ok
    return prov


# ===========================================================================
# SnapshotManager
# ===========================================================================

class TestSnapshotManagerCreate:
    def test_create_with_provider_returns_record(self):
        prov = _mock_provider("snap-001")
        mgr  = SnapshotManager(provider=prov)
        rec  = mgr.create(_vm(), plan_id="plan-1")
        assert rec.snapshot_id == "snap-001"
        assert rec.vm_id == "i-0test"

    def test_create_calls_provider_create_snapshot(self):
        prov = _mock_provider()
        mgr  = SnapshotManager(provider=prov)
        mgr.create(_vm(), plan_id="plan-1")
        prov.create_snapshot.assert_called_once()

    def test_create_without_provider_returns_stub(self):
        mgr = SnapshotManager(provider=None)
        rec = mgr.create(_vm(), plan_id="plan-1")
        assert rec.snapshot_id == ""
        assert rec.usable is False

    def test_create_provider_raises_returns_error_record(self):
        prov = MagicMock()
        prov.create_snapshot.side_effect = Exception("AWS error")
        mgr = SnapshotManager(provider=prov)
        rec = mgr.create(_vm(), plan_id="plan-1")
        assert rec.snapshot_id == ""
        assert rec.error is not None
        assert rec.usable is False

    def test_create_tracks_record(self):
        prov = _mock_provider("snap-001")
        mgr  = SnapshotManager(provider=prov)
        rec  = mgr.create(_vm(), plan_id="plan-1")
        assert mgr.get("snap-001") is rec

    def test_create_passes_description_to_provider(self):
        prov = _mock_provider()
        mgr  = SnapshotManager(provider=prov)
        mgr.create(_vm(), plan_id="p1", tags={"vulnfix": "pre-fix"})
        # Provider must have been called with the VM as first arg
        prov.create_snapshot.assert_called_once()
        call_args = prov.create_snapshot.call_args
        # description must appear either as positional arg or keyword
        all_args = list(call_args[0]) + list(call_args[1].values())
        assert any("VulnFix" in str(a) or "pre-fix" in str(a) for a in all_args)


class TestSnapshotManagerDelete:
    def test_delete_calls_provider(self):
        prov = _mock_provider("snap-001")
        mgr  = SnapshotManager(provider=prov)
        rec  = mgr.create(_vm(), plan_id="plan-1")
        result = mgr.delete("snap-001")
        assert result is True
        prov.delete_snapshot.assert_called_once_with("snap-001")

    def test_delete_marks_record_deleted(self):
        prov = _mock_provider("snap-001")
        mgr  = SnapshotManager(provider=prov)
        mgr.create(_vm(), plan_id="plan-1")
        mgr.delete("snap-001")
        assert mgr.get("snap-001").deleted is True

    def test_delete_without_provider_returns_false(self):
        mgr = SnapshotManager(provider=None)
        assert mgr.delete("snap-001") is False

    def test_delete_already_deleted_is_idempotent(self):
        prov = _mock_provider("snap-001")
        mgr  = SnapshotManager(provider=prov)
        mgr.create(_vm(), plan_id="plan-1")
        mgr.delete("snap-001")
        # Second delete should not call provider again
        result = mgr.delete("snap-001")
        assert result is True
        assert prov.delete_snapshot.call_count == 1

    def test_delete_provider_raises_returns_false(self):
        prov = MagicMock()
        prov.create_snapshot.return_value = "snap-001"
        prov.delete_snapshot.side_effect = Exception("AWS error")
        mgr = SnapshotManager(provider=prov)
        mgr.create(_vm(), plan_id="plan-1")
        assert mgr.delete("snap-001") is False


class TestSnapshotManagerRestore:
    def test_restore_calls_provider_rollback(self):
        prov = _mock_provider("snap-001", rollback_ok=True)
        mgr  = SnapshotManager(provider=prov)
        mgr.create(_vm(), plan_id="plan-1")
        result = mgr.restore("snap-001", _vm())
        assert result is True
        prov.rollback.assert_called_once()

    def test_restore_returns_false_when_no_provider(self):
        mgr = SnapshotManager(provider=None)
        assert mgr.restore("snap-001", _vm()) is False

    def test_restore_duplicate_guard(self):
        prov = _mock_provider("snap-001", rollback_ok=True)
        mgr  = SnapshotManager(provider=prov)
        mgr.create(_vm(), plan_id="plan-1")
        mgr.restore("snap-001", _vm())   # first call
        result = mgr.restore("snap-001", _vm())  # duplicate
        assert result is False
        assert prov.rollback.call_count == 1

    def test_restore_provider_raises_returns_false(self):
        prov = MagicMock()
        prov.create_snapshot.return_value = "snap-001"
        prov.rollback.side_effect = Exception("AWS error")
        mgr = SnapshotManager(provider=prov)
        mgr.create(_vm(), plan_id="plan-1")
        assert mgr.restore("snap-001", _vm()) is False


class TestSnapshotManagerRegistry:
    def test_list_active_returns_only_usable(self):
        prov = _mock_provider("snap-001")
        mgr  = SnapshotManager(provider=prov)
        mgr.create(_vm(), plan_id="plan-1")
        active = mgr.list_active()
        assert len(active) == 1
        assert active[0].snapshot_id == "snap-001"

    def test_list_all_includes_deleted(self):
        prov = _mock_provider("snap-001")
        mgr  = SnapshotManager(provider=prov)
        mgr.create(_vm(), plan_id="plan-1")
        mgr.delete("snap-001")
        assert len(mgr.list_all()) >= 1

    def test_eviction_when_max_tracked_exceeded(self):
        prov = MagicMock()
        mgr  = SnapshotManager(provider=prov, max_tracked=2)
        for i in range(3):
            prov.create_snapshot.return_value = f"snap-{i:03d}"
            mgr.create(_vm(), plan_id=f"plan-{i}")
        # Registry should not exceed max_tracked
        assert len(mgr._registry) <= 2

    def test_get_returns_none_for_unknown_id(self):
        mgr = SnapshotManager(provider=None)
        assert mgr.get("snap-unknown") is None


# ===========================================================================
# SnapshotRecord
# ===========================================================================

class TestSnapshotRecord:
    def test_usable_with_valid_id(self):
        rec = SnapshotRecord(snapshot_id="snap-001", vm_id="i-0t", plan_id="p", cloud="aws")
        assert rec.usable is True

    def test_usable_false_when_empty_id(self):
        rec = SnapshotRecord(snapshot_id="", vm_id="i-0t", plan_id="p", cloud="aws")
        assert rec.usable is False

    def test_usable_false_when_deleted(self):
        rec = SnapshotRecord(snapshot_id="snap-001", vm_id="i-0t", plan_id="p", cloud="aws", deleted=True)
        assert rec.usable is False

    def test_usable_false_when_restored(self):
        rec = SnapshotRecord(snapshot_id="snap-001", vm_id="i-0t", plan_id="p", cloud="aws", restored=True)
        assert rec.usable is False


# ===========================================================================
# RollbackEngine
# ===========================================================================

class TestRollbackEngineCanDowngrade:
    def test_can_downgrade_true_with_full_plan(self):
        engine = RollbackEngine()
        assert engine._can_downgrade(_plan()) is True

    def test_can_downgrade_false_no_pkg_manager(self):
        engine = RollbackEngine()
        p = _plan(pkg_manager="")
        assert engine._can_downgrade(p) is False

    def test_can_downgrade_false_no_vuln(self):
        engine = RollbackEngine()
        p = _plan()
        p.vulnerability = None
        assert engine._can_downgrade(p) is False


class TestRollbackEngineBuildCommand:
    def test_apt_get_command(self):
        engine = RollbackEngine()
        cmd = engine._build_downgrade_command(_plan(pkg_manager="apt-get"))
        assert cmd is not None
        assert "apt-get" in cmd
        assert "libssl3" in " ".join(cmd)

    def test_yum_command(self):
        engine = RollbackEngine()
        p = _plan(pkg_manager="yum")
        cmd = engine._build_downgrade_command(p)
        assert cmd is not None
        assert "yum" in cmd[0]

    def test_dnf_command(self):
        engine = RollbackEngine()
        p = _plan(pkg_manager="dnf")
        cmd = engine._build_downgrade_command(p)
        assert cmd is not None
        assert "dnf" in cmd[0]

    def test_unknown_manager_returns_none(self):
        engine = RollbackEngine()
        p = _plan(pkg_manager="pacman")
        assert engine._build_downgrade_command(p) is None


class TestRollbackEngineDryRun:
    def test_dry_run_returns_no_execute(self):
        engine = RollbackEngine(dry_run=True)
        rb = engine.rollback(
            plan=_plan(),
            result=_result(),
            vm=_vm(),
        )
        assert rb.success is False
        assert "Dry-run" in rb.error

    def test_dry_run_strategy_none(self):
        prov = _mock_provider()
        mgr  = SnapshotManager(provider=prov)
        rec  = mgr.create(_vm(), plan_id="plan-1")
        engine = RollbackEngine(snapshot_mgr=mgr, dry_run=True)
        rb = engine.rollback(
            plan=_plan(),
            result=_result(snapshot_id=rec.snapshot_id),
            vm=_vm(),
            snapshot=rec,
        )
        assert rb.strategy_used == RollbackStrategy.NONE


class TestRollbackEngineNoStrategy:
    def test_no_downgrade_no_snapshot_returns_none(self):
        engine = RollbackEngine()
        p = _plan(pkg_manager="")   # can't downgrade
        rb = engine.rollback(
            plan=p,
            result=_result(snapshot_id=""),
            vm=_vm(),
        )
        assert rb.success is False
        assert rb.strategy_used == RollbackStrategy.NONE


class TestRollbackEngineSnapshotFallback:
    def test_falls_back_to_snapshot_when_downgrade_fails(self):
        prov = _mock_provider("snap-001", rollback_ok=True)
        mgr  = SnapshotManager(provider=prov)
        rec  = mgr.create(_vm(), plan_id="plan-1")

        engine = RollbackEngine(snapshot_mgr=mgr, prefer_downgrade=True)

        # Make downgrade fail (no apt-get on Windows)
        with patch.object(engine, "_run_downgrade", return_value=("fail", False)):
            rb = engine.rollback(
                plan=_plan(),
                result=_result(snapshot_id="snap-001"),
                vm=_vm(),
                snapshot=rec,
            )

        assert rb.success is True
        assert rb.strategy_used == RollbackStrategy.SNAPSHOT_RESTORE
        assert RollbackStrategy.PACKAGE_DOWNGRADE in rb.attempted

    def test_snapshot_restore_succeeds_directly(self):
        prov = _mock_provider("snap-001", rollback_ok=True)
        mgr  = SnapshotManager(provider=prov)
        rec  = mgr.create(_vm(), plan_id="plan-1")

        engine = RollbackEngine(snapshot_mgr=mgr, prefer_downgrade=False)
        rb = engine.rollback(
            plan=_plan(),
            result=_result(snapshot_id="snap-001"),
            vm=_vm(),
            snapshot=rec,
        )
        assert rb.success is True
        assert rb.strategy_used == RollbackStrategy.SNAPSHOT_RESTORE


class TestRollbackResult:
    def test_summary_success(self):
        rb = RollbackResult(success=True, strategy_used=RollbackStrategy.SNAPSHOT_RESTORE)
        assert "SUCCESS" in rb.summary
        assert "SNAPSHOT_RESTORE" in rb.summary

    def test_summary_failure(self):
        rb = RollbackResult(
            success=False,
            strategy_used=RollbackStrategy.NONE,
            attempted=[RollbackStrategy.PACKAGE_DOWNGRADE],
            error="both failed",
        )
        assert "FAILED" in rb.summary
        assert "PACKAGE_DOWNGRADE" in rb.summary


# ===========================================================================
# RemediationVerifier (Phase 8 upgrades)
# ===========================================================================

class TestVerifierNoFixPassthrough:
    def test_no_fix_verified_true(self):
        v  = RemediationVerifier(scanner=MagicMock())
        res = _result(plan=_plan(action="NO_FIX_AVAILABLE"), status=RemediationStatus.FIXED)
        vr = v.verify(res, _vm())
        assert vr.verified is True

    def test_no_fix_no_scan_called(self):
        scanner = MagicMock()
        v  = RemediationVerifier(scanner=scanner)
        res = _result(plan=_plan(action="NO_FIX_AVAILABLE"), status=RemediationStatus.FIXED)
        v.verify(res, _vm())
        scanner.scan.assert_not_called()


class TestVerifierSkipStatuses:
    @pytest.mark.parametrize("status", [
        RemediationStatus.PENDING,
        RemediationStatus.AWAITING_APPROVAL,
        RemediationStatus.SKIPPED,
        RemediationStatus.ROLLED_BACK,
    ])
    def test_skipped_statuses_not_verified(self, status):
        v  = RemediationVerifier(scanner=MagicMock())
        res = _result(status=status)
        vr = v.verify(res, _vm())
        assert vr.verified is False


class TestVerifierCveGone:
    def test_verified_when_cve_gone(self):
        scanner = MagicMock()
        scanner.scan.return_value = []   # empty findings = CVE gone
        v = RemediationVerifier(scanner=scanner, max_retries=0)
        vr = v.verify(_result(), _vm())
        assert vr.verified is True
        assert vr.still_vulnerable is False

    def test_snapshot_deleted_after_verified(self):
        scanner = MagicMock()
        scanner.scan.return_value = []
        prov = _mock_provider("snap-001")
        mgr  = SnapshotManager(provider=prov)
        rec  = mgr.create(_vm(), plan_id="plan-1")
        v = RemediationVerifier(scanner=scanner, snapshot_mgr=mgr, max_retries=0)
        v.verify(_result(snapshot_id="snap-001"), _vm(), snapshot=rec)
        # Snapshot should be deleted (cleanup)
        assert mgr.get("snap-001").deleted is True


class TestVerifierRetryLoop:
    def test_retry_on_cve_still_present(self):
        scanner = MagicMock()
        vuln = _vuln()
        # First call: CVE present; second call: gone
        scanner.scan.side_effect = [
            [vuln],   # attempt 0: still present
            [],       # attempt 1: gone
        ]
        v = RemediationVerifier(scanner=scanner, max_retries=1, retry_delay_secs=0)
        vr = v.verify(_result(), _vm())
        assert vr.verified is True
        assert vr.retry_count == 1

    def test_still_vulnerable_after_all_retries(self):
        scanner = MagicMock()
        vuln = _vuln()
        scanner.scan.return_value = [vuln]   # always present
        v = RemediationVerifier(scanner=scanner, max_retries=2, retry_delay_secs=0)
        vr = v.verify(_result(), _vm())
        assert vr.still_vulnerable is True
        assert vr.retry_count == 2

    def test_retry_count_in_result(self):
        scanner = MagicMock()
        scanner.scan.return_value = [_vuln()]
        v = RemediationVerifier(scanner=scanner, max_retries=3, retry_delay_secs=0)
        vr = v.verify(_result(), _vm())
        assert vr.retry_count == 3


class TestVerifierAutoRollback:
    def test_auto_rollback_on_failure_calls_engine(self):
        scanner = MagicMock()
        scanner.scan.return_value = [_vuln()]   # always present

        rb_engine = MagicMock()
        rb_engine.rollback.return_value = RollbackResult(
            success=True,
            strategy_used=RollbackStrategy.SNAPSHOT_RESTORE,
        )

        v = RemediationVerifier(
            scanner=scanner,
            rollback_engine=rb_engine,
            auto_rollback=True,
            max_retries=0,
            retry_delay_secs=0,
        )
        vr = v.verify(_result(), _vm())
        rb_engine.rollback.assert_called_once()
        assert vr.rolled_back is True

    def test_auto_rollback_success_rolled_back_true(self):
        scanner = MagicMock()
        scanner.scan.return_value = [_vuln()]
        rb_engine = MagicMock()
        rb_engine.rollback.return_value = RollbackResult(
            success=True, strategy_used=RollbackStrategy.PACKAGE_DOWNGRADE
        )
        v = RemediationVerifier(
            scanner=scanner, rollback_engine=rb_engine,
            auto_rollback=True, max_retries=0, retry_delay_secs=0,
        )
        vr = v.verify(_result(), _vm())
        assert vr.rolled_back is True
        assert vr.rollback_error is None

    def test_auto_rollback_failure_sets_error(self):
        scanner = MagicMock()
        scanner.scan.return_value = [_vuln()]
        rb_engine = MagicMock()
        rb_engine.rollback.return_value = RollbackResult(
            success=False,
            strategy_used=RollbackStrategy.NONE,
            error="all strategies failed",
        )
        v = RemediationVerifier(
            scanner=scanner, rollback_engine=rb_engine,
            auto_rollback=True, max_retries=0, retry_delay_secs=0,
        )
        vr = v.verify(_result(), _vm())
        assert vr.rolled_back is False
        assert vr.rollback_error is not None

    def test_no_auto_rollback_when_flag_false(self):
        scanner = MagicMock()
        scanner.scan.return_value = [_vuln()]
        rb_engine = MagicMock()
        v = RemediationVerifier(
            scanner=scanner, rollback_engine=rb_engine,
            auto_rollback=False, max_retries=0, retry_delay_secs=0,
        )
        v.verify(_result(), _vm())
        rb_engine.rollback.assert_not_called()


class TestVerifierScanError:
    def test_scan_error_returns_unverified(self):
        scanner = MagicMock()
        scanner.scan.side_effect = Exception("SSH timeout")
        v = RemediationVerifier(scanner=scanner, max_retries=0)
        vr = v.verify(_result(), _vm())
        assert vr.verified is False
        assert vr.scan_error is not None

    def test_scan_error_no_rollback(self):
        scanner = MagicMock()
        scanner.scan.side_effect = Exception("SSH timeout")
        rb_engine = MagicMock()
        v = RemediationVerifier(
            scanner=scanner, rollback_engine=rb_engine,
            auto_rollback=True, max_retries=0,
        )
        v.verify(_result(), _vm())
        rb_engine.rollback.assert_not_called()


class TestVerifierTimeline:
    def test_timeline_populated(self):
        scanner = MagicMock()
        scanner.scan.return_value = []
        v = RemediationVerifier(scanner=scanner, max_retries=0)
        vr = v.verify(_result(), _vm())
        assert len(vr.timeline) >= 1
        # Each entry is (datetime, str)
        ts, msg = vr.timeline[0]
        assert isinstance(ts, datetime)
        assert isinstance(msg, str)


class TestVerifierFinalStatus:
    def test_final_status_fixed(self):
        vr = VerificationResult(
            plan=_plan(), vm=_vm(), original_result=_result(),
            verified=True,
        )
        assert vr.final_status == RemediationStatus.FIXED

    def test_final_status_rolled_back(self):
        vr = VerificationResult(
            plan=_plan(), vm=_vm(), original_result=_result(),
            rolled_back=True,
        )
        assert vr.final_status == RemediationStatus.ROLLED_BACK

    def test_final_status_failed(self):
        vr = VerificationResult(
            plan=_plan(), vm=_vm(), original_result=_result(),
            still_vulnerable=True,
        )
        assert vr.final_status == RemediationStatus.FAILED


class TestVerifyBatch:
    def test_verify_batch_returns_correct_length(self):
        scanner = MagicMock()
        scanner.scan.return_value = []
        v = RemediationVerifier(scanner=scanner, max_retries=0)
        pairs = [(_result(), _vm()), (_result(), _vm("i-0other"))]
        results = v.verify_batch(pairs)
        assert len(results) == 2

    def test_verify_batch_all_verified(self):
        scanner = MagicMock()
        scanner.scan.return_value = []
        v = RemediationVerifier(scanner=scanner, max_retries=0)
        pairs = [(_result(), _vm()), (_result(), _vm("i-0other"))]
        results = v.verify_batch(pairs)
        for vr in results:
            assert vr.verified is True
