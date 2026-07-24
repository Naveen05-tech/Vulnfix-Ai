"""
Phase 4 tests — RemediationPlanner, RemediationExecutor, VulnFixAgent.

Tests cover:
  - OS-aware package manager detection
  - Exact shell command generation (apt/yum/dnf/apk/zypper)
  - Reboot heuristic for kernel/libc/openssl/systemd packages
  - Service restart detection for daemon packages
  - plan_all() deduplication
  - Executor dry-run mode
  - Executor DENY / REQUIRE_APPROVAL gating
  - Executor live SSM path (mocked)
  - Snapshot before fix
  - Agent analyze() → VmAnalysisReport grouping
  - Agent run() → AgentRunReport aggregates

Run with:
    pytest tests/test_phase4.py -v
"""

from __future__ import annotations

from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest

from app.agent.agent import AgentRunReport, VmAnalysisReport, VulnFixAgent
from app.agent.executor import (
    RemediationApprovalRequired,
    RemediationDeniedError,
    RemediationExecutor,
)
from app.agent.planner import (
    RemediationPlanner,
    _build_update_command,
    _detect_pkg_manager,
    _requires_reboot,
    _requires_service_restart,
)
from app.agent.validator import PolicyDecision, PolicyValidator
from app.cloud.base import CommandResult, VMInfo
from app.models.vulnerability import (
    Cloud,
    RemediationPlan,
    RemediationStatus,
    Severity,
    Vulnerability,
)


# ===========================================================================
# Helpers
# ===========================================================================

def _vuln(
    cve="CVE-2023-0001",
    package="libncurses6",
    installed="6.3-2",
    fixed="6.3-3",
    severity=Severity.HIGH,
    cloud="aws",
    vm_id="i-0test",
    os="ubuntu",
) -> Vulnerability:
    return Vulnerability(
        cloud=Cloud(cloud),
        vm_id=vm_id,
        os=os,
        cve=cve,
        package=package,
        installed_version=installed,
        fixed_version=fixed,
        severity=severity,
    )


def _vm(cloud="aws", vm_id="i-0test", os="ubuntu", status="running") -> VMInfo:
    return VMInfo(
        vm_id=vm_id, name="test-vm", cloud=cloud,
        region="us-east-1", status=status, os=os,
    )


# ===========================================================================
# Package manager detection
# ===========================================================================

class TestDetectPkgManager:

    def test_ubuntu_gives_apt_get(self):
        assert _detect_pkg_manager("ubuntu") == "apt-get"

    def test_debian_gives_apt_get(self):
        assert _detect_pkg_manager("debian") == "apt-get"

    def test_rhel_gives_yum(self):
        assert _detect_pkg_manager("rhel") == "yum"

    def test_centos_gives_yum(self):
        assert _detect_pkg_manager("centos") == "yum"

    def test_fedora_gives_dnf(self):
        assert _detect_pkg_manager("fedora") == "dnf"

    def test_amzn_gives_yum(self):
        assert _detect_pkg_manager("amzn") == "yum"

    def test_alpine_gives_apk(self):
        assert _detect_pkg_manager("alpine") == "apk"

    def test_suse_gives_zypper(self):
        assert _detect_pkg_manager("suse") == "zypper"

    def test_unknown_os_falls_back_to_apt_get(self):
        assert _detect_pkg_manager("gentoo") == "apt-get"

    def test_case_insensitive(self):
        assert _detect_pkg_manager("Ubuntu 22.04") == "apt-get"


# ===========================================================================
# Shell command generation
# ===========================================================================

class TestBuildUpdateCommand:

    def test_apt_with_version(self):
        cmd = _build_update_command("apt-get", "openssl", "3.0.2-0ubuntu1.10")
        assert "apt-get" in cmd
        assert "openssl=3.0.2-0ubuntu1.10" in cmd
        assert "DEBIAN_FRONTEND=noninteractive" in cmd

    def test_apt_without_version(self):
        cmd = _build_update_command("apt-get", "openssl")
        assert "apt-get" in cmd
        assert "openssl" in cmd
        assert "=" not in cmd.split("openssl")[1]   # no version pinning

    def test_yum_with_version(self):
        cmd = _build_update_command("yum", "openssl", "3.0")
        assert "yum update" in cmd
        assert "openssl" in cmd

    def test_dnf_command(self):
        cmd = _build_update_command("dnf", "curl", "7.88")
        assert "dnf" in cmd
        assert "curl" in cmd

    def test_apk_command(self):
        cmd = _build_update_command("apk", "busybox")
        assert "apk upgrade" in cmd
        assert "busybox" in cmd

    def test_zypper_command(self):
        cmd = _build_update_command("zypper", "glibc")
        assert "zypper update" in cmd
        assert "glibc" in cmd


# ===========================================================================
# Reboot heuristics
# ===========================================================================

class TestRequiresReboot:

    def test_libc6_requires_reboot(self):
        assert _requires_reboot("libc6") is True

    def test_systemd_requires_reboot(self):
        assert _requires_reboot("systemd") is True

    def test_openssl_requires_reboot(self):
        assert _requires_reboot("openssl") is True

    def test_linux_image_requires_reboot(self):
        assert _requires_reboot("linux-image-6.2.0-generic") is True

    def test_libncurses_no_reboot(self):
        assert _requires_reboot("libncurses6") is False

    def test_curl_no_reboot(self):
        assert _requires_reboot("curl") is False

    def test_python_no_reboot(self):
        assert _requires_reboot("python3") is False


# ===========================================================================
# Service restart detection
# ===========================================================================

class TestRequiresServiceRestart:

    def test_nginx_detected(self):
        assert _requires_service_restart("nginx") == "nginx"

    def test_apache2_detected(self):
        assert _requires_service_restart("apache2") == "apache2"

    def test_mysql_detected(self):
        assert _requires_service_restart("mysql-server-8.0") == "mysql"

    def test_redis_detected(self):
        assert _requires_service_restart("redis-server") == "redis"

    def test_libncurses_no_service(self):
        assert _requires_service_restart("libncurses6") is None

    def test_openssl_no_service_restart(self):
        # openssl triggers reboot, not a named service restart
        assert _requires_service_restart("openssl") is None


# ===========================================================================
# RemediationPlanner
# ===========================================================================

class TestRemediationPlannerPhase4:

    def test_plan_has_shell_command(self):
        planner = RemediationPlanner()
        vuln    = _vuln()
        plan    = planner.plan(vuln)
        assert plan.shell_command is not None
        assert len(plan.shell_command) > 0

    def test_plan_has_pkg_manager(self):
        planner = RemediationPlanner()
        plan    = planner.plan(_vuln(os="ubuntu"))
        assert plan.pkg_manager == "apt-get"

    def test_rhel_vm_uses_yum(self):
        planner = RemediationPlanner()
        plan    = planner.plan(_vuln(os="rhel"))
        assert plan.pkg_manager == "yum"
        assert "yum" in plan.shell_command

    def test_no_fix_plan_has_no_shell_command(self):
        planner = RemediationPlanner()
        vuln    = _vuln(fixed=None)
        vuln    = Vulnerability(
            cloud=Cloud.AWS, vm_id="i-0test", os="ubuntu",
            cve="CVE-2023-X", package="curl",
            installed_version="7.8", fixed_version=None,
            severity=Severity.MEDIUM,
        )
        plan = planner.plan(vuln)
        assert plan.action == "NO_FIX_AVAILABLE"
        assert plan.shell_command is None

    def test_plan_all_deduplicates_same_vm_pkg(self):
        planner = RemediationPlanner()
        # Two findings for the same (vm_id, package) — should produce 1 plan
        v1 = _vuln(cve="CVE-2023-0001")
        v2 = _vuln(cve="CVE-2023-0002")   # same pkg/vm as v1
        pairs = planner.plan_all([v1, v2])
        assert len(pairs) == 1

    def test_plan_all_keeps_different_packages(self):
        planner = RemediationPlanner()
        v1 = _vuln(package="libncurses6")
        v2 = _vuln(package="curl")
        pairs = planner.plan_all([v1, v2])
        assert len(pairs) == 2

    def test_openssl_reboot_triggers_approval(self):
        planner = RemediationPlanner()
        plan    = planner.plan(_vuln(package="openssl", severity=Severity.HIGH))
        assert plan.requires_reboot is True
        assert plan.requires_approval is True

    def test_critical_triggers_approval(self):
        planner = RemediationPlanner()
        plan    = planner.plan(_vuln(severity=Severity.CRITICAL))
        assert plan.requires_approval is True

    def test_high_non_reboot_pkg_no_approval(self):
        planner = RemediationPlanner()
        plan    = planner.plan(_vuln(package="libncurses6", severity=Severity.HIGH))
        assert plan.requires_approval is False


# ===========================================================================
# RemediationExecutor — dry-run
# ===========================================================================

class TestExecutorDryRun:

    def _executor(self) -> RemediationExecutor:
        provider = MagicMock()
        return RemediationExecutor(provider=provider, dry_run=True)

    def _allowed_plan(self) -> RemediationPlan:
        return RemediationPlan(
            action="PACKAGE_UPDATE",
            package="libncurses6",
            target_version="6.3-3",
            risk="HIGH",
            requires_reboot=False,
            requires_approval=False,
            reason="Test plan",
            shell_command="apt-get install --only-upgrade -y libncurses6=6.3-3",
            pkg_manager="apt-get",
        )

    def test_dry_run_returns_pending(self):
        executor = self._executor()
        result   = executor.execute(self._allowed_plan(), _vm())
        assert result.status == RemediationStatus.PENDING

    def test_dry_run_output_contains_dry_run_label(self):
        executor = self._executor()
        result   = executor.execute(self._allowed_plan(), _vm())
        assert "DRY RUN" in result.output

    def test_dry_run_output_contains_command(self):
        executor = self._executor()
        result   = executor.execute(self._allowed_plan(), _vm())
        assert "apt-get" in result.output

    def test_dry_run_does_not_call_provider(self):
        provider = MagicMock()
        executor = RemediationExecutor(provider=provider, dry_run=True)
        executor.execute(self._allowed_plan(), _vm())
        provider.execute_command.assert_not_called()

    def test_no_fix_plan_returns_skipped(self):
        executor = self._executor()
        plan     = RemediationPlan(
            action="NO_FIX_AVAILABLE",
            risk="HIGH",
            requires_reboot=False,
            requires_approval=False,
            reason="No fix known",
        )
        result = executor.execute(plan, _vm())
        assert result.status == RemediationStatus.SKIPPED

    def test_require_approval_returns_awaiting(self):
        executor = self._executor()
        plan     = RemediationPlan(
            action="VM_REBOOT",
            risk="HIGH",
            requires_reboot=True,
            requires_approval=True,
            reason="Reboot needed",
            shell_command="reboot",
        )
        result = executor.execute(plan, _vm())
        assert result.status == RemediationStatus.AWAITING_APPROVAL

    def test_denied_action_raises(self):
        executor = self._executor()
        plan     = RemediationPlan(
            action="SHELL_EXEC",
            risk="CRITICAL",
            requires_reboot=False,
            requires_approval=False,
            reason="Attacker plan",
            shell_command="rm -rf /",
        )
        with pytest.raises(RemediationDeniedError):
            executor.execute(plan, _vm())


# ===========================================================================
# RemediationExecutor — live mode
# ===========================================================================

class TestExecutorLiveMode:

    def _live_executor(self, provider) -> RemediationExecutor:
        return RemediationExecutor(
            provider=provider,
            dry_run=False,
            take_snapshot=True,
        )

    def _allowed_plan(self) -> RemediationPlan:
        return RemediationPlan(
            action="PACKAGE_UPDATE",
            package="libncurses6",
            target_version="6.3-3",
            risk="HIGH",
            requires_reboot=False,
            requires_approval=False,
            reason="Test",
            shell_command="apt-get install -y libncurses6=6.3-3",
            pkg_manager="apt-get",
        )

    def test_successful_execution_returns_fixed(self):
        provider = MagicMock()
        provider.create_snapshot.return_value = "snap-abc123"
        provider.execute_command.return_value = CommandResult(
            exit_code=0, stdout="Successfully installed libncurses6", stderr="", command=""
        )
        executor = self._live_executor(provider)
        result   = executor.execute(self._allowed_plan(), _vm())
        assert result.status == RemediationStatus.FIXED

    def test_successful_execution_records_snapshot_id(self):
        provider = MagicMock()
        provider.create_snapshot.return_value = "snap-xyz789"
        provider.execute_command.return_value = CommandResult(
            exit_code=0, stdout="done", stderr="", command=""
        )
        executor = self._live_executor(provider)
        result   = executor.execute(self._allowed_plan(), _vm())
        assert result.snapshot_id == "snap-xyz789"

    def test_non_zero_exit_returns_failed(self):
        provider = MagicMock()
        provider.create_snapshot.return_value = "snap-fail"
        provider.execute_command.return_value = CommandResult(
            exit_code=1, stdout="", stderr="E: Unable to locate package", command=""
        )
        executor = self._live_executor(provider)
        result   = executor.execute(self._allowed_plan(), _vm())
        assert result.status == RemediationStatus.FAILED

    def test_snapshot_failure_is_non_fatal(self):
        """Snapshot failure should log a warning but NOT abort execution."""
        provider = MagicMock()
        provider.create_snapshot.side_effect = Exception("Snapshot quota exceeded")
        provider.execute_command.return_value = CommandResult(
            exit_code=0, stdout="done", stderr="", command=""
        )
        executor = self._live_executor(provider)
        result   = executor.execute(self._allowed_plan(), _vm())
        # Execution still succeeds even though snapshot failed
        assert result.status == RemediationStatus.FIXED
        assert result.snapshot_id is None

    def test_command_dispatch_exception_returns_failed(self):
        provider = MagicMock()
        provider.create_snapshot.return_value = "snap-ok"
        provider.execute_command.side_effect = Exception("SSM timeout")
        executor = self._live_executor(provider)
        result   = executor.execute(self._allowed_plan(), _vm())
        assert result.status == RemediationStatus.FAILED
        assert "SSM timeout" in result.error


# ===========================================================================
# VulnFixAgent — analyze and aggregate
# ===========================================================================

class TestVulnFixAgentPhase4:

    def _mock_providers(self, cloud="aws"):
        """Return a mock cloud provider."""
        provider = MagicMock()
        provider.cloud_name = cloud
        provider.list_vms.return_value = []
        return provider

    def test_analyze_groups_by_vm(self):
        agent = VulnFixAgent(providers=[], dry_run=True)
        vulns = [
            _vuln(vm_id="vm-1", cve="CVE-A"),
            _vuln(vm_id="vm-1", cve="CVE-B", package="curl"),
            _vuln(vm_id="vm-2", cve="CVE-C"),
        ]
        reports = agent.analyze(vulns)
        vm_ids = [r.vm.vm_id for r in reports]
        assert "vm-1" in vm_ids
        assert "vm-2" in vm_ids
        assert len(reports) == 2

    def test_vm_report_auto_fixable_count(self):
        agent = VulnFixAgent(providers=[], dry_run=True)
        vulns = [
            _vuln(package="libncurses6", severity=Severity.HIGH),   # auto-fixable
            _vuln(package="curl",        severity=Severity.MEDIUM),  # auto-fixable
        ]
        reports = agent.analyze(vulns)
        assert len(reports) == 1
        auto = reports[0].auto_fixable
        assert len(auto) >= 1   # at least one (dedup may merge same vm/pkg)

    def test_vm_report_needs_approval_for_critical(self):
        agent = VulnFixAgent(providers=[], dry_run=True)
        vulns = [_vuln(severity=Severity.CRITICAL)]
        reports  = agent.analyze(vulns)
        approval = reports[0].needs_approval
        assert len(approval) == 1

    def test_vm_report_no_fix_for_missing_version(self):
        agent = VulnFixAgent(providers=[], dry_run=True)
        vuln = Vulnerability(
            cloud=Cloud.AWS, vm_id="i-0test", os="ubuntu",
            cve="CVE-NOFX", package="libwhatever",
            installed_version="1.0", fixed_version=None,
            severity=Severity.HIGH,
        )
        reports = agent.analyze([vuln])
        no_fix  = reports[0].no_fix
        assert len(no_fix) == 1

    def test_agent_run_report_totals(self):
        agent = VulnFixAgent(providers=[], dry_run=True)
        vulns = [
            _vuln(cve="CVE-A", package="libncurses6"),
            _vuln(cve="CVE-B", package="curl"),
        ]
        with patch.object(agent, "run_scan", return_value=vulns):
            report = agent.run()

        assert isinstance(report, AgentRunReport)
        assert report.dry_run is True
        assert report.total_findings >= 2

    def test_agent_run_returns_pending_results_in_dry_mode(self):
        agent = VulnFixAgent(providers=[], dry_run=True)
        vulns = [_vuln(package="libncurses6", severity=Severity.HIGH)]

        with patch.object(agent, "run_scan", return_value=vulns):
            report = agent.run()

        # All execution results should be PENDING or SKIPPED in dry-run
        for result in report.execution_results:
            assert result.status in (
                RemediationStatus.PENDING,
                RemediationStatus.SKIPPED,
                RemediationStatus.AWAITING_APPROVAL,
            )
