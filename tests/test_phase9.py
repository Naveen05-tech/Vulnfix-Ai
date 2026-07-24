"""
Phase 9 tests — Final Report & Metrics.

Tests cover:

  MetricsCollector:
    - fix_rate = fixed / executed
    - rollback_rate = rolled_back / executed
    - no_fix_ratio = no_fix / total
    - policy_gate_rate = (DENY + REQUIRE_APPROVAL) / total
    - mean_cvss across findings with scores
    - mean_cvss is None when no CVSS scores present
    - severity_dist counts per bucket
    - cloud_breakdown per cloud
    - retry_usage from verification results
    - approval_backlog counts AWAITING_APPROVAL findings
    - as_dict() serializable to JSON
    - as_markdown_table() contains expected rows

  TrendTracker:
    - delta() returns has_previous=False on first run (empty history)
    - record() creates history file
    - delta() after one record: has_previous=True
    - new_cves detected when CVEs added
    - resolved_cves detected when CVEs removed
    - regression_cves: previously fixed, now reappearing
    - fix_rate_delta computed correctly
    - mean_cvss_delta computed correctly
    - load_history() returns all entries
    - max_entries pruning (oldest dropped)
    - history file survives corruption (returns empty)
    - TrendDelta.as_dict() serializable
    - TrendDelta.as_markdown() contains expected sections
    - TrendDelta.regression_detected property

  ReportGenerator (Phase 9 integration):
    - build() with metrics kwarg embeds metrics dict
    - build() with trend_delta kwarg embeds trend_delta dict
    - to_json() contains metrics and trend_delta keys
    - to_markdown() contains Metrics section when metrics provided
    - to_markdown() contains Trend section when trend_delta provided
    - to_markdown() shows regression alert

Run with:
    pytest tests/test_phase9.py -v
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from app.reports.metrics import MetricsCollector, RunMetrics
from app.reports.trend_tracker import TrendTracker, TrendDelta, HistoryEntry
from app.reports.report import ReportGenerator, RemediationReport, FindingRecord


# ===========================================================================
# Helpers
# ===========================================================================

def _finding(
    cve: str = "CVE-2023-0001",
    cloud: str = "aws",
    vm_id: str = "i-0test",
    severity: str = "HIGH",
    cvss_score: float = 7.5,
    action: str = "PACKAGE_UPDATE",
    policy_decision: str = "ALLOW",
    exec_status: str = "FIXED",
    rolled_back: bool = False,
) -> FindingRecord:
    return FindingRecord(
        cloud=cloud,
        vm_id=vm_id,
        os="ubuntu",
        cve=cve,
        package="libssl3",
        installed_version="3.0.0",
        fixed_version="3.0.1",
        severity=severity,
        cvss_score=cvss_score,
        action=action,
        command="apt-get install -y libssl3",
        policy_decision=policy_decision,
        exec_status=exec_status,
        verified=(exec_status == "FIXED"),
        rolled_back=rolled_back,
        snapshot_id="snap-001" if rolled_back else None,
    )


def _report(findings: list[FindingRecord], dry_run: bool = False) -> RemediationReport:
    """Build a minimal RemediationReport from a list of FindingRecords."""
    n_fixed      = sum(1 for f in findings if f.exec_status == "FIXED")
    n_failed     = sum(1 for f in findings if f.exec_status == "FAILED")
    n_rolled     = sum(1 for f in findings if f.rolled_back)
    n_exec       = sum(1 for f in findings if f.exec_status not in
                       ("PENDING", "NOT_RUN", "SKIPPED", "AWAITING_APPROVAL"))
    n_approval   = sum(1 for f in findings if f.exec_status == "AWAITING_APPROVAL")
    n_no_fix     = sum(1 for f in findings if f.action == "NO_FIX_AVAILABLE")

    overall = "DRY_RUN" if dry_run else ("PASS" if n_failed == 0 and n_exec > 0 else "FAIL")

    return RemediationReport(
        generated_at="2026-01-01T00:00:00+00:00",
        dry_run=dry_run,
        total_findings=len(findings),
        total_auto_fix=n_exec,
        total_approval=n_approval,
        total_no_fix=n_no_fix,
        total_executed=n_exec,
        total_fixed=n_fixed,
        total_failed=n_failed,
        total_rolled_back=n_rolled,
        overall_status=overall,
        findings=findings,
    )


def _vr(retry_count: int = 0) -> MagicMock:
    """Stub VerificationResult with retry_count."""
    vr = MagicMock()
    vr.retry_count = retry_count
    return vr


# ===========================================================================
# MetricsCollector
# ===========================================================================

class TestMetricsCollectorRates:
    def test_fix_rate_all_fixed(self):
        findings = [_finding(exec_status="FIXED") for _ in range(4)]
        collector = MetricsCollector()
        m = collector.collect(_report(findings))
        assert m.fix_rate == 1.0

    def test_fix_rate_none_fixed(self):
        findings = [_finding(exec_status="FAILED") for _ in range(3)]
        collector = MetricsCollector()
        m = collector.collect(_report(findings))
        assert m.fix_rate == 0.0

    def test_fix_rate_partial(self):
        findings = [
            _finding(exec_status="FIXED"),
            _finding(cve="CVE-B", exec_status="FAILED"),
        ]
        collector = MetricsCollector()
        m = collector.collect(_report(findings))
        assert m.fix_rate == pytest.approx(0.5)

    def test_rollback_rate(self):
        findings = [
            _finding(exec_status="ROLLED_BACK", rolled_back=True),
            _finding(cve="CVE-B", exec_status="FIXED"),
        ]
        # Manually set exec_status for rolled_back finding
        findings[0].exec_status = "FIXED"  # rolled_back is tracked separately
        findings[0].rolled_back = True
        collector = MetricsCollector()
        m = collector.collect(_report(findings))
        assert m.rollback_rate == pytest.approx(0.5)

    def test_no_fix_ratio(self):
        findings = [
            _finding(action="NO_FIX_AVAILABLE", exec_status="PENDING"),
            _finding(cve="CVE-B"),
        ]
        collector = MetricsCollector()
        m = collector.collect(_report(findings))
        assert m.no_fix_ratio == pytest.approx(0.5)

    def test_fix_rate_zero_executed(self):
        findings = [_finding(exec_status="PENDING")]
        collector = MetricsCollector()
        m = collector.collect(_report(findings))
        assert m.fix_rate == 0.0

    def test_policy_gate_rate(self):
        findings = [
            _finding(policy_decision="DENY"),
            _finding(cve="CVE-B", policy_decision="REQUIRE_APPROVAL"),
            _finding(cve="CVE-C", policy_decision="ALLOW"),
        ]
        collector = MetricsCollector()
        m = collector.collect(_report(findings))
        assert m.policy_gate_rate == pytest.approx(2 / 3)

    def test_approval_backlog_counts_awaiting(self):
        findings = [
            _finding(exec_status="AWAITING_APPROVAL", policy_decision="REQUIRE_APPROVAL"),
            _finding(cve="CVE-B", exec_status="FIXED"),
        ]
        collector = MetricsCollector()
        m = collector.collect(_report(findings))
        assert m.approval_backlog >= 1


class TestMetricsCollectorCvss:
    def test_mean_cvss_simple(self):
        findings = [
            _finding(cvss_score=6.0),
            _finding(cve="CVE-B", cvss_score=8.0),
        ]
        m = MetricsCollector().collect(_report(findings))
        assert m.mean_cvss == pytest.approx(7.0)

    def test_mean_cvss_none_when_no_scores(self):
        f = _finding()
        f.cvss_score = None
        m = MetricsCollector().collect(_report([f]))
        assert m.mean_cvss is None

    def test_mean_cvss_ignores_none_scores(self):
        f1 = _finding(cvss_score=8.0)
        f2 = _finding(cve="CVE-B")
        f2.cvss_score = None
        m = MetricsCollector().collect(_report([f1, f2]))
        assert m.mean_cvss == pytest.approx(8.0)


class TestMetricsCollectorSeverityDist:
    def test_severity_dist(self):
        findings = [
            _finding(severity="CRITICAL"),
            _finding(cve="CVE-B", severity="HIGH"),
            _finding(cve="CVE-C", severity="HIGH"),
            _finding(cve="CVE-D", severity="MEDIUM"),
        ]
        m = MetricsCollector().collect(_report(findings))
        assert m.severity_dist["CRITICAL"] == 1
        assert m.severity_dist["HIGH"] == 2
        assert m.severity_dist["MEDIUM"] == 1

    def test_severity_dist_empty(self):
        m = MetricsCollector().collect(_report([]))
        assert m.severity_dist == {}


class TestMetricsCollectorCloudBreakdown:
    def test_cloud_breakdown_single_cloud(self):
        findings = [
            _finding(cloud="aws", exec_status="FIXED"),
            _finding(cve="CVE-B", cloud="aws", exec_status="FAILED"),
        ]
        m = MetricsCollector().collect(_report(findings))
        assert "aws" in m.cloud_breakdown
        assert m.cloud_breakdown["aws"]["findings"] == 2
        assert m.cloud_breakdown["aws"]["fixed"] == 1

    def test_cloud_breakdown_multi_cloud(self):
        findings = [
            _finding(cloud="aws"),
            _finding(cve="CVE-B", cloud="gcp"),
        ]
        m = MetricsCollector().collect(_report(findings))
        assert "aws" in m.cloud_breakdown
        assert "gcp" in m.cloud_breakdown

    def test_cloud_breakdown_rolled_back(self):
        f = _finding(cloud="aws", exec_status="FIXED", rolled_back=True)
        m = MetricsCollector().collect(_report([f]))
        assert m.cloud_breakdown["aws"]["rolled_back"] == 1


class TestMetricsCollectorRetry:
    def test_retry_usage_from_verifications(self):
        vrs = [_vr(retry_count=2), _vr(retry_count=3)]
        m = MetricsCollector().collect(_report([_finding()]), verifications=vrs)
        assert m.retry_usage == 5

    def test_retry_usage_zero_when_no_verifications(self):
        m = MetricsCollector().collect(_report([_finding()]))
        assert m.retry_usage == 0


class TestMetricsOutputFormats:
    def test_as_dict_serializable(self):
        m = MetricsCollector().collect(_report([_finding()]))
        d = m.as_dict()
        json.dumps(d)   # must not raise

    def test_as_markdown_table_contains_fix_rate(self):
        m = MetricsCollector().collect(_report([_finding()]))
        md = m.as_markdown_table()
        assert "Fix rate" in md

    def test_as_markdown_table_contains_severity(self):
        findings = [_finding(severity="CRITICAL")]
        m = MetricsCollector().collect(_report(findings))
        md = m.as_markdown_table()
        assert "CRITICAL" in md


# ===========================================================================
# TrendTracker
# ===========================================================================

class TestTrendTrackerFirstRun:
    def test_delta_first_run_no_previous(self, tmp_path):
        tracker = TrendTracker(history_path=tmp_path / "h.jsonl")
        m = MetricsCollector().collect(_report([_finding()]))
        delta = tracker.delta(m, ["CVE-2023-0001"], ["CVE-2023-0001"])
        assert delta.has_previous is False

    def test_record_creates_file(self, tmp_path):
        tracker = TrendTracker(history_path=tmp_path / "h.jsonl")
        m = MetricsCollector().collect(_report([_finding()]))
        tracker.record(m, ["CVE-2023-0001"], ["CVE-2023-0001"])
        assert (tmp_path / "h.jsonl").exists()

    def test_load_history_empty_on_no_file(self, tmp_path):
        tracker = TrendTracker(history_path=tmp_path / "missing.jsonl")
        assert tracker.load_history() == []


class TestTrendTrackerDelta:
    def _setup(self, tmp_path, prev_cves, prev_fixed, prev_fix_rate=0.5, prev_cvss=7.0):
        """Record a previous run to the history file."""
        tracker = TrendTracker(history_path=tmp_path / "h.jsonl")
        # Build a fake RunMetrics for the previous run
        m = MagicMock()
        m.as_dict.return_value = {"fix_rate": prev_fix_rate, "mean_cvss": prev_cvss}
        m.fix_rate = prev_fix_rate
        m.mean_cvss = prev_cvss
        tracker.record(m, prev_cves, prev_fixed)
        return tracker

    def test_has_previous_after_record(self, tmp_path):
        tracker = self._setup(tmp_path, ["CVE-A"], ["CVE-A"])
        m = MagicMock()
        m.fix_rate = 0.8
        m.mean_cvss = 7.5
        delta = tracker.delta(m, ["CVE-A"], ["CVE-A"])
        assert delta.has_previous is True

    def test_new_cves_detected(self, tmp_path):
        tracker = self._setup(tmp_path, ["CVE-A"], ["CVE-A"])
        m = MagicMock(); m.fix_rate = 0.0; m.mean_cvss = None
        delta = tracker.delta(m, ["CVE-A", "CVE-B"], ["CVE-A"])
        assert "CVE-B" in delta.new_cves

    def test_resolved_cves_detected(self, tmp_path):
        tracker = self._setup(tmp_path, ["CVE-A", "CVE-B"], ["CVE-A", "CVE-B"])
        m = MagicMock(); m.fix_rate = 1.0; m.mean_cvss = None
        delta = tracker.delta(m, ["CVE-A"], ["CVE-A"])
        assert "CVE-B" in delta.resolved_cves

    def test_regression_detected(self, tmp_path):
        # CVE-B was fixed before, now reappears without being fixed
        tracker = self._setup(tmp_path, ["CVE-A", "CVE-B"], ["CVE-A", "CVE-B"])
        m = MagicMock(); m.fix_rate = 0.0; m.mean_cvss = None
        # Current: CVE-B is present but NOT fixed (not in current_fixed_cves)
        delta = tracker.delta(m, ["CVE-A", "CVE-B"], ["CVE-A"])
        assert "CVE-B" in delta.regression_cves

    def test_regression_not_detected_when_fixed(self, tmp_path):
        tracker = self._setup(tmp_path, ["CVE-A", "CVE-B"], ["CVE-A", "CVE-B"])
        m = MagicMock(); m.fix_rate = 1.0; m.mean_cvss = None
        # CVE-B still fixed in current run
        delta = tracker.delta(m, ["CVE-A", "CVE-B"], ["CVE-A", "CVE-B"])
        assert "CVE-B" not in delta.regression_cves

    def test_fix_rate_delta(self, tmp_path):
        tracker = self._setup(tmp_path, ["CVE-A"], ["CVE-A"], prev_fix_rate=0.5)
        m = MagicMock(); m.fix_rate = 0.8; m.mean_cvss = None
        delta = tracker.delta(m, ["CVE-A"], ["CVE-A"])
        assert delta.fix_rate_delta == pytest.approx(0.3)

    def test_mean_cvss_delta(self, tmp_path):
        tracker = self._setup(tmp_path, ["CVE-A"], [], prev_cvss=7.0)
        m = MagicMock(); m.fix_rate = 0.0; m.mean_cvss = 8.5
        delta = tracker.delta(m, ["CVE-A"], [])
        assert delta.mean_cvss_delta == pytest.approx(1.5)


class TestTrendTrackerPruning:
    def test_max_entries_pruning(self, tmp_path):
        tracker = TrendTracker(history_path=tmp_path / "h.jsonl", max_entries=3)
        m = MagicMock(); m.as_dict.return_value = {"fix_rate": 0.0, "mean_cvss": None}
        for i in range(5):
            tracker.record(m, [f"CVE-{i}"], [])
        history = tracker.load_history()
        assert len(history) == 3

    def test_load_history_returns_all(self, tmp_path):
        tracker = TrendTracker(history_path=tmp_path / "h.jsonl")
        m = MagicMock(); m.as_dict.return_value = {"fix_rate": 0.5, "mean_cvss": 7.0}
        tracker.record(m, ["CVE-A"], ["CVE-A"])
        tracker.record(m, ["CVE-B"], ["CVE-B"])
        history = tracker.load_history()
        assert len(history) == 2


class TestTrendDelta:
    def test_regression_detected_property_true(self):
        d = TrendDelta(has_previous=True, regression_cves=["CVE-X"])
        assert d.regression_detected is True

    def test_regression_detected_property_false(self):
        d = TrendDelta(has_previous=True)
        assert d.regression_detected is False

    def test_as_dict_serializable(self):
        d = TrendDelta(
            has_previous=True,
            new_cves=["CVE-X"],
            resolved_cves=["CVE-Y"],
            regression_cves=["CVE-Z"],
            fix_rate_delta=0.1,
            mean_cvss_delta=-0.5,
        )
        json.dumps(d.as_dict())  # must not raise

    def test_as_markdown_first_run(self):
        d = TrendDelta(has_previous=False)
        md = d.as_markdown()
        assert "First recorded run" in md

    def test_as_markdown_with_regression(self):
        d = TrendDelta(
            has_previous=True,
            regression_cves=["CVE-2023-9999"],
            fix_rate_delta=0.0,
        )
        md = d.as_markdown()
        assert "REGRESSION" in md
        assert "CVE-2023-9999" in md

    def test_as_markdown_resolved(self):
        d = TrendDelta(has_previous=True, resolved_cves=["CVE-2023-0001"])
        md = d.as_markdown()
        assert "resolved" in md.lower()


# ===========================================================================
# ReportGenerator Phase 9 integration
# ===========================================================================

class TestReportGeneratorPhase9:
    def _sample_report(self) -> RemediationReport:
        return _report([_finding(), _finding(cve="CVE-2023-0002", severity="CRITICAL")])

    def _metrics(self) -> RunMetrics:
        return MetricsCollector().collect(self._sample_report())

    def _trend(self) -> TrendDelta:
        return TrendDelta(
            has_previous=True,
            new_cves=["CVE-2023-0002"],
            resolved_cves=[],
            fix_rate_delta=0.05,
        )

    def test_build_embeds_metrics(self):
        agent_report = MagicMock()
        agent_report.dry_run = False
        agent_report.vm_reports = []
        agent_report.total_findings = 0
        agent_report.total_auto_fixable = 0
        agent_report.total_needs_approval = 0
        agent_report.total_no_fix = 0
        agent_report.execution_results = []

        m = self._metrics()
        gen = ReportGenerator()
        rep = gen.build(agent_report, metrics=m)
        assert rep.metrics is not None
        assert "fix_rate" in rep.metrics

    def test_build_embeds_trend_delta(self):
        agent_report = MagicMock()
        agent_report.dry_run = False
        agent_report.vm_reports = []
        agent_report.total_findings = 0
        agent_report.total_auto_fixable = 0
        agent_report.total_needs_approval = 0
        agent_report.total_no_fix = 0
        agent_report.execution_results = []

        td = self._trend()
        gen = ReportGenerator()
        rep = gen.build(agent_report, trend_delta=td)
        assert rep.trend_delta is not None
        assert "has_previous" in rep.trend_delta

    def test_to_json_contains_metrics_key(self):
        sample = self._sample_report()
        m = self._metrics()
        sample.metrics = m.as_dict()
        gen = ReportGenerator()
        data = json.loads(gen.to_json(sample))
        assert "metrics" in data
        assert data["metrics"]["fix_rate"] is not None

    def test_to_json_contains_trend_delta_key(self):
        sample = self._sample_report()
        sample.trend_delta = self._trend().as_dict()
        gen = ReportGenerator()
        data = json.loads(gen.to_json(sample))
        assert "trend_delta" in data

    def test_to_markdown_contains_metrics_section(self):
        sample = self._sample_report()
        sample.metrics = self._metrics().as_dict()
        gen = ReportGenerator()
        md = gen.to_markdown(sample)
        assert "## Metrics" in md
        assert "Fix rate" in md

    def test_to_markdown_contains_trend_section(self):
        sample = self._sample_report()
        sample.trend_delta = self._trend().as_dict()
        gen = ReportGenerator()
        md = gen.to_markdown(sample)
        assert "Trend vs Previous Run" in md

    def test_to_markdown_shows_regression(self):
        sample = self._sample_report()
        td = TrendDelta(has_previous=True, regression_cves=["CVE-2023-REGRESSION"])
        sample.trend_delta = td.as_dict()
        gen = ReportGenerator()
        md = gen.to_markdown(sample)
        assert "REGRESSION" in md

    def test_to_markdown_no_metrics_section_when_none(self):
        sample = self._sample_report()
        sample.metrics = None
        gen = ReportGenerator()
        md = gen.to_markdown(sample)
        assert "## Metrics" not in md
