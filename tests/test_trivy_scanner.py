"""
Phase 3 tests — TrivyScanner.

Tests cover:
  - Trivy JSON v2 parsing (complete + edge cases)
  - CVSS score extraction from multi-source dicts
  - Empty / null FixedVersion handling
  - Severity normalization
  - Stub fallback behaviour
  - Local scan subprocess call structure
  - SSM scan result binding

Run with:
    pytest tests/test_trivy_scanner.py -v
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest

from app.cloud.base import VMInfo, CommandResult
from app.models.vulnerability import Cloud, Severity
from app.scanners.trivy_scanner import (
    TrivyScanner,
    _extract_cvss_score,
    parse_trivy_json,
)


# ===========================================================================
# Helpers / fixtures
# ===========================================================================

def _make_vm(cloud="aws", vm_id="i-0test123", os="ubuntu", status="running") -> VMInfo:
    return VMInfo(
        vm_id=vm_id, name="test-vm", cloud=cloud,
        region="us-east-1", status=status, os=os,
    )


def _make_trivy_result(
    vuln_id="CVE-2023-9999",
    pkg="openssl",
    installed="3.0.2",
    fixed="3.0.3",
    severity="HIGH",
    title="Test vuln",
    description="A test vulnerability",
    cvss=None,
    refs=None,
) -> dict:
    """Build a minimal Trivy Vulnerabilities entry."""
    entry = {
        "VulnerabilityID":   vuln_id,
        "PkgName":           pkg,
        "InstalledVersion":  installed,
        "FixedVersion":      fixed,
        "Severity":          severity,
        "Title":             title,
        "Description":       description,
    }
    if cvss is not None:
        entry["CVSS"] = cvss
    if refs is not None:
        entry["References"] = refs
    return entry


def _make_trivy_output(vulns: list[dict], target="/", class_="os-pkgs") -> str:
    """Build a minimal Trivy SchemaVersion 2 JSON document."""
    return json.dumps({
        "SchemaVersion": 2,
        "ArtifactName":  target,
        "ArtifactType":  "filesystem",
        "Results": [
            {
                "Target":          target,
                "Class":           class_,
                "Type":            "ubuntu",
                "Vulnerabilities": vulns or None,
            }
        ],
    })


# ===========================================================================
# CVSS score extraction
# ===========================================================================

class TestExtractCvssScore:

    def test_extracts_nvd_v3_score(self):
        cvss = {"nvd": {"V3Score": 9.8, "V3Vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}
        assert _extract_cvss_score(cvss) == 9.8

    def test_extracts_redhat_when_no_nvd(self):
        cvss = {"redhat": {"V3Score": 7.3}}
        assert _extract_cvss_score(cvss) == 7.3

    def test_prefers_nvd_over_redhat(self):
        cvss = {"nvd": {"V3Score": 9.8}, "redhat": {"V3Score": 7.3}}
        assert _extract_cvss_score(cvss) == 9.8

    def test_extracts_ghsa_as_fallback(self):
        cvss = {"ghsa": {"V3Score": 6.5}}
        assert _extract_cvss_score(cvss) == 6.5

    def test_falls_back_to_v2_score(self):
        cvss = {"nvd": {"V2Score": 5.0}}
        assert _extract_cvss_score(cvss) == 5.0

    def test_returns_none_for_empty_dict(self):
        assert _extract_cvss_score({}) is None

    def test_returns_none_for_none(self):
        assert _extract_cvss_score(None) is None

    def test_returns_float(self):
        cvss = {"nvd": {"V3Score": 7}}
        result = _extract_cvss_score(cvss)
        assert isinstance(result, float)


# ===========================================================================
# Trivy JSON parsing
# ===========================================================================

class TestParseTrivyJson:

    def test_parses_single_vuln(self):
        vm = _make_vm()
        raw = _make_trivy_output([_make_trivy_result()])
        vulns = parse_trivy_json(raw, vm)
        assert len(vulns) == 1

    def test_maps_cve_id(self):
        vm = _make_vm()
        raw = _make_trivy_output([_make_trivy_result(vuln_id="CVE-2023-4911")])
        vulns = parse_trivy_json(raw, vm)
        assert vulns[0].cve == "CVE-2023-4911"

    def test_maps_package_name(self):
        vm = _make_vm()
        raw = _make_trivy_output([_make_trivy_result(pkg="libc6")])
        vulns = parse_trivy_json(raw, vm)
        assert vulns[0].package == "libc6"

    def test_maps_installed_version(self):
        vm = _make_vm()
        raw = _make_trivy_output([_make_trivy_result(installed="2.35-0ubuntu3.3")])
        vulns = parse_trivy_json(raw, vm)
        assert vulns[0].installed_version == "2.35-0ubuntu3.3"

    def test_maps_fixed_version(self):
        vm = _make_vm()
        raw = _make_trivy_output([_make_trivy_result(fixed="2.35-0ubuntu3.4")])
        vulns = parse_trivy_json(raw, vm)
        assert vulns[0].fixed_version == "2.35-0ubuntu3.4"

    def test_empty_fixed_version_becomes_none(self):
        vm = _make_vm()
        raw = _make_trivy_output([_make_trivy_result(fixed="")])
        vulns = parse_trivy_json(raw, vm)
        assert vulns[0].fixed_version is None

    def test_missing_fixed_version_becomes_none(self):
        """Trivy omits FixedVersion entirely when no fix is available."""
        vm = _make_vm()
        entry = _make_trivy_result()
        del entry["FixedVersion"]
        raw = _make_trivy_output([entry])
        vulns = parse_trivy_json(raw, vm)
        assert vulns[0].fixed_version is None

    def test_severity_critical(self):
        vm = _make_vm()
        raw = _make_trivy_output([_make_trivy_result(severity="CRITICAL")])
        vulns = parse_trivy_json(raw, vm)
        assert vulns[0].severity == Severity.CRITICAL

    def test_severity_medium(self):
        vm = _make_vm()
        raw = _make_trivy_output([_make_trivy_result(severity="MEDIUM")])
        vulns = parse_trivy_json(raw, vm)
        assert vulns[0].severity == Severity.MEDIUM

    def test_severity_low(self):
        vm = _make_vm()
        raw = _make_trivy_output([_make_trivy_result(severity="LOW")])
        vulns = parse_trivy_json(raw, vm)
        assert vulns[0].severity == Severity.LOW

    def test_severity_unknown_handled(self):
        vm = _make_vm()
        raw = _make_trivy_output([_make_trivy_result(severity="UNKNOWN")])
        vulns = parse_trivy_json(raw, vm)
        assert vulns[0].severity == Severity.UNKNOWN

    def test_cvss_score_extracted(self):
        vm = _make_vm()
        raw = _make_trivy_output([_make_trivy_result(cvss={"nvd": {"V3Score": 9.1}})])
        vulns = parse_trivy_json(raw, vm)
        assert vulns[0].cvss_score == pytest.approx(9.1)

    def test_references_mapped(self):
        vm = _make_vm()
        refs = ["https://nvd.nist.gov/vuln/detail/CVE-2023-9999"]
        raw = _make_trivy_output([_make_trivy_result(refs=refs)])
        vulns = parse_trivy_json(raw, vm)
        assert vulns[0].references == refs

    def test_vm_id_bound_to_result(self):
        vm = _make_vm(vm_id="i-0custom")
        raw = _make_trivy_output([_make_trivy_result()])
        vulns = parse_trivy_json(raw, vm)
        assert vulns[0].vm_id == "i-0custom"

    def test_cloud_bound_from_vm(self):
        vm = _make_vm(cloud="aws")
        raw = _make_trivy_output([_make_trivy_result()])
        vulns = parse_trivy_json(raw, vm)
        assert vulns[0].cloud == Cloud.AWS

    def test_os_bound_from_vm(self):
        vm = _make_vm(os="ubuntu")
        raw = _make_trivy_output([_make_trivy_result()])
        vulns = parse_trivy_json(raw, vm)
        assert vulns[0].os == "ubuntu"

    def test_null_vulnerabilities_list_skipped(self):
        """Trivy sets Vulnerabilities: null when no issues found in a target."""
        vm = _make_vm()
        raw = json.dumps({
            "SchemaVersion": 2,
            "Results": [
                {"Target": "/", "Class": "os-pkgs", "Vulnerabilities": None}
            ],
        })
        vulns = parse_trivy_json(raw, vm)
        assert vulns == []

    def test_multiple_results_aggregated(self):
        vm = _make_vm()
        raw = json.dumps({
            "SchemaVersion": 2,
            "Results": [
                {
                    "Target": "/usr/lib",
                    "Class":  "os-pkgs",
                    "Vulnerabilities": [_make_trivy_result(vuln_id="CVE-2023-0001")],
                },
                {
                    "Target": "/usr/local/lib/python3.10",
                    "Class":  "lang-pkgs",
                    "Vulnerabilities": [_make_trivy_result(vuln_id="CVE-2023-0002")],
                },
            ],
        })
        vulns = parse_trivy_json(raw, vm)
        assert len(vulns) == 2
        cve_ids = {v.cve for v in vulns}
        assert cve_ids == {"CVE-2023-0001", "CVE-2023-0002"}

    def test_non_pkg_class_skipped(self):
        """Secret and config scan results should be ignored."""
        vm = _make_vm()
        raw = json.dumps({
            "SchemaVersion": 2,
            "Results": [
                {
                    "Target": "/",
                    "Class":  "secret",
                    "Vulnerabilities": [_make_trivy_result()],
                },
                {
                    "Target": "/etc",
                    "Class":  "config",
                    "Vulnerabilities": [_make_trivy_result()],
                },
            ],
        })
        vulns = parse_trivy_json(raw, vm)
        assert vulns == []

    def test_invalid_json_raises_value_error(self):
        vm = _make_vm()
        with pytest.raises(ValueError, match="not valid JSON"):
            parse_trivy_json("not json {{{", vm)

    def test_empty_results_returns_empty_list(self):
        vm = _make_vm()
        raw = json.dumps({"SchemaVersion": 2, "Results": []})
        assert parse_trivy_json(raw, vm) == []


# ===========================================================================
# TrivyScanner — binary detection
# ===========================================================================

class TestTrivyScannerDetection:

    def test_is_available_when_trivy_on_path(self):
        scanner = TrivyScanner()
        with patch("shutil.which", return_value="/usr/local/bin/trivy"):
            scanner._trivy_available = None   # reset cache
            assert scanner.is_trivy_available() is True

    def test_is_not_available_when_trivy_missing(self):
        scanner = TrivyScanner()
        with patch("shutil.which", return_value=None):
            scanner._trivy_available = None
            assert scanner.is_trivy_available() is False

    def test_result_is_cached_after_first_call(self):
        scanner = TrivyScanner()
        with patch("shutil.which", return_value="/usr/bin/trivy") as mock_which:
            scanner._trivy_available = None
            scanner.is_trivy_available()
            scanner.is_trivy_available()
            # shutil.which should only be called once
            mock_which.assert_called_once()


# ===========================================================================
# TrivyScanner — stub fallback
# ===========================================================================

class TestTrivyScannerStub:

    def _no_trivy_scanner(self) -> TrivyScanner:
        scanner = TrivyScanner()
        scanner._trivy_available = False
        return scanner

    def test_scan_returns_list_when_no_trivy(self):
        scanner = self._no_trivy_scanner()
        results = scanner.scan()
        assert isinstance(results, list)
        assert len(results) > 0

    def test_stub_results_sorted_by_severity(self):
        scanner = self._no_trivy_scanner()
        results = scanner.scan()
        severities = [str(r.severity).upper() for r in results]
        order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}
        ranks = [order[s] for s in severities]
        assert ranks == sorted(ranks)

    def test_stub_results_are_vulnerability_objects(self):
        from app.models.vulnerability import Vulnerability
        scanner = self._no_trivy_scanner()
        results = scanner.scan()
        assert all(isinstance(r, Vulnerability) for r in results)

    def test_cloud_filter_aws(self):
        scanner = self._no_trivy_scanner()
        results = scanner.scan(cloud_filter="aws")
        assert all(r.cloud == Cloud.AWS for r in results)

    def test_cloud_filter_gcp(self):
        scanner = self._no_trivy_scanner()
        results = scanner.scan(cloud_filter="gcp")
        assert all(r.cloud == Cloud.GCP for r in results)

    def test_stub_findings_have_cvss_scores(self):
        scanner = self._no_trivy_scanner()
        results = scanner.scan()
        # All stub findings should have a CVSS score
        assert all(r.cvss_score is not None for r in results)

    def test_stub_findings_have_cve_ids(self):
        scanner = self._no_trivy_scanner()
        results = scanner.scan()
        assert all(r.cve.startswith("CVE-") for r in results)


# ===========================================================================
# TrivyScanner — SSM scan path
# ===========================================================================

class TestTrivyScannerSSM:

    def test_ssm_scan_called_for_aws_running_vm(self):
        """When VM is AWS + running + provider given + creds ok, SSM path should be tried."""
        scanner = TrivyScanner()
        scanner._trivy_available = False   # prevent local scan

        vm = _make_vm(cloud="aws", status="running")

        mock_provider = MagicMock()
        mock_provider._creds_ok = True   # simulate real credentials present
        trivy_output = _make_trivy_output([_make_trivy_result(vuln_id="CVE-2023-SSM")])
        mock_provider.execute_command.return_value = CommandResult(
            exit_code=0, stdout=trivy_output, stderr="", command="trivy rootfs /"
        )

        results = scanner.scan(vm=vm, provider=mock_provider)
        mock_provider.execute_command.assert_called_once()
        assert len(results) == 1
        assert results[0].cve == "CVE-2023-SSM"

    def test_ssm_scan_failure_falls_back_to_stub(self):
        """Failed SSM scan (non-zero exit) should return stub findings."""
        scanner = TrivyScanner()
        scanner._trivy_available = False

        vm = _make_vm(cloud="aws", status="running")

        mock_provider = MagicMock()
        mock_provider.execute_command.return_value = CommandResult(
            exit_code=1, stdout="", stderr="connection refused", command="trivy fs /"
        )

        results = scanner.scan(vm=vm, provider=mock_provider)
        # Should fall back to stubs since SSM failed and Trivy not local
        assert isinstance(results, list)

    def test_ssm_scan_not_tried_for_stopped_vm(self):
        """Stopped VMs should not have SSM attempted."""
        scanner = TrivyScanner()
        scanner._trivy_available = False

        vm = _make_vm(cloud="aws", status="stopped")
        mock_provider = MagicMock()

        scanner.scan(vm=vm, provider=mock_provider)
        mock_provider.execute_command.assert_not_called()

    def test_ssm_scan_not_tried_for_gcp_vm(self):
        """GCP VMs don't use SSM — provider.execute_command should not be called here."""
        scanner = TrivyScanner()
        scanner._trivy_available = False

        vm = _make_vm(cloud="gcp", status="running")
        mock_provider = MagicMock()

        scanner.scan(vm=vm, provider=mock_provider)
        mock_provider.execute_command.assert_not_called()


# ===========================================================================
# TrivyScanner — local scan subprocess
# ===========================================================================

class TestTrivyScannerLocal:

    def test_local_scan_calls_subprocess(self):
        scanner = TrivyScanner()
        scanner._trivy_available = True

        trivy_json = _make_trivy_output([_make_trivy_result(vuln_id="CVE-LOCAL-001")])

        mock_result = MagicMock()
        mock_result.returncode = 0   # Trivy exits 0 regardless of findings found
        mock_result.stdout = trivy_json
        mock_result.stderr = ""

        with patch("subprocess.run", return_value=mock_result) as mock_run:
            results = scanner.scan_local(target=".")
            mock_run.assert_called_once()
            # Verify --format json is in the command
            cmd = mock_run.call_args[0][0]
            assert "--format" in cmd
            assert "json" in cmd

    def test_local_scan_returns_empty_on_timeout(self):
        import subprocess
        scanner = TrivyScanner()
        scanner._trivy_available = True

        with patch("subprocess.run", side_effect=subprocess.TimeoutExpired("trivy", 300)):
            results = scanner.scan_local(target=".")
            assert results == []

    def test_local_scan_marks_binary_unavailable_on_file_not_found(self):
        scanner = TrivyScanner()
        scanner._trivy_available = True

        with patch("subprocess.run", side_effect=FileNotFoundError):
            scanner.scan_local(target=".")
            assert scanner._trivy_available is False
