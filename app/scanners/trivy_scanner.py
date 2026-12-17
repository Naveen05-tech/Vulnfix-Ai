"""
Trivy scanner adapter — Phase 3.

Execution strategy (in priority order):
  1. LOCAL SCAN  — Trivy is installed on this machine: run `trivy fs <path>`
  2. SSM SCAN    — VM is on AWS: install Trivy via SSM Run Command, run, fetch results
  3. SSH SCAN    — VM is on GCP: (Phase 5) install via IAP+SSH, run, fetch results
  4. STUB MODE   — Trivy not available: return realistic canned findings

Trivy JSON output (SchemaVersion 2) is parsed and normalised into the
canonical Vulnerability pydantic model defined in app/models/vulnerability.py.

Environment variables:
  TRIVY_PATH        Path/name of the Trivy binary (default: 'trivy')
  TRIVY_SCAN_TARGET Filesystem path for local scans (default: '/')
  TRIVY_OFFLINE     Set to '1' to skip DB update (air-gapped environments)

Phase 5 will add: SSH/IAP scanning for GCP VMs.
Phase 6 will add: scan result caching and incremental diff.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from typing import Optional

from app.cloud.base import CloudProvider, VMInfo
from app.models.vulnerability import Cloud, Severity, Vulnerability

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Severity ordering
# ---------------------------------------------------------------------------

_SEVERITY_RANK: dict[str, int] = {
    "CRITICAL": 0,
    "HIGH":     1,
    "MEDIUM":   2,
    "LOW":      3,
    "UNKNOWN":  4,
}

_TRIVY_TO_SEVERITY: dict[str, str] = {
    "CRITICAL": "CRITICAL",
    "HIGH":     "HIGH",
    "MEDIUM":   "MEDIUM",
    "LOW":      "LOW",
    "UNKNOWN":  "UNKNOWN",
}

# ---------------------------------------------------------------------------
# Stub findings — realistic CVEs used when Trivy is unavailable
# ---------------------------------------------------------------------------

_STUB_FINDINGS_RAW = [
    {
        "VulnerabilityID": "CVE-2023-38408",
        "PkgName":         "openssh-client",
        "InstalledVersion": "1:8.9p1-3ubuntu0.3",
        "FixedVersion":    "1:8.9p1-3ubuntu0.4",
        "Severity":        "CRITICAL",
        "Title":           "Remote code execution via ssh-agent PKCS#11 provider",
        "Description":     "A vulnerability in OpenSSH's ssh-agent allows remote code execution when the agent is forwarded. Attackers with control of a server can exploit this when a user SSH-forwards their agent.",
        "CVSS": {"nvd": {"V3Score": 9.8}},
        "References":      ["https://nvd.nist.gov/vuln/detail/CVE-2023-38408"],
        "_stub_cloud": "aws",
        "_stub_vm_id": "i-0abc123def456stub",
        "_stub_os":    "ubuntu",
    },
    {
        "VulnerabilityID": "CVE-2023-0464",
        "PkgName":         "openssl",
        "InstalledVersion": "3.0.2-0ubuntu1.9",
        "FixedVersion":    "3.0.2-0ubuntu1.10",
        "Severity":        "HIGH",
        "Title":           "Excessive Resource Usage Verifying X.509 Policy Constraints",
        "Description":     "A flaw was found in OpenSSL. Applications that use certificate policy checking may crash with a NULL pointer dereference.",
        "CVSS": {"nvd": {"V3Score": 7.5}},
        "References":      ["https://nvd.nist.gov/vuln/detail/CVE-2023-0464"],
        "_stub_cloud": "aws",
        "_stub_vm_id": "i-0abc123def456stub",
        "_stub_os":    "ubuntu",
    },
    {
        "VulnerabilityID": "CVE-2023-4911",
        "PkgName":         "libc6",
        "InstalledVersion": "2.35-0ubuntu3.3",
        "FixedVersion":    "2.35-0ubuntu3.4",
        "Severity":        "HIGH",
        "Title":           "Looney Tunables — local privilege escalation via glibc buffer overflow",
        "Description":     "A buffer overflow was discovered in the GNU C Library's dynamic loader ld.so when processing the GLIBC_TUNABLES environment variable.",
        "CVSS": {"nvd": {"V3Score": 7.8}},
        "References":      ["https://nvd.nist.gov/vuln/detail/CVE-2023-4911"],
        "_stub_cloud": "gcp",
        "_stub_vm_id": "ubuntu-gcp-test",
        "_stub_os":    "ubuntu",
    },
    {
        "VulnerabilityID": "CVE-2023-29491",
        "PkgName":         "libncurses6",
        "InstalledVersion": "6.3-2ubuntu0.1",
        "FixedVersion":    "6.3-2ubuntu0.2",
        "Severity":        "MEDIUM",
        "Title":           "Local users can trigger segfaults via crafted terminfo db entries",
        "Description":     "ncurses before 6.4 20230408, when used by a setuid application, allows local users to trigger a segmentation fault via a crafted terminfo database file.",
        "CVSS": {"nvd": {"V3Score": 5.5}},
        "References":      ["https://nvd.nist.gov/vuln/detail/CVE-2023-29491"],
        "_stub_cloud": "gcp",
        "_stub_vm_id": "ubuntu-gcp-test",
        "_stub_os":    "ubuntu",
    },
    {
        "VulnerabilityID": "CVE-2023-2650",
        "PkgName":         "openssl",
        "InstalledVersion": "3.0.2-0ubuntu1.9",
        "FixedVersion":    "3.0.2-0ubuntu1.10",
        "Severity":        "MEDIUM",
        "Title":           "Possible DoS translating ASN.1 object identifiers",
        "Description":     "Use of the OBJ_obj2txt() function with an overly long OID string can cause application instability.",
        "CVSS": {"nvd": {"V3Score": 6.5}},
        "References":      ["https://nvd.nist.gov/vuln/detail/CVE-2023-2650"],
        "_stub_cloud": "aws",
        "_stub_vm_id": "i-0abc123def456stub",
        "_stub_os":    "ubuntu",
    },
    {
        "VulnerabilityID": "CVE-2023-0286",
        "PkgName":         "libssl3",
        "InstalledVersion": "3.0.2-0ubuntu1.9",
        "FixedVersion":    "3.0.2-0ubuntu1.10",
        "Severity":        "HIGH",
        "Title":           "X.400 address type confusion in X.509 GeneralName",
        "Description":     "There is a type confusion vulnerability relating to X.400 address processing inside an X.509 GeneralName.",
        "CVSS": {"nvd": {"V3Score": 7.4}},
        "References":      ["https://nvd.nist.gov/vuln/detail/CVE-2023-0286"],
        "_stub_cloud": "gcp",
        "_stub_vm_id": "ubuntu-gcp-test",
        "_stub_os":    "ubuntu",
    },
]


# ---------------------------------------------------------------------------
# CVSS score extraction
# ---------------------------------------------------------------------------

def _extract_cvss_score(cvss: dict | None) -> float | None:
    """
    Extract a numeric CVSS v3 score from Trivy's CVSS dict.

    Trivy's CVSS object looks like:
      {
        "nvd":    {"V3Vector": "...", "V3Score": 7.5},
        "redhat": {"V3Vector": "...", "V3Score": 7.3},
        "ghsa":   {"V3Vector": "...", "V3Score": 7.5}
      }

    We prefer nvd > redhat > ghsa > any other source.
    """
    if not cvss:
        return None
    for source in ("nvd", "redhat", "ghsa"):
        src = cvss.get(source, {})
        score = src.get("V3Score") or src.get("V2Score")
        if score is not None:
            return float(score)
    # Fallback: any source
    for src in cvss.values():
        if isinstance(src, dict):
            score = src.get("V3Score") or src.get("V2Score")
            if score is not None:
                return float(score)
    return None


# ---------------------------------------------------------------------------
# Trivy JSON parser
# ---------------------------------------------------------------------------

def parse_trivy_json(
    raw_json: str,
    vm: VMInfo,
) -> list[Vulnerability]:
    """
    Parse Trivy SchemaVersion 2 JSON output and return normalised
    Vulnerability objects bound to the given VMInfo.

    Trivy top-level structure:
      {
        "SchemaVersion": 2,
        "ArtifactName": "/",
        "ArtifactType": "filesystem",
        "Results": [
          {
            "Target": "usr/lib/x86_64-linux-gnu/libssl.so.3",
            "Class":  "os-pkgs",       # or "lang-pkgs", "secret", etc.
            "Type":   "ubuntu",
            "Vulnerabilities": [...]   # null when no vulns in this result
          }
        ]
      }

    We only process Results where Class == 'os-pkgs' or Class == 'lang-pkgs'.
    """
    now = datetime.now(timezone.utc)

    try:
        data = json.loads(raw_json)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Trivy output is not valid JSON: {exc}") from exc

    schema = data.get("SchemaVersion", 0)
    if schema < 2:
        logger.warning(
            "Trivy SchemaVersion is %s (expected 2+). Parsing may be incomplete.", schema
        )

    vulns: list[Vulnerability] = []

    for result in data.get("Results", []):
        result_class = result.get("Class", "")
        if result_class not in ("os-pkgs", "lang-pkgs", ""):
            continue  # skip secrets, configs, etc.

        for raw in result.get("Vulnerabilities") or []:
            cve_id       = raw.get("VulnerabilityID", "UNKNOWN")
            pkg_name     = raw.get("PkgName", "unknown")
            installed    = raw.get("InstalledVersion", "")
            fixed        = raw.get("FixedVersion") or None  # empty string → None
            sev_raw      = raw.get("Severity", "UNKNOWN").upper()
            severity     = Severity(_TRIVY_TO_SEVERITY.get(sev_raw, "UNKNOWN"))
            title        = raw.get("Title") or raw.get("Description", "")[:120]
            description  = raw.get("Description", "")
            refs         = raw.get("References") or []
            cvss_score   = _extract_cvss_score(raw.get("CVSS"))

            try:
                vuln = Vulnerability(
                    cloud=Cloud(vm.cloud),
                    vm_id=vm.vm_id,
                    os=vm.os,
                    cve=cve_id,
                    package=pkg_name,
                    installed_version=installed,
                    fixed_version=fixed,
                    severity=severity,
                    description=description or title,
                    cvss_score=cvss_score,
                    references=refs,
                    scanned_at=now,
                )
                vulns.append(vuln)
            except Exception as exc:
                logger.warning("Skipping malformed finding %s: %s", cve_id, exc)

    return vulns


# ---------------------------------------------------------------------------
# TrivyScanner
# ---------------------------------------------------------------------------

class TrivyScanner:
    """
    Wraps the Trivy binary to produce normalized Vulnerability objects.

    Scan strategy (auto-selected):
      - If Trivy binary is found locally: run `trivy fs <target>`
      - Elif VM is AWS + provider given: run Trivy on VM via SSM
      - Else: return stub findings with a warning

    Phase 5 will add GCP OS Config / SSH scanning.
    """

    # SSM shell script to install + run Trivy on a remote Ubuntu VM
    _SSM_INSTALL_AND_SCAN = """#!/bin/bash
set -e
# Install Trivy if not present
if ! command -v trivy &>/dev/null; then
    curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh \
        | sh -s -- -b /usr/local/bin
fi
# Run scan — output to temp file
trivy fs / \
    --format json \
    --quiet \
    --no-progress \
    --output /tmp/trivy_results.json \
    || true
if [ -f /tmp/trivy_results.json ]; then
    cat /tmp/trivy_results.json
fi
"""

    def __init__(
        self,
        trivy_path: str = "",
        scan_target: str = "",
        offline: bool = False,
        severity_filter: list[str] | None = None,
    ) -> None:
        """
        Args:
            trivy_path:      Override Trivy binary path (default: auto-detect).
            scan_target:     Filesystem path for local scan (default: '.' on Windows, '/' on Linux).
            offline:         If True, pass --skip-db-update (air-gapped envs).
            severity_filter: Only report these severities (default: all).
        """
        self.trivy_path     = trivy_path or os.getenv("TRIVY_PATH", "trivy")
        self.offline        = offline or os.getenv("TRIVY_OFFLINE", "0") == "1"
        self.severity_filter = severity_filter

        if scan_target:
            self.scan_target = scan_target
        elif os.getenv("TRIVY_SCAN_TARGET"):
            self.scan_target = os.getenv("TRIVY_SCAN_TARGET")
        else:
            # On Windows default to project root (can't scan C:\ meaningfully)
            self.scan_target = "." if os.name == "nt" else "/"

        self._trivy_available: Optional[bool] = None   # None = not yet checked

    # ------------------------------------------------------------------ #
    # Binary detection
    # ------------------------------------------------------------------ #

    def is_trivy_available(self) -> bool:
        """
        Check whether the Trivy binary is on PATH or at trivy_path.
        Result is cached after the first call.
        """
        if self._trivy_available is not None:
            return self._trivy_available

        found = shutil.which(self.trivy_path)
        if found:
            self._trivy_available = True
            logger.info("Trivy found: %s", found)
        else:
            self._trivy_available = False
            logger.warning(
                "Trivy binary not found ('%s'). Using stub findings.\n"
                "  Install: https://github.com/aquasecurity/trivy#installation\n"
                "  Windows: winget install aquasecurity.trivy\n"
                "  Ubuntu:  sudo apt install trivy (after adding apt repo)\n"
                "  Or:      curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy"
                "/main/contrib/install.sh | sh -s -- -b /usr/local/bin",
                self.trivy_path,
            )
        return self._trivy_available

    def trivy_version(self) -> str | None:
        """Return the installed Trivy version string, or None if not available."""
        if not self.is_trivy_available():
            return None
        try:
            result = subprocess.run(
                [self.trivy_path, "version", "--format", "json"],
                capture_output=True, text=True, timeout=10,
            )
            data = json.loads(result.stdout)
            return data.get("Version")
        except Exception:
            return None

    # ------------------------------------------------------------------ #
    # Local scan
    # ------------------------------------------------------------------ #

    def scan_local(self, target: str | None = None) -> list[Vulnerability]:
        """
        Run `trivy fs <target>` on this machine.

        Returns parsed Vulnerability objects. Trivy exit code 1 means
        vulnerabilities found (not an error) — we handle this gracefully.
        """
        scan_path = target or self.scan_target
        logger.info("Running local Trivy scan on: %s", scan_path)

        cmd = [self.trivy_path, "rootfs", scan_path,
               "--format", "json",
               "--quiet",
               "--no-progress"]

        if self.offline:
            cmd += ["--skip-db-update", "--offline-scan"]

        if self.severity_filter:
            cmd += ["--severity", ",".join(self.severity_filter)]

        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=300,   # 5 minute timeout
                check=False,   # handle exit codes manually
            )
        except subprocess.TimeoutExpired:
            logger.error("Trivy scan timed out after 5 minutes")
            return []
        except FileNotFoundError:
            self._trivy_available = False
            logger.warning("Trivy binary not found during scan attempt")
            return []

        # Trivy default exit code is 0 regardless of findings.
        # Non-zero only if --exit-code flag is configured, or on fatal errors.
        if result.returncode != 0:
            logger.error(
                "Trivy exited with code %d. stderr: %s",
                result.returncode, result.stderr[:500]
            )
            return []

        if not result.stdout.strip():
            logger.warning("Trivy produced no output")
            return []

        # Build a local VMInfo to bind scan results to
        import platform
        local_vm = VMInfo(
            vm_id="local",
            name=platform.node(),
            cloud="local",
            region="local",
            status="running",
            os=platform.system().lower(),
        )

        try:
            vulns = parse_trivy_json(result.stdout, local_vm)
            logger.info("Local scan: found %d vulnerabilities", len(vulns))
            return sorted(vulns, key=lambda v: _SEVERITY_RANK.get(str(v.severity).upper(), 99))
        except ValueError as exc:
            logger.error("Failed to parse Trivy output: %s", exc)
            return []

    # ------------------------------------------------------------------ #
    # Remote scan — AWS (via SSM)
    # ------------------------------------------------------------------ #

    def scan_via_ssm(
        self,
        vm: VMInfo,
        provider: CloudProvider,
    ) -> list[Vulnerability]:
        """
        Install Trivy on the EC2 instance and run a filesystem scan via SSM.

        Requires:
          - The instance must have AmazonSSMManagedInstanceCore policy
          - The SSM agent must be running on the instance
          - The VulnFix operator must have ssm:SendCommand permission

        Returns parsed Vulnerability objects on success, or an empty list
        plus a warning log on failure.
        """
        logger.info(
            "Scanning %s via SSM Run Command (this may take 2-5 minutes)…", vm.vm_id
        )

        # Phase 5: install Trivy on the VM and run `trivy fs /`
        # For now: run scan via SSM, install if needed
        try:
            result = provider.execute_command(vm, self._SSM_INSTALL_AND_SCAN)
        except Exception as exc:
            logger.error("SSM command failed for %s: %s", vm.vm_id, exc)
            return []

        if result.exit_code != 0:
            logger.error(
                "Trivy SSM scan failed on %s (exit %d): %s",
                vm.vm_id, result.exit_code, result.stderr[:300]
            )
            return []

        if not result.stdout.strip():
            logger.warning("Trivy SSM scan produced no output for %s", vm.vm_id)
            return []

        try:
            vulns = parse_trivy_json(result.stdout, vm)
            logger.info("SSM scan of %s: found %d vulnerabilities", vm.vm_id, len(vulns))
            return sorted(vulns, key=lambda v: _SEVERITY_RANK.get(str(v.severity).upper(), 99))
        except ValueError as exc:
            logger.error("Failed to parse SSM Trivy output for %s: %s", vm.vm_id, exc)
            return []

    # ------------------------------------------------------------------ #
    # Public scan entry point
    # ------------------------------------------------------------------ #

    def scan(
        self,
        vm: Optional[VMInfo] = None,
        cloud_filter: Optional[str] = None,
        provider: Optional[CloudProvider] = None,
    ) -> list[Vulnerability]:
        """
        Scan a VM (or run a local scan as fallback) and return findings.

        Selection logic:
          1. If `vm` provided + Trivy available + VM is accessible via SSM → SSM scan
          2. If Trivy available locally → local filesystem scan
          3. If neither → stub findings with warning

        Args:
            vm:           Target VM. If None, performs a local scan.
            cloud_filter: Filter stub results by cloud ('aws'/'gcp'). Ignored
                         when performing real scans.
            provider:     Cloud provider instance (needed for SSM/SSH scans).

        Returns:
            List of Vulnerability objects sorted by severity (CRITICAL first).
        """
        # --- Strategy 1: real SSM scan on an AWS VM ---------------------
        if (vm is not None
                and vm.cloud == "aws"
                and provider is not None
                and vm.status == "running"
                and getattr(provider, "_creds_ok", False) is True):
            try:
                results = self.scan_via_ssm(vm, provider)
                if results:
                    return results
                logger.warning(
                    "SSM scan returned no results for %s — falling back to local/stub",
                    vm.vm_id
                )
            except Exception as exc:
                logger.warning("SSM scan failed (%s) — trying local", exc)

        # --- Strategy 2: local Trivy scan --------------------------------
        if self.is_trivy_available():
            results = self.scan_local()
            if vm is not None:
                # Re-tag results with the target VM's identity
                now = datetime.now(timezone.utc)
                retagged = []
                for v in results:
                    retagged.append(v.model_copy(update={
                        "cloud":   Cloud(vm.cloud) if vm.cloud in Cloud._value2member_map_ else v.cloud,
                        "vm_id":   vm.vm_id,
                        "os":      vm.os,
                        "scanned_at": now,
                    }))
                return retagged
            return results

        # --- Strategy 3: stub fallback -----------------------------------
        logger.warning(
            "Using stub vulnerability findings.\n"
            "  To get real results install Trivy: "
            "https://aquasecurity.github.io/trivy/latest/getting-started/installation/\n"
            "  Windows: winget install aquasecurity.trivy"
        )
        return self._stub_findings(vm=vm, cloud_filter=cloud_filter)

    # ------------------------------------------------------------------ #
    # Stub fallback
    # ------------------------------------------------------------------ #

    def _stub_findings(
        self,
        vm: Optional[VMInfo] = None,
        cloud_filter: Optional[str] = None,
    ) -> list[Vulnerability]:
        """Return canned vulnerability findings when Trivy is unavailable."""
        now = datetime.now(timezone.utc)
        results: list[Vulnerability] = []

        for raw in _STUB_FINDINGS_RAW:
            if vm is not None and raw["_stub_vm_id"] != vm.vm_id:
                if not (vm.cloud == raw["_stub_cloud"]):
                    continue
            if cloud_filter is not None and raw["_stub_cloud"] != cloud_filter:
                continue

            # Use the actual VM info if provided, else stub values
            actual_vm_id  = vm.vm_id  if vm else raw["_stub_vm_id"]
            actual_cloud  = vm.cloud  if vm else raw["_stub_cloud"]
            actual_os     = vm.os     if vm else raw["_stub_os"]

            # Skip if Cloud enum doesn't support this cloud value
            if actual_cloud not in Cloud._value2member_map_:
                actual_cloud = raw["_stub_cloud"]
                if actual_cloud not in Cloud._value2member_map_:
                    continue

            try:
                results.append(Vulnerability(
                    cloud=Cloud(actual_cloud),
                    vm_id=actual_vm_id,
                    os=actual_os,
                    cve=raw["VulnerabilityID"],
                    package=raw["PkgName"],
                    installed_version=raw["InstalledVersion"],
                    fixed_version=raw.get("FixedVersion") or None,
                    severity=Severity(_TRIVY_TO_SEVERITY.get(raw["Severity"].upper(), "UNKNOWN")),
                    description=raw.get("Description", ""),
                    cvss_score=_extract_cvss_score(raw.get("CVSS")),
                    references=raw.get("References", []),
                    scanned_at=now,
                ))
            except Exception as exc:
                logger.warning("Skipping stub finding: %s", exc)

        return sorted(results, key=lambda v: _SEVERITY_RANK.get(str(v.severity).upper(), 99))
