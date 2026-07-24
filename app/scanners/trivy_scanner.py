"""
Trivy scanner adapter (stub — Phase 3 will wire up the real Trivy binary).

In Phase 3 this module will:
1. SSH / SSM into the target VM and run `trivy fs /` (or `trivy image …`)
2. Parse the JSON output
3. Normalize each finding into a Vulnerability model

For now it returns canned findings so the rest of the pipeline can be
built and tested end-to-end.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Optional

from app.cloud.base import VMInfo
from app.models.vulnerability import Cloud, Severity, Vulnerability


# ---------------------------------------------------------------------------
# Stub findings — realistic CVEs that actually exist
# ---------------------------------------------------------------------------

_STUB_FINDINGS = [
    {
        "cloud": "aws",
        "vm_id": "i-0abc123def456stub",
        "os": "ubuntu",
        "cve": "CVE-2023-0464",
        "package": "openssl",
        "installed_version": "3.0.2-0ubuntu1.9",
        "fixed_version": "3.0.2-0ubuntu1.10",
        "severity": "HIGH",
        "description": "Excessive Resource Usage Verifying X.509 Policy Constraints",
        "cvss_score": 7.5,
    },
    {
        "cloud": "aws",
        "vm_id": "i-0abc123def456stub",
        "os": "ubuntu",
        "cve": "CVE-2023-38408",
        "package": "openssh-client",
        "installed_version": "1:8.9p1-3ubuntu0.3",
        "fixed_version": "1:8.9p1-3ubuntu0.4",
        "severity": "CRITICAL",
        "description": "Remote code execution via ssh-agent PKCS#11 provider",
        "cvss_score": 9.8,
    },
    {
        "cloud": "gcp",
        "vm_id": "gcp-vm-stub-001",
        "os": "ubuntu",
        "cve": "CVE-2023-4911",
        "package": "libc6",
        "installed_version": "2.35-0ubuntu3.3",
        "fixed_version": "2.35-0ubuntu3.4",
        "severity": "HIGH",
        "description": "Looney Tunables — local privilege escalation via glibc buffer overflow",
        "cvss_score": 7.8,
    },
    {
        "cloud": "gcp",
        "vm_id": "gcp-vm-stub-001",
        "os": "ubuntu",
        "cve": "CVE-2023-29491",
        "package": "libncurses6",
        "installed_version": "6.3-2ubuntu0.1",
        "fixed_version": "6.3-2ubuntu0.2",
        "severity": "MEDIUM",
        "description": "Local users can trigger segfaults via crafted terminfo db entries",
        "cvss_score": 5.5,
    },
]


class TrivyScanner:
    """
    Wraps Trivy to produce normalized Vulnerability objects.

    Phase 3 upgrade path:
        1. Call `self._run_trivy_on_vm(vm)` via SSH / SSM
        2. Parse the raw JSON with `_parse_trivy_json()`
        3. Return a list of Vulnerability models

    Right now `scan()` returns the canned stub findings above.
    """

    def __init__(self, trivy_path: str = "trivy") -> None:
        """
        Args:
            trivy_path: Path or command name for the Trivy binary.
                        Ignored in stub mode.
        """
        self.trivy_path = trivy_path

    # ------------------------------------------------------------------ #
    # Public API
    # ------------------------------------------------------------------ #

    def scan(
        self,
        vm: Optional[VMInfo] = None,
        cloud_filter: Optional[str] = None,
    ) -> list[Vulnerability]:
        """
        Scan a VM and return normalized vulnerability findings.

        Args:
            vm:           If provided, scan only this VM.
                          In stub mode, filters findings by vm_id.
            cloud_filter: If provided, return findings for this cloud only
                          ('aws' or 'gcp').

        Returns:
            List of Vulnerability objects sorted by severity (CRITICAL first).
        """
        raw = _STUB_FINDINGS

        if vm is not None:
            raw = [f for f in raw if f["vm_id"] == vm.vm_id]

        if cloud_filter is not None:
            raw = [f for f in raw if f["cloud"] == cloud_filter]

        vulns = [self._normalize(f) for f in raw]
        return sorted(vulns, key=lambda v: _severity_rank(v.severity))

    # ------------------------------------------------------------------ #
    # Internal helpers
    # ------------------------------------------------------------------ #

    def _normalize(self, raw: dict) -> Vulnerability:
        """Convert a raw finding dict into a validated Vulnerability model."""
        return Vulnerability(
            cloud=Cloud(raw["cloud"]),
            vm_id=raw["vm_id"],
            os=raw["os"],
            cve=raw["cve"],
            package=raw["package"],
            installed_version=raw["installed_version"],
            fixed_version=raw.get("fixed_version"),
            severity=Severity(raw["severity"]),
            description=raw.get("description"),
            cvss_score=raw.get("cvss_score"),
            scanned_at=datetime.now(timezone.utc),
        )

    # Phase 3: wire this up
    def _run_trivy_on_vm(self, vm: VMInfo) -> str:
        """
        SSH into *vm*, run Trivy, and return the raw JSON output.
        NOT implemented in Phase 1.
        """
        raise NotImplementedError(
            "Real Trivy integration is implemented in Phase 3. "
            "Use scan() which returns stub findings for now."
        )

    @staticmethod
    def _parse_trivy_json(raw_json: str) -> list[dict]:
        """Parse Trivy's JSON output into a list of raw finding dicts."""
        data = json.loads(raw_json)
        findings = []
        for result in data.get("Results", []):
            for vuln in result.get("Vulnerabilities") or []:
                findings.append(vuln)
        return findings


def _severity_rank(severity: str) -> int:
    """Lower number = higher priority."""
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}
    return order.get(severity.upper(), 99)
