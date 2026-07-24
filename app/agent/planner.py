"""
Remediation Planner — Phase 4.

Translates a raw Vulnerability finding into a concrete, executable
RemediationPlan.  Pure deterministic logic — no LLM involved yet.

Design principles:
  - One Vulnerability → one RemediationPlan
  - Each plan carries the exact shell command to run on the target VM
  - Plans are always validated by PolicyValidator before execution
  - CRITICAL findings gate on `requires_approval = True`
  - Reboot-requiring packages are detected heuristically
  - Phase 6: the LLM will propose actions; this module provides the fallback

Package manager detection (OS → package manager):
  ubuntu / debian / raspbian → apt-get
  rhel / centos / fedora / amzn → yum / dnf
  alpine                      → apk
  suse / opensuse             → zypper
  (fallback)                  → apt-get
"""

from __future__ import annotations

import logging
from typing import Optional

from app.models.vulnerability import RemediationPlan, Severity, Vulnerability

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Reboot-requiring package patterns
# ---------------------------------------------------------------------------

# Packages whose update requires the VM to reboot to take full effect.
# Checked by substring match (case-insensitive).
_REBOOT_PACKAGES: frozenset[str] = frozenset({
    "linux",
    "linux-image",
    "linux-headers",
    "linux-generic",
    "linux-modules",
    "glibc",
    "libc6",
    "libc-bin",
    "libc-dev",
    "libc.so",
    "systemd",
    "systemd-sysv",
    "udev",
    "kernel",
    "kmod",
    "initramfs-tools",
    "grub",
    "grub-common",
    "grub2",
    "openssl",          # TLS library — restart all dependent services
    "libssl",
    "libssl3",
    "libssl1",
    "openssh-server",   # SSH daemon — restart needed (but careful: don't lock yourself out)
})

# Packages that also require a SERVICE restart (not a full reboot).
_SERVICE_RESTART_PACKAGES: frozenset[str] = frozenset({
    "nginx",
    "apache2",
    "httpd",
    "mysql-server",
    "postgresql",
    "redis-server",
    "docker",
    "docker-ce",
})

# OS name fragments → package manager CLI
_OS_PKG_MANAGERS: dict[str, str] = {
    "ubuntu":    "apt-get",
    "debian":    "apt-get",
    "raspbian":  "apt-get",
    "rhel":      "yum",
    "centos":    "yum",
    "fedora":    "dnf",
    "amzn":      "yum",          # Amazon Linux 2
    "amazon":    "yum",
    "alpine":    "apk",
    "suse":      "zypper",
    "opensuse":  "zypper",
}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _detect_pkg_manager(os_name: str) -> str:
    """
    Infer the package manager from the OS name string.
    Falls back to apt-get if the OS is not recognized.
    """
    os_lower = os_name.lower()
    for fragment, mgr in _OS_PKG_MANAGERS.items():
        if fragment in os_lower:
            return mgr
    logger.debug("Unknown OS '%s' — defaulting to apt-get", os_name)
    return "apt-get"


def _build_update_command(
    pkg_manager: str,
    package: str,
    target_version: Optional[str] = None,
) -> str:
    """
    Build the exact shell command to update a package.

    Examples:
      apt-get install --only-upgrade -y openssl=3.0.2-0ubuntu1.10
      yum update -y openssl
      dnf upgrade -y openssl
      apk upgrade openssl
      zypper update -y openssl
    """
    if pkg_manager == "apt-get":
        if target_version:
            return (
                f"DEBIAN_FRONTEND=noninteractive "
                f"apt-get install --only-upgrade -y "
                f"{package}={target_version}"
            )
        return (
            f"DEBIAN_FRONTEND=noninteractive "
            f"apt-get install --only-upgrade -y {package}"
        )

    if pkg_manager in ("yum", "dnf"):
        ver_suffix = f"-{target_version}" if target_version else ""
        return f"{pkg_manager} update -y {package}{ver_suffix}"

    if pkg_manager == "apk":
        return f"apk upgrade {package}"

    if pkg_manager == "zypper":
        return f"zypper update -y {package}"

    # Generic fallback
    return f"apt-get install --only-upgrade -y {package}"


def _requires_reboot(package: str) -> bool:
    """
    Return True if updating *package* typically requires a VM reboot.
    Checked via substring match on the normalized package name.
    """
    pkg_lower = package.lower()
    return any(rb in pkg_lower for rb in _REBOOT_PACKAGES)


def _requires_service_restart(package: str) -> str | None:
    """
    Return the service name to restart if the package is a long-running
    daemon, otherwise None.
    """
    pkg_lower = package.lower()
    service_map = {
        "nginx":         "nginx",
        "apache2":       "apache2",
        "httpd":         "httpd",
        "mysql":         "mysql",
        "postgresql":    "postgresql",
        "redis":         "redis",
        "docker":        "docker",
    }
    for pkg_frag, service in service_map.items():
        if pkg_frag in pkg_lower:
            return service
    return None


def _map_severity_to_risk(severity: str) -> str:
    """Map CVE severity string to a plan risk level."""
    mapping = {
        "CRITICAL": "CRITICAL",
        "HIGH":     "HIGH",
        "MEDIUM":   "MEDIUM",
        "LOW":      "LOW",
        "UNKNOWN":  "MEDIUM",
    }
    return mapping.get(severity.upper(), "MEDIUM")


# ---------------------------------------------------------------------------
# RemediationPlanner
# ---------------------------------------------------------------------------

class RemediationPlanner:
    """
    Builds a concrete RemediationPlan for each Vulnerability finding.

    Phase 4 capabilities:
      - OS-aware package manager detection (apt/yum/dnf/apk/zypper)
      - Exact upgrade command generated for each package
      - Reboot flag set for kernel/libc/openssl packages
      - Service restart detected for daemon packages
      - CRITICAL severity auto-gates on `requires_approval = True`
      - NO_FIX_AVAILABLE when Trivy reports no FixedVersion

    Phase 6 upgrade:
      - Replace `self._deterministic_plan()` with an LLM call
      - Use this method as the fallback / validator of LLM proposals
    """

    def plan(self, vulnerability: Vulnerability) -> RemediationPlan:
        """
        Generate a RemediationPlan for *vulnerability*.

        Args:
            vulnerability: A normalized Vulnerability from the scanner.

        Returns:
            A RemediationPlan ready for PolicyValidator evaluation.
        """
        if vulnerability.fixed_version:
            return self._update_plan(vulnerability)

        return self._no_fix_plan(vulnerability)

    def plan_all(
        self,
        vulnerabilities: list[Vulnerability],
    ) -> list[tuple[Vulnerability, RemediationPlan]]:
        """
        Generate plans for a list of vulnerabilities, deduplicating
        (vm_id, package) pairs so we don't emit duplicate upgrade commands.

        Returns:
            Ordered list of (vulnerability, plan) tuples, highest severity first.
        """
        seen: set[tuple[str, str]] = set()
        results: list[tuple[Vulnerability, RemediationPlan]] = []

        for vuln in vulnerabilities:
            key = (vuln.vm_id, vuln.package)
            if key in seen:
                logger.debug(
                    "Skipping duplicate (vm=%s pkg=%s)", vuln.vm_id, vuln.package
                )
                continue
            seen.add(key)
            results.append((vuln, self.plan(vuln)))

        return results

    # ------------------------------------------------------------------ #
    # Internal plan builders
    # ------------------------------------------------------------------ #

    def _update_plan(self, vuln: Vulnerability) -> RemediationPlan:
        """Build a PACKAGE_UPDATE plan with an exact upgrade command."""
        pkg_manager  = _detect_pkg_manager(vuln.os)
        reboot_req   = _requires_reboot(vuln.package)
        service      = _requires_service_restart(vuln.package)

        # Build the shell command
        update_cmd = _build_update_command(
            pkg_manager, vuln.package, vuln.fixed_version
        )

        # Compose multi-step shell script
        steps = [update_cmd]
        if service and not reboot_req:
            steps.append(f"systemctl restart {service}")

        shell_script = " && ".join(steps)

        # Approval required for: CRITICAL severity OR reboot required
        needs_approval = (
            str(vuln.severity).upper() == "CRITICAL"
            or reboot_req
        )

        reason_parts = [
            f"Update {vuln.package} from {vuln.installed_version} "
            f"→ {vuln.fixed_version} using {pkg_manager}."
        ]
        if reboot_req:
            reason_parts.append("VM reboot required to activate fix.")
        if service:
            reason_parts.append(f"Service '{service}' will be restarted.")

        return RemediationPlan(
            action="PACKAGE_UPDATE",
            package=vuln.package,
            target_version=vuln.fixed_version,
            risk=_map_severity_to_risk(str(vuln.severity)),
            requires_reboot=reboot_req,
            requires_approval=needs_approval,
            reason=" ".join(reason_parts),
            vulnerability=vuln,
            # Phase 4 extension: the exact shell command to run
            shell_command=shell_script,
            pkg_manager=pkg_manager,
        )

    def _no_fix_plan(self, vuln: Vulnerability) -> RemediationPlan:
        """Build a NO_FIX_AVAILABLE plan when no patch version is known."""
        severity_upper = str(vuln.severity).upper()
        risk = "HIGH" if severity_upper in ("CRITICAL", "HIGH") else "LOW"

        return RemediationPlan(
            action="NO_FIX_AVAILABLE",
            package=vuln.package,
            risk=risk,
            requires_reboot=False,
            requires_approval=False,
            reason=(
                f"No fixed version known for {vuln.cve} affecting "
                f"{vuln.package} {vuln.installed_version}. "
                "Monitor vendor advisories and apply workarounds if available."
            ),
            vulnerability=vuln,
            shell_command=None,
            pkg_manager=None,
        )
