"""
PolicyConfig — Phase 7.

Loads and validates the VulnFix AI policy YAML file.
Provides structured access to all policy layers so the PolicyValidator
can apply them in a well-defined priority order.

Priority order (highest wins):
  1. CVE-specific overrides  (cve_rules)
  2. Package glob rules      (package_rules)
  3. Severity escalation     (severity_rules, filtered by env tier)
  4. CVSS threshold gating   (cvss_auto_fix_max for current tier)
  5. Maintenance window gate  (staging + prod only)
  6. Action rules            (action_rules, filtered by env tier)
  7. Built-in hard-deny list  (SHELL_EXEC, USER_MODIFY, etc.)

Load order (highest priority source wins):
  1. Path given via PolicyConfig.load(path=...)
  2. .vulnfix-policy.yaml in cwd
  3. config/policy.default.yaml (built-in)
"""

from __future__ import annotations

import fnmatch
import logging
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

_TIER_ORDER = {"lab": 0, "staging": 1, "prod": 2}

_DAYS_MAP = {
    "mon": 0, "tue": 1, "wed": 2, "thu": 3,
    "fri": 4, "sat": 5, "sun": 6,
}

_DEFAULT_POLICY_PATH = Path(__file__).resolve().parent.parent.parent / "config" / "policy.default.yaml"


# ---------------------------------------------------------------------------
# Rule dataclasses
# ---------------------------------------------------------------------------

@dataclass
class ActionRule:
    action:   str
    decision: str    # ALLOW | REQUIRE_APPROVAL | DENY
    reason:   str
    min_tier: str = "lab"   # apply only when env_tier >= min_tier


@dataclass
class PackageRule:
    package:  str   # supports fnmatch globs e.g. "lib*"
    decision: str
    reason:   str


@dataclass
class CveRule:
    cve:      str
    decision: str
    reason:   str


@dataclass
class SeverityRule:
    severity: str   # CRITICAL | HIGH | MEDIUM | LOW
    decision: str
    reason:   str
    min_tier: str = "lab"


@dataclass
class MaintenanceWindow:
    days:       list[int]   # 0=mon ... 6=sun
    start_hour: int         # UTC hour (0-23)
    end_hour:   int         # UTC hour (0-23), inclusive


# ---------------------------------------------------------------------------
# PolicyConfig
# ---------------------------------------------------------------------------

@dataclass
class PolicyConfig:
    """
    Parsed policy configuration.

    Attributes:
        env_tier:           Active environment tier (lab/staging/prod).
        cvss_thresholds:    Max CVSS for auto-fix per tier.
        maintenance_windows: Allowed execution windows.
        action_rules:       Per-action decisions.
        package_rules:      Per-package decisions (glob-matched).
        cve_rules:          Per-CVE overrides.
        severity_rules:     Per-severity decisions.
        source_path:        File the config was loaded from.
    """
    env_tier:            str = "lab"
    cvss_thresholds:     dict[str, float] = field(default_factory=lambda: {
        "lab": 10.0, "staging": 7.9, "prod": 0.0
    })
    maintenance_windows: list[MaintenanceWindow] = field(default_factory=list)
    action_rules:        list[ActionRule]        = field(default_factory=list)
    package_rules:       list[PackageRule]       = field(default_factory=list)
    cve_rules:           list[CveRule]           = field(default_factory=list)
    severity_rules:      list[SeverityRule]      = field(default_factory=list)
    source_path:         str = "(built-in defaults)"

    # ------------------------------------------------------------------ #
    # Loader
    # ------------------------------------------------------------------ #

    @classmethod
    def load(
        cls,
        path:     Optional[str | Path] = None,
        env_tier: Optional[str]        = None,
    ) -> "PolicyConfig":
        """
        Load policy from a YAML file.

        Args:
            path:     Explicit path to a .yaml policy file.
                      If None, searches for .vulnfix-policy.yaml in cwd,
                      then falls back to config/policy.default.yaml.
            env_tier: Override the environment tier from the file.
                      Typically set via the --env CLI flag.

        Returns:
            A fully-populated PolicyConfig.

        Raises:
            FileNotFoundError: If an explicit path is given but doesn't exist.
            ValueError:        If the YAML is structurally invalid.
        """
        try:
            import yaml  # type: ignore
        except ImportError:
            logger.warning(
                "PyYAML not installed — using built-in default policy.\n"
                "  Run: pip install pyyaml"
            )
            cfg = cls._defaults()
            if env_tier:
                cfg.env_tier = env_tier
            return cfg

        yaml_path = cls._resolve_path(path)

        try:
            raw = Path(yaml_path).read_text(encoding="utf-8")
            data: dict = yaml.safe_load(raw) or {}
        except FileNotFoundError:
            raise
        except Exception as exc:
            raise ValueError(f"Failed to parse policy YAML at {yaml_path}: {exc}") from exc

        cfg = cls._from_dict(data, source=str(yaml_path))

        if env_tier:
            cfg.env_tier = env_tier.lower()
            logger.info("Policy env_tier overridden to '%s' via CLI", cfg.env_tier)

        if cfg.env_tier not in _TIER_ORDER:
            raise ValueError(
                f"Invalid env_tier '{cfg.env_tier}'. "
                f"Must be one of: {', '.join(_TIER_ORDER)}"
            )

        logger.info(
            "Policy loaded: tier=%s source=%s actions=%d packages=%d cves=%d",
            cfg.env_tier, cfg.source_path,
            len(cfg.action_rules), len(cfg.package_rules), len(cfg.cve_rules),
        )
        return cfg

    # ------------------------------------------------------------------ #
    # Query helpers (called by PolicyValidator)
    # ------------------------------------------------------------------ #

    def tier_gte(self, min_tier: str) -> bool:
        """True if current env_tier >= min_tier in strictness."""
        return _TIER_ORDER.get(self.env_tier, 0) >= _TIER_ORDER.get(min_tier, 0)

    def cvss_max(self) -> float:
        """Max CVSS score allowed for auto-fix in current tier."""
        return self.cvss_thresholds.get(self.env_tier, 10.0)

    def in_maintenance_window(self, now: Optional[datetime] = None) -> bool:
        """
        True if *now* (UTC) falls within any configured maintenance window.
        Returns True if no windows are defined (no restriction).
        """
        if not self.maintenance_windows:
            return True   # no windows configured → always allowed

        if now is None:
            now = datetime.now(timezone.utc)

        weekday = now.weekday()   # 0=Mon, 6=Sun
        hour    = now.hour

        for w in self.maintenance_windows:
            if weekday in w.days:
                if w.start_hour <= w.end_hour:
                    if w.start_hour <= hour <= w.end_hour:
                        return True
                else:
                    # wraps midnight: e.g. 22:00 → 02:00
                    if hour >= w.start_hour or hour <= w.end_hour:
                        return True
        return False

    def lookup_cve(self, cve: str) -> Optional[CveRule]:
        """Return the first CveRule matching *cve*, or None."""
        cve_upper = cve.upper()
        for rule in self.cve_rules:
            if rule.cve.upper() == cve_upper:
                return rule
        return None

    def lookup_package(self, package: str) -> Optional[PackageRule]:
        """Return the first PackageRule whose glob matches *package*, or None."""
        pkg_lower = package.lower()
        for rule in self.package_rules:
            if fnmatch.fnmatch(pkg_lower, rule.package.lower()):
                return rule
        return None

    def lookup_action(self, action: str) -> Optional[ActionRule]:
        """
        Return the most-specific (highest-tier) ActionRule for *action*
        in the current environment tier.

        Iterates all rules for the given action that are applicable
        (min_tier <= current tier) and returns the one with the highest
        min_tier (most specific). Earlier entries win ties.
        """
        action_upper = action.upper()
        best: Optional[ActionRule] = None
        best_order = -1
        for rule in self.action_rules:
            if rule.action.upper() != action_upper:
                continue
            rule_order = _TIER_ORDER.get(rule.min_tier, 0)
            if self.tier_gte(rule.min_tier) and rule_order > best_order:
                best       = rule
                best_order = rule_order
        return best

    def lookup_severity(self, severity: str) -> Optional[SeverityRule]:
        """Return the first SeverityRule matching *severity* in the current tier."""
        sev_upper = severity.upper()
        for rule in self.severity_rules:
            if rule.severity.upper() == sev_upper and self.tier_gte(rule.min_tier):
                return rule
        return None

    # ------------------------------------------------------------------ #
    # Internal: parsing
    # ------------------------------------------------------------------ #

    @classmethod
    def _resolve_path(cls, path: Optional[str | Path]) -> Path:
        if path:
            p = Path(path)
            if not p.exists():
                raise FileNotFoundError(f"Policy file not found: {p}")
            return p

        # Search cwd
        cwd_policy = Path.cwd() / ".vulnfix-policy.yaml"
        if cwd_policy.exists():
            return cwd_policy

        # Fall back to built-in
        return _DEFAULT_POLICY_PATH

    @classmethod
    def _defaults(cls) -> "PolicyConfig":
        """Return a minimal safe config when YAML is unavailable."""
        return cls(
            env_tier="lab",
            cvss_thresholds={"lab": 10.0, "staging": 7.9, "prod": 0.0},
            maintenance_windows=[],
            action_rules=[
                ActionRule("PACKAGE_UPDATE",    "ALLOW",            "Default: package updates allowed.",         "lab"),
                ActionRule("SERVICE_RESTART",   "REQUIRE_APPROVAL", "Default: restarts need approval.",          "lab"),
                ActionRule("VM_REBOOT",         "REQUIRE_APPROVAL", "Default: reboots need approval.",           "lab"),
                ActionRule("CONFIG_CHANGE",     "REQUIRE_APPROVAL", "Default: config changes need approval.",    "lab"),
                ActionRule("SHELL_EXEC",        "DENY",             "Default: shell exec blocked.",              "lab"),
                ActionRule("USER_MODIFY",       "DENY",             "Default: user modification blocked.",       "lab"),
                ActionRule("FIREWALL_MODIFY",   "DENY",             "Default: firewall changes blocked.",        "lab"),
                ActionRule("UNKNOWN",           "DENY",             "Default: unknown actions blocked.",         "lab"),
            ],
            package_rules=[
                PackageRule("linux-image*", "REQUIRE_APPROVAL", "Kernel updates always require approval."),
                PackageRule("libc*",        "REQUIRE_APPROVAL", "Core libc updates require careful review."),
            ],
            cve_rules=[],
            severity_rules=[
                SeverityRule("CRITICAL", "REQUIRE_APPROVAL", "CRITICAL CVEs gate to approval in staging+.", "staging"),
                SeverityRule("HIGH",     "REQUIRE_APPROVAL", "HIGH CVEs require approval in prod.",         "prod"),
            ],
            source_path="(built-in defaults)",
        )

    @classmethod
    def _from_dict(cls, data: dict, source: str) -> "PolicyConfig":
        env_tier   = str(data.get("environment_tier", "lab")).lower()
        source_path = source

        # CVSS thresholds
        cvss_raw = data.get("cvss_auto_fix_max", {})
        cvss_thresholds = {
            "lab":     float(cvss_raw.get("lab",     10.0)),
            "staging": float(cvss_raw.get("staging",  7.9)),
            "prod":    float(cvss_raw.get("prod",     0.0)),
        }

        # Maintenance windows
        windows: list[MaintenanceWindow] = []
        for w in data.get("maintenance_windows", []):
            day_ints = [_DAYS_MAP[d.lower()] for d in w.get("days", []) if d.lower() in _DAYS_MAP]
            windows.append(MaintenanceWindow(
                days=day_ints,
                start_hour=int(w.get("start_hour", 0)),
                end_hour=int(w.get("end_hour", 23)),
            ))

        # Action rules
        action_rules: list[ActionRule] = []
        for r in data.get("action_rules", []):
            action_rules.append(ActionRule(
                action=str(r["action"]).upper(),
                decision=str(r["decision"]).upper(),
                reason=str(r.get("reason", "")),
                min_tier=str(r.get("min_tier", "lab")).lower(),
            ))

        # Package rules
        package_rules: list[PackageRule] = []
        for r in data.get("package_rules", []):
            package_rules.append(PackageRule(
                package=str(r["package"]),
                decision=str(r["decision"]).upper(),
                reason=str(r.get("reason", "")),
            ))

        # CVE rules
        cve_rules: list[CveRule] = []
        for r in data.get("cve_rules", []) or []:
            cve_rules.append(CveRule(
                cve=str(r["cve"]).upper(),
                decision=str(r["decision"]).upper(),
                reason=str(r.get("reason", "")),
            ))

        # Severity rules
        severity_rules: list[SeverityRule] = []
        for r in data.get("severity_rules", []):
            severity_rules.append(SeverityRule(
                severity=str(r["severity"]).upper(),
                decision=str(r["decision"]).upper(),
                reason=str(r.get("reason", "")),
                min_tier=str(r.get("min_tier", "lab")).lower(),
            ))

        return cls(
            env_tier=env_tier,
            cvss_thresholds=cvss_thresholds,
            maintenance_windows=windows,
            action_rules=action_rules,
            package_rules=package_rules,
            cve_rules=cve_rules,
            severity_rules=severity_rules,
            source_path=source_path,
        )
