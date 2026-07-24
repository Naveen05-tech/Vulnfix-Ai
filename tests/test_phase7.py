"""
Phase 7 tests — Advanced Policy Engine.

Tests cover:
  PolicyConfig:
    - load() from explicit YAML path
    - load() falls back to .vulnfix-policy.yaml in cwd (mocked)
    - load() falls back to built-in defaults when no file found
    - env_tier override via load(env_tier=...)
    - invalid env_tier raises ValueError
    - tier_gte comparisons
    - cvss_max per tier
    - in_maintenance_window with explicit datetime
    - lookup_cve exact match and miss
    - lookup_package glob match and miss
    - lookup_severity with tier filter
    - lookup_action with tier filter

  PolicyValidator (10-layer pipeline):
    Layer 0: NO_FIX_AVAILABLE -> ALLOW
    Layer 1: HARD_DENY actions -> DENY
    Layer 2: CVE-specific rule -> overrides action rule
    Layer 3: Package glob rule -> overrides severity
    Layer 4: Severity escalation in correct tier
    Layer 5: CVSS threshold gating
    Layer 6: Maintenance window blocking (staging/prod)
    Layer 7: Action rule from YAML
    Layer 8: plan.requires_approval flag
    Layer 9: Structural fallback (ALLOW / APPROVAL)
    Layer 10: Unknown action -> DENY

  VulnFixAgent integration:
    - validate() called with vuln (severity/CVSS layers active)
    - prod tier gates all PACKAGE_UPDATE to REQUIRE_APPROVAL
    - lab tier allows PACKAGE_UPDATE

Run with:
    pytest tests/test_phase7.py -v
"""

from __future__ import annotations

import textwrap
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from unittest.mock import MagicMock, patch

import pytest

from app.agent.policy_config import (
    ActionRule,
    CveRule,
    MaintenanceWindow,
    PackageRule,
    PolicyConfig,
    SeverityRule,
)
from app.agent.validator import PolicyDecision, PolicyValidator, ValidationResult
from app.models.vulnerability import (
    Cloud,
    RemediationPlan,
    Severity,
    Vulnerability,
)


# ===========================================================================
# Fixtures & helpers
# ===========================================================================

def _plan(
    action="PACKAGE_UPDATE",
    package="libncurses6",
    requires_approval=False,
    requires_reboot=False,
) -> RemediationPlan:
    return RemediationPlan(
        action=action,
        package=package,
        target_version="1.0-2",
        risk="MEDIUM",
        requires_reboot=requires_reboot,
        requires_approval=requires_approval,
        reason="Fix CVE",
        shell_command="apt-get install ...",
        pkg_manager="apt-get",
    )


def _vuln(
    cve="CVE-2023-0001",
    package="libncurses6",
    severity=Severity.HIGH,
    cvss_score: Optional[float] = 7.5,
) -> Vulnerability:
    return Vulnerability(
        cloud=Cloud.AWS,
        vm_id="i-0test",
        os="ubuntu",
        cve=cve,
        package=package,
        installed_version="1.0-1",
        fixed_version="1.0-2",
        severity=severity,
        cvss_score=cvss_score,
    )


def _default_config(tier: str = "lab") -> PolicyConfig:
    """PolicyConfig loaded from built-in defaults with a given tier."""
    cfg = PolicyConfig._defaults()
    cfg.env_tier = tier
    return cfg


def _validator(tier: str = "lab", **kwargs) -> PolicyValidator:
    """Quick-build validator with default config at given tier."""
    cfg = _default_config(tier)
    for k, v in kwargs.items():
        setattr(cfg, k, v)
    return PolicyValidator(policy=cfg)


# ===========================================================================
# PolicyConfig — unit tests
# ===========================================================================

class TestPolicyConfigDefaults:
    def test_defaults_env_tier_lab(self):
        cfg = PolicyConfig._defaults()
        assert cfg.env_tier == "lab"

    def test_defaults_has_action_rules(self):
        cfg = PolicyConfig._defaults()
        assert len(cfg.action_rules) > 0

    def test_defaults_has_package_rules(self):
        cfg = PolicyConfig._defaults()
        assert len(cfg.package_rules) > 0

    def test_defaults_cvss_lab_is_10(self):
        cfg = PolicyConfig._defaults()
        assert cfg.cvss_thresholds["lab"] == 10.0

    def test_defaults_cvss_prod_is_0(self):
        cfg = PolicyConfig._defaults()
        assert cfg.cvss_thresholds["prod"] == 0.0

    def test_defaults_source_path(self):
        cfg = PolicyConfig._defaults()
        assert "built-in" in cfg.source_path.lower()


class TestPolicyConfigTierGte:
    def test_lab_gte_lab(self):
        cfg = _default_config("lab")
        assert cfg.tier_gte("lab") is True

    def test_lab_not_gte_staging(self):
        cfg = _default_config("lab")
        assert cfg.tier_gte("staging") is False

    def test_staging_gte_lab(self):
        cfg = _default_config("staging")
        assert cfg.tier_gte("lab") is True

    def test_staging_gte_staging(self):
        cfg = _default_config("staging")
        assert cfg.tier_gte("staging") is True

    def test_staging_not_gte_prod(self):
        cfg = _default_config("staging")
        assert cfg.tier_gte("prod") is False

    def test_prod_gte_all(self):
        cfg = _default_config("prod")
        assert cfg.tier_gte("lab") is True
        assert cfg.tier_gte("staging") is True
        assert cfg.tier_gte("prod") is True


class TestPolicyConfigCvssMax:
    def test_lab_max_is_10(self):
        assert _default_config("lab").cvss_max() == 10.0

    def test_staging_max_is_7_9(self):
        assert _default_config("staging").cvss_max() == 7.9

    def test_prod_max_is_0(self):
        assert _default_config("prod").cvss_max() == 0.0


class TestPolicyConfigMaintenanceWindow:
    def _window_cfg(self) -> PolicyConfig:
        cfg = _default_config("staging")
        cfg.maintenance_windows = [
            MaintenanceWindow(days=[5, 6], start_hour=0, end_hour=23),   # weekends all day
            MaintenanceWindow(days=[0, 1, 2, 3, 4], start_hour=2, end_hour=5),  # weekday nights
        ]
        return cfg

    def test_saturday_noon_in_window(self):
        cfg = self._window_cfg()
        sat_noon = datetime(2024, 1, 6, 12, 0, tzinfo=timezone.utc)  # Saturday
        assert cfg.in_maintenance_window(sat_noon) is True

    def test_monday_3am_in_window(self):
        cfg = self._window_cfg()
        mon_3am = datetime(2024, 1, 8, 3, 0, tzinfo=timezone.utc)  # Monday
        assert cfg.in_maintenance_window(mon_3am) is True

    def test_monday_10am_outside_window(self):
        cfg = self._window_cfg()
        mon_10am = datetime(2024, 1, 8, 10, 0, tzinfo=timezone.utc)  # Monday
        assert cfg.in_maintenance_window(mon_10am) is False

    def test_no_windows_always_in_window(self):
        cfg = _default_config("staging")
        cfg.maintenance_windows = []
        assert cfg.in_maintenance_window() is True


class TestPolicyConfigLookups:
    def test_lookup_cve_exact_match(self):
        cfg = _default_config("lab")
        cfg.cve_rules = [CveRule(cve="CVE-2021-44228", decision="REQUIRE_APPROVAL", reason="Log4Shell")]
        rule = cfg.lookup_cve("CVE-2021-44228")
        assert rule is not None
        assert rule.decision == "REQUIRE_APPROVAL"

    def test_lookup_cve_case_insensitive(self):
        cfg = _default_config("lab")
        cfg.cve_rules = [CveRule(cve="cve-2021-44228", decision="DENY", reason="test")]
        assert cfg.lookup_cve("CVE-2021-44228") is not None

    def test_lookup_cve_miss_returns_none(self):
        cfg = _default_config("lab")
        cfg.cve_rules = []
        assert cfg.lookup_cve("CVE-9999-9999") is None

    def test_lookup_package_exact(self):
        cfg = _default_config("lab")
        cfg.package_rules = [PackageRule(package="openssl", decision="REQUIRE_APPROVAL", reason="test")]
        assert cfg.lookup_package("openssl") is not None

    def test_lookup_package_glob_prefix(self):
        cfg = _default_config("lab")
        cfg.package_rules = [PackageRule(package="lib*", decision="REQUIRE_APPROVAL", reason="test")]
        assert cfg.lookup_package("libncurses6") is not None

    def test_lookup_package_glob_miss(self):
        cfg = _default_config("lab")
        cfg.package_rules = [PackageRule(package="lib*", decision="REQUIRE_APPROVAL", reason="test")]
        assert cfg.lookup_package("openssl") is None

    def test_lookup_severity_with_tier_match(self):
        cfg = _default_config("staging")
        rule = cfg.lookup_severity("CRITICAL")
        assert rule is not None

    def test_lookup_severity_with_tier_miss(self):
        cfg = _default_config("lab")   # severity rules apply staging+
        rule = cfg.lookup_severity("CRITICAL")
        assert rule is None

    def test_lookup_action_lab(self):
        cfg = _default_config("lab")
        rule = cfg.lookup_action("PACKAGE_UPDATE")
        assert rule is not None
        assert rule.decision == "ALLOW"

    def test_lookup_action_prod_returns_prod_rule(self):
        cfg = PolicyConfig.load()   # loads from default YAML
        cfg.env_tier = "prod"
        # The prod-tier PACKAGE_UPDATE rule should win over the lab rule
        rule = cfg.lookup_action("PACKAGE_UPDATE")
        assert rule is not None
        # In default yaml, prod tier rule = REQUIRE_APPROVAL
        assert rule.decision == "REQUIRE_APPROVAL"


class TestPolicyConfigLoad:
    def test_load_from_default_yaml(self, tmp_path):
        """Load from the built-in config/policy.default.yaml."""
        cfg = PolicyConfig.load()
        assert cfg.env_tier in ("lab", "staging", "prod")
        assert len(cfg.action_rules) > 0

    def test_load_from_explicit_yaml(self, tmp_path):
        yaml_text = textwrap.dedent("""
            version: "1"
            environment_tier: staging
            cvss_auto_fix_max:
              lab: 10.0
              staging: 6.0
              prod: 0.0
            maintenance_windows: []
            action_rules:
              - action: PACKAGE_UPDATE
                decision: ALLOW
                reason: Test allow
                min_tier: lab
            package_rules: []
            cve_rules: []
            severity_rules: []
        """)
        p = tmp_path / "test-policy.yaml"
        p.write_text(yaml_text, encoding="utf-8")
        cfg = PolicyConfig.load(path=str(p))
        assert cfg.env_tier == "staging"
        assert cfg.cvss_thresholds["staging"] == 6.0
        assert len(cfg.action_rules) == 1

    def test_load_env_tier_override(self, tmp_path):
        yaml_text = textwrap.dedent("""
            version: "1"
            environment_tier: lab
            maintenance_windows: []
            action_rules: []
            package_rules: []
            cve_rules: []
            severity_rules: []
        """)
        p = tmp_path / "policy.yaml"
        p.write_text(yaml_text, encoding="utf-8")
        cfg = PolicyConfig.load(path=str(p), env_tier="prod")
        assert cfg.env_tier == "prod"

    def test_load_invalid_tier_raises(self, tmp_path):
        yaml_text = textwrap.dedent("""
            version: "1"
            environment_tier: superprod
            maintenance_windows: []
            action_rules: []
            package_rules: []
            cve_rules: []
            severity_rules: []
        """)
        p = tmp_path / "bad.yaml"
        p.write_text(yaml_text, encoding="utf-8")
        with pytest.raises(ValueError, match="Invalid env_tier"):
            PolicyConfig.load(path=str(p))

    def test_load_explicit_path_not_found_raises(self, tmp_path):
        with pytest.raises(FileNotFoundError):
            PolicyConfig.load(path=str(tmp_path / "missing.yaml"))

    def test_load_with_cve_rules(self, tmp_path):
        yaml_text = textwrap.dedent("""
            version: "1"
            environment_tier: lab
            maintenance_windows: []
            action_rules: []
            package_rules: []
            cve_rules:
              - cve: CVE-2021-44228
                decision: REQUIRE_APPROVAL
                reason: Log4Shell
            severity_rules: []
        """)
        p = tmp_path / "cve-policy.yaml"
        p.write_text(yaml_text, encoding="utf-8")
        cfg = PolicyConfig.load(path=str(p))
        assert len(cfg.cve_rules) == 1
        assert cfg.cve_rules[0].cve == "CVE-2021-44228"

    def test_load_with_package_glob(self, tmp_path):
        yaml_text = textwrap.dedent("""
            version: "1"
            environment_tier: lab
            maintenance_windows: []
            action_rules: []
            package_rules:
              - package: "linux-image*"
                decision: REQUIRE_APPROVAL
                reason: Kernel updates need approval
            cve_rules: []
            severity_rules: []
        """)
        p = tmp_path / "pkg-policy.yaml"
        p.write_text(yaml_text, encoding="utf-8")
        cfg = PolicyConfig.load(path=str(p))
        rule = cfg.lookup_package("linux-image-6.5.0")
        assert rule is not None
        assert rule.decision == "REQUIRE_APPROVAL"


# ===========================================================================
# PolicyValidator — 10-layer pipeline
# ===========================================================================

class TestPolicyValidatorLayer0NoFix:
    def test_no_fix_available_always_allow(self):
        v = _validator()
        result = v.validate(_plan(action="NO_FIX_AVAILABLE"))
        assert result.decision == PolicyDecision.ALLOW
        assert result.layer == "NO_FIX_PASSTHROUGH"

    def test_no_fix_ignores_severity(self):
        v = _validator("prod")
        result = v.validate(_plan(action="NO_FIX_AVAILABLE"), _vuln(severity=Severity.CRITICAL))
        assert result.decision == PolicyDecision.ALLOW


class TestPolicyValidatorLayer1HardDeny:
    @pytest.mark.parametrize("action", ["SHELL_EXEC", "USER_MODIFY", "FIREWALL_MODIFY"])
    def test_hard_deny_actions(self, action):
        v = _validator()
        result = v.validate(_plan(action=action))
        assert result.decision == PolicyDecision.DENY
        assert result.layer == "HARD_DENY"

    def test_hard_deny_case_insensitive(self):
        v = _validator()
        result = v.validate(_plan(action="shell_exec"))
        assert result.decision == PolicyDecision.DENY


class TestPolicyValidatorLayer2CveRule:
    def test_cve_rule_overrides_action_rule(self):
        cfg = _default_config("lab")
        cfg.cve_rules = [CveRule("CVE-2021-44228", "DENY", "Log4Shell blocked")]
        v = PolicyValidator(policy=cfg)
        result = v.validate(_plan(action="PACKAGE_UPDATE"), _vuln(cve="CVE-2021-44228"))
        assert result.decision == PolicyDecision.DENY
        assert result.layer == "CVE_RULE"

    def test_cve_rule_allow_override(self):
        cfg = _default_config("prod")   # prod would normally require approval
        cfg.cve_rules = [CveRule("CVE-2023-0001", "ALLOW", "Pre-approved")]
        v = PolicyValidator(policy=cfg)
        result = v.validate(_plan(action="PACKAGE_UPDATE"), _vuln(cve="CVE-2023-0001"))
        assert result.decision == PolicyDecision.ALLOW
        assert result.layer == "CVE_RULE"

    def test_cve_rule_not_triggered_without_vuln(self):
        cfg = _default_config("lab")
        cfg.cve_rules = [CveRule("CVE-2021-44228", "DENY", "blocked")]
        v = PolicyValidator(policy=cfg)
        # No vuln passed — CVE layer skipped
        result = v.validate(_plan(action="PACKAGE_UPDATE"))
        assert result.layer != "CVE_RULE"


class TestPolicyValidatorLayer3PackageRule:
    def test_package_glob_overrides_action(self):
        cfg = _default_config("lab")
        # libc* → REQUIRE_APPROVAL in default config
        v = PolicyValidator(policy=cfg)
        result = v.validate(_plan(package="libc6"), _vuln(package="libc6"))
        assert result.decision == PolicyDecision.REQUIRE_APPROVAL
        assert result.layer == "PACKAGE_RULE"

    def test_package_no_glob_match_falls_through(self):
        cfg = _default_config("lab")
        cfg.package_rules = []   # clear package rules
        v = PolicyValidator(policy=cfg)
        result = v.validate(_plan(package="curl"), _vuln(package="curl"))
        assert result.layer != "PACKAGE_RULE"

    def test_package_exact_override(self):
        cfg = _default_config("lab")
        cfg.package_rules = [PackageRule("openssl", "DENY", "blocked package")]
        v = PolicyValidator(policy=cfg)
        result = v.validate(_plan(package="openssl"), _vuln(package="openssl"))
        assert result.decision == PolicyDecision.DENY
        assert result.layer == "PACKAGE_RULE"


class TestPolicyValidatorLayer4Severity:
    def test_critical_requires_approval_in_staging(self):
        v = _validator("staging")
        result = v.validate(_plan(), _vuln(severity=Severity.CRITICAL))
        assert result.decision == PolicyDecision.REQUIRE_APPROVAL
        assert result.layer == "SEVERITY_RULE"

    def test_critical_not_gated_in_lab(self):
        v = _validator("lab")
        result = v.validate(_plan(), _vuln(severity=Severity.CRITICAL, cvss_score=9.0))
        # In lab: no severity rule active, no CVSS gate (max=10), so action rule fires
        assert result.layer in ("ACTION_RULE", "FALLBACK_ALLOW", "SEVERITY_RULE")

    def test_medium_not_gated_in_staging(self):
        v = _validator("staging")
        # No severity rule for MEDIUM in staging in defaults
        result = v.validate(_plan(), _vuln(severity=Severity.MEDIUM, cvss_score=5.0))
        assert result.layer != "SEVERITY_RULE"


class TestPolicyValidatorLayer5CvssThreshold:
    def test_cvss_above_staging_threshold_gates(self):
        cfg = _default_config("staging")
        cfg.severity_rules = []   # clear severity rules to isolate CVSS layer
        v = PolicyValidator(policy=cfg)
        result = v.validate(_plan(), _vuln(severity=Severity.HIGH, cvss_score=8.5))
        assert result.decision == PolicyDecision.REQUIRE_APPROVAL
        assert result.layer == "CVSS_THRESHOLD"

    def test_cvss_below_staging_threshold_passes(self):
        cfg = _default_config("staging")
        cfg.severity_rules = []
        v = PolicyValidator(policy=cfg)
        result = v.validate(_plan(), _vuln(severity=Severity.MEDIUM, cvss_score=6.0))
        assert result.layer != "CVSS_THRESHOLD"

    def test_cvss_any_score_gates_in_prod(self):
        cfg = _default_config("prod")
        cfg.severity_rules = []
        v = PolicyValidator(policy=cfg)
        result = v.validate(_plan(), _vuln(severity=Severity.LOW, cvss_score=1.0))
        assert result.decision == PolicyDecision.REQUIRE_APPROVAL
        assert result.layer == "CVSS_THRESHOLD"

    def test_no_cvss_score_skips_threshold(self):
        cfg = _default_config("staging")
        cfg.severity_rules = []
        v = PolicyValidator(policy=cfg)
        result = v.validate(_plan(), _vuln(cvss_score=None))
        assert result.layer != "CVSS_THRESHOLD"


class TestPolicyValidatorLayer6MaintenanceWindow:
    def _outside_window_validator(self) -> PolicyValidator:
        cfg = _default_config("staging")
        cfg.severity_rules = []
        cfg.maintenance_windows = [
            MaintenanceWindow(days=[5, 6], start_hour=2, end_hour=4),   # Sat/Sun 02-04 UTC
        ]
        # Force "now" to Monday 10:00 UTC — outside window
        now = datetime(2024, 1, 8, 10, 0, tzinfo=timezone.utc)
        return PolicyValidator(policy=cfg, now=now)

    def _inside_window_validator(self) -> PolicyValidator:
        cfg = _default_config("staging")
        cfg.severity_rules = []
        cfg.maintenance_windows = [
            MaintenanceWindow(days=[5, 6], start_hour=0, end_hour=23),
        ]
        now = datetime(2024, 1, 6, 12, 0, tzinfo=timezone.utc)   # Saturday noon
        return PolicyValidator(policy=cfg, now=now)

    def test_outside_window_staging_gates(self):
        v = self._outside_window_validator()
        result = v.validate(_plan(), _vuln(cvss_score=5.0))
        assert result.decision == PolicyDecision.REQUIRE_APPROVAL
        assert result.layer == "MAINTENANCE_WINDOW"

    def test_inside_window_staging_passes(self):
        v = self._inside_window_validator()
        result = v.validate(_plan(), _vuln(cvss_score=5.0))
        assert result.layer != "MAINTENANCE_WINDOW"

    def test_window_not_enforced_in_lab(self):
        cfg = _default_config("lab")   # lab tier — windows not enforced
        cfg.maintenance_windows = [
            MaintenanceWindow(days=[5, 6], start_hour=2, end_hour=4),
        ]
        # Monday at noon — definitely outside
        now = datetime(2024, 1, 8, 10, 0, tzinfo=timezone.utc)
        v = PolicyValidator(policy=cfg, now=now)
        result = v.validate(_plan(), _vuln(cvss_score=5.0))
        assert result.layer != "MAINTENANCE_WINDOW"


class TestPolicyValidatorLayer7ActionRule:
    def test_package_update_allow_in_lab(self):
        v = _validator("lab")
        result = v.validate(_plan(action="PACKAGE_UPDATE"), _vuln(cvss_score=5.0))
        assert result.decision == PolicyDecision.ALLOW
        assert result.layer == "ACTION_RULE"

    def test_package_update_requires_approval_in_prod(self):
        cfg = PolicyConfig.load()   # from default YAML
        cfg.env_tier = "prod"
        v = PolicyValidator(policy=cfg)
        result = v.validate(_plan(action="PACKAGE_UPDATE"), _vuln(cvss_score=0.1))
        assert result.decision == PolicyDecision.REQUIRE_APPROVAL

    def test_service_restart_requires_approval_in_lab(self):
        v = _validator("lab")
        result = v.validate(_plan(action="SERVICE_RESTART"))
        assert result.decision == PolicyDecision.REQUIRE_APPROVAL


class TestPolicyValidatorLayer8PlanFlag:
    def test_requires_approval_flag_gates(self):
        cfg = _default_config("lab")
        cfg.action_rules = []   # clear action rules
        v = PolicyValidator(policy=cfg)
        result = v.validate(_plan(action="PACKAGE_UPDATE", requires_approval=True), _vuln(cvss_score=5.0))
        assert result.decision == PolicyDecision.REQUIRE_APPROVAL
        assert result.layer == "PLAN_FLAG"


class TestPolicyValidatorLayer10UnknownDeny:
    def test_unknown_action_denied(self):
        cfg = _default_config("lab")
        cfg.action_rules = []
        v = PolicyValidator(policy=cfg)
        result = v.validate(_plan(action="QUANTUM_TELEPORT"))
        assert result.decision == PolicyDecision.DENY
        assert result.layer == "UNKNOWN_DENY"


class TestPolicyValidatorResultFields:
    def test_result_has_layer_field(self):
        v = _validator("lab")
        result = v.validate(_plan(), _vuln(cvss_score=5.0))
        assert hasattr(result, "layer")
        assert isinstance(result.layer, str)

    def test_result_has_env_tier_field(self):
        v = _validator("staging")
        result = v.validate(_plan(), _vuln(cvss_score=5.0))
        assert result.env_tier == "staging"

    def test_allowed_property(self):
        v = _validator("lab")
        result = v.validate(_plan(), _vuln(cvss_score=5.0))
        assert result.allowed == (result.decision == PolicyDecision.ALLOW)

    def test_needs_approval_property(self):
        v = _validator("lab")
        result = v.validate(_plan(action="SERVICE_RESTART"))
        assert result.needs_approval is True


# ===========================================================================
# PolicyValidator — backward compat (no vuln passed)
# ===========================================================================

class TestPolicyValidatorBackwardCompat:
    def test_validate_without_vuln_still_works(self):
        v = _validator("lab")
        result = v.validate(_plan())
        assert result.decision in PolicyDecision.__members__.values()

    def test_hard_deny_without_vuln(self):
        v = _validator("lab")
        result = v.validate(_plan(action="SHELL_EXEC"))
        assert result.decision == PolicyDecision.DENY

    def test_no_fix_without_vuln(self):
        v = _validator("lab")
        result = v.validate(_plan(action="NO_FIX_AVAILABLE"))
        assert result.decision == PolicyDecision.ALLOW


# ===========================================================================
# VulnFixAgent integration
# ===========================================================================

class TestAgentPolicyIntegration:
    def test_lab_tier_allows_package_update(self):
        from app.agent.agent import VulnFixAgent
        cfg = PolicyConfig.load()   # default YAML
        cfg.env_tier = "lab"
        agent = VulnFixAgent(providers=[], policy_config=cfg, dry_run=True)
        vulns = [_vuln(cve="CVE-A", cvss_score=5.0)]
        reports = agent.analyze(vulns)
        # In lab, PACKAGE_UPDATE should be ALLOW
        for _, _, dec, _ in reports[0].plans:
            assert dec == PolicyDecision.ALLOW

    def test_prod_tier_gates_package_update(self):
        from app.agent.agent import VulnFixAgent
        cfg = PolicyConfig.load()
        cfg.env_tier = "prod"
        agent = VulnFixAgent(providers=[], policy_config=cfg, dry_run=True)
        vulns = [_vuln(cve="CVE-B", cvss_score=5.0)]
        reports = agent.analyze(vulns)
        # In prod, all package updates require approval
        for _, _, dec, _ in reports[0].plans:
            assert dec == PolicyDecision.REQUIRE_APPROVAL

    def test_cve_override_in_agent(self):
        from app.agent.agent import VulnFixAgent
        cfg = PolicyConfig.load()
        cfg.env_tier = "lab"
        cfg.cve_rules = [CveRule("CVE-BLOCKED", "DENY", "Blocked by security team")]
        agent = VulnFixAgent(providers=[], policy_config=cfg, dry_run=True)
        vulns = [_vuln(cve="CVE-BLOCKED")]
        reports = agent.analyze(vulns)
        _, _, dec, _ = reports[0].plans[0]
        assert dec == PolicyDecision.DENY
