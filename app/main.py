"""
VulnFix AI — CLI entrypoint.

Usage:
 *   python app/main.py                      Print system info and registered VMs
 *   python app/main.py scan                 Run scanner, print findings as table
 *   python app/main.py scan --format json   Output findings as JSON
 *   python app/main.py analyze              Scan + build remediation plans (dry-run)
 *   python app/main.py analyze --execute    Execute auto-fixable plans + verify + report
 *   python app/main.py trivy-check          Verify Trivy binary is installed
 *   python app/main.py provision            Provision lab VMs in AWS and GCP
 *   python app/main.py teardown             Terminate lab VMs
 *   python app/main.py --help               Show help

Phase 9 will expose the same operations via a FastAPI REST API.
"""

from __future__ import annotations

import os
import sys
from typing import Optional

# Allow running as `python app/main.py` from the project root without
# installing the package or setting PYTHONPATH manually.
_PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

# Force UTF-8 output on Windows to avoid cp1252 encode errors with rich
os.environ.setdefault("PYTHONIOENCODING", "utf-8")

import argparse
import json
from datetime import datetime, timezone

from dotenv import load_dotenv
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich import box

# Load .env (silently ignored if file is absent)
load_dotenv()

from app.agent.agent import VulnFixAgent
from app.cloud.aws import AWSProvider
from app.cloud.gcp import GCPProvider
from app.scanners.trivy_scanner import TrivyScanner

console = Console()

# ---------------------------------------------------------------------------
# CLI helpers
# ---------------------------------------------------------------------------

BANNER = """
 __   __       _      _____ _        _    ___ 
 \\ \\ / /_ _| |_ __ |  ___(_)_  __ / \\  |_ _|
  \\ V / | | | | '_ \\| |_  | \\ \\/ // _ \\  | | 
   \\_/  |_,_|_|_| |_|  _| |_|>  </ ___ \\ | | 
        |___/    |_|  |_|   /_/\\_/_/   \\_\\___|

  Autonomous Multi-Cloud Vulnerability Remediation
"""


def build_providers() -> tuple:
    """Instantiate cloud provider adapters from environment variables."""
    aws_region = os.getenv("AWS_REGION", "us-east-1")
    gcp_project = os.getenv("GCP_PROJECT_ID", "stub-project")
    gcp_zone    = os.getenv("GCP_ZONE", "us-central1-a")

    aws = AWSProvider(region=aws_region)
    gcp = GCPProvider(project_id=gcp_project, zone=gcp_zone)
    return aws, gcp


# ---------------------------------------------------------------------------
# Subcommand: default (no subcommand)
# ---------------------------------------------------------------------------

def cmd_info(aws: AWSProvider, gcp: GCPProvider) -> None:
    """Print system info and list registered VMs."""
    console.print(BANNER, style="bold cyan")
    console.print(
        Panel(
            f"[bold]VulnFix AI[/bold]  •  Phase 1 — Local Foundation\n"
            f"Started: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}\n"
            f"Env: [yellow]{os.getenv('VULNFIX_ENV', 'development')}[/yellow]",
            title="System Info",
            border_style="cyan",
        )
    )

    table = Table(title="Registered VMs", box=box.ROUNDED, border_style="blue")
    table.add_column("Cloud", style="cyan", no_wrap=True)
    table.add_column("VM ID", style="white")
    table.add_column("Name", style="green")
    table.add_column("Region", style="yellow")
    table.add_column("Status", style="magenta")
    table.add_column("OS", style="white")

    for provider in [aws, gcp]:
        for vm in provider.list_vms():
            status_style = "green" if vm.status == "running" else "red"
            table.add_row(
                vm.cloud.upper(),
                vm.vm_id,
                vm.name,
                vm.region,
                f"[{status_style}]{vm.status}[/{status_style}]",
                vm.os,
            )

    console.print(table)
    console.print(
        "\n[dim]Tip: run [bold]python app/main.py scan[/bold] to find vulnerabilities[/dim]"
    )


# ---------------------------------------------------------------------------
# Subcommand: scan
# ---------------------------------------------------------------------------

def cmd_scan(aws: AWSProvider, gcp: GCPProvider, output_format: str) -> None:
    """Run the Trivy scanner and print normalized vulnerability findings."""
    console.print("\n[bold cyan]>> Running vulnerability scan...[/bold cyan]\n")

    scanner = TrivyScanner()
    findings = []

    # Pass the provider to the scanner so it can use SSM/SSH for remote VMs
    for provider in [aws, gcp]:
        for vm in provider.list_vms():
            vm_findings = scanner.scan(vm=vm, provider=provider)
            findings.extend(vm_findings)

    # Deduplicate by (vm_id, cve, package) — SSM scans can overlap with stub
    seen: set[tuple] = set()
    unique: list = []
    for f in findings:
        key = (f.vm_id, f.cve, f.package)
        if key not in seen:
            seen.add(key)
            unique.append(f)
    findings = unique

    if output_format == "json":
        # Machine-readable JSON output
        data = [f.model_dump(mode="json") for f in findings]
        print(json.dumps(data, indent=2, default=str))
        return

    # Human-readable rich table
    sev_colors = {
        "CRITICAL": "bold red",
        "HIGH": "red",
        "MEDIUM": "yellow",
        "LOW": "green",
        "UNKNOWN": "dim",
    }

    table = Table(
        title=f"Vulnerability Findings ({len(findings)} total)",
        box=box.ROUNDED,
        border_style="red",
    )
    table.add_column("Cloud", style="cyan", no_wrap=True)
    table.add_column("VM", style="white")
    table.add_column("CVE", style="bold white")
    table.add_column("Package", style="yellow")
    table.add_column("Installed", style="dim")
    table.add_column("Fixed", style="green")
    table.add_column("Severity", no_wrap=True)
    table.add_column("CVSS", justify="right")

    for f in findings:
        sev = f.severity.upper() if hasattr(f.severity, "upper") else str(f.severity)
        table.add_row(
            f.cloud.upper() if hasattr(f.cloud, "upper") else str(f.cloud),
            f.vm_id,
            f.cve,
            f.package,
            f.installed_version,
            f.fixed_version or "—",
            f"[{sev_colors.get(sev, 'white')}]{sev}[/{sev_colors.get(sev, 'white')}]",
            str(f.cvss_score) if f.cvss_score else "—",
        )

    console.print(table)

    # Summary counts
    from collections import Counter
    counts = Counter(
        f.severity.upper() if hasattr(f.severity, "upper") else str(f.severity)
        for f in findings
    )
    console.print(
        f"\n[bold]Summary:[/bold] "
        f"[bold red]{counts.get('CRITICAL', 0)} CRITICAL[/bold red]  "
        f"[red]{counts.get('HIGH', 0)} HIGH[/red]  "
        f"[yellow]{counts.get('MEDIUM', 0)} MEDIUM[/yellow]  "
        f"[green]{counts.get('LOW', 0)} LOW[/green]"
    )


# ---------------------------------------------------------------------------
# Subcommand: analyze
# ---------------------------------------------------------------------------

def cmd_analyze(
    aws: AWSProvider,
    gcp: GCPProvider,
    execute:       bool = False,
    report_dir:    str  = "reports",
    use_llm:       bool = False,
    policy_file:   str  = "",
    env_tier:      str  = "",
    auto_rollback: bool = False,
    max_retries:   int  = 2,
    ci_summary:    bool = False,
) -> Optional[str]:
    """Scan + build remediation plans + run policy engine.

    Without --execute:       dry-run analysis table only.
    With    --execute:       execute auto-fixable plans -> verify -> rollback -> report.
    With    --llm:           enrich with Gemini CVE analysis and executive summary.
    With    --env:           override environment tier (lab/staging/prod).
    With    --policy-file:   load custom policy YAML.
    With    --auto-rollback: automatically rollback failed fixes.
    With    --max-retries N: number of re-scan retries before rollback (default 2).
    With    --summary:       print compact CI summary line; return overall_status.

    Returns:
        overall_status string (PASS/FAIL/PARTIAL/DRY_RUN) or None.
    """
    from app.agent.agent import VulnFixAgent
    from app.agent.executor import RemediationExecutor
    from app.agent.verifier import RemediationVerifier
    from app.agent.validator import PolicyDecision
    from app.agent.llm_advisor import LlmAdvisor
    from app.agent.policy_config import PolicyConfig
    from app.reports.report import ReportGenerator, ReportFormat

    mode_label = "[bold red]LIVE EXECUTION[/bold red]" if execute else "[bold cyan]DRY-RUN[/bold cyan]"
    llm_label  = " + [magenta]LLM[/magenta]" if use_llm else ""
    console.print(f"\n[bold cyan]>> Running analysis ({mode_label}{llm_label}[bold cyan])...[/bold cyan]\n")

    # --- Phase 7: Load policy config -----------------------------------
    try:
        policy = PolicyConfig.load(
            path=policy_file or None,
            env_tier=env_tier or None,
        )
        tier_color = {"lab": "green", "staging": "yellow", "prod": "red"}.get(policy.env_tier, "white")
        console.print(
            f"  [bold]Policy:[/bold]  tier=[{tier_color}]{policy.env_tier.upper()}[/{tier_color}]  "
            f"source=[dim]{policy.source_path}[/dim]  "
            f"rules=actions:{len(policy.action_rules)} "
            f"pkgs:{len(policy.package_rules)} "
            f"cves:{len(policy.cve_rules)}\n"
        )
    except Exception as exc:
        console.print(f"[red][WARN] Policy load failed ({exc}) — using built-in defaults.[/red]\n")
        policy = PolicyConfig.load()  # built-in defaults

    # --- Phase 6: LLM advisor ------------------------------------------
    advisor = LlmAdvisor() if use_llm else None
    if use_llm and advisor:
        stub_note = " (STUB - add GEMINI_API_KEY for real responses)" if advisor.is_stub else ""
        console.print(f"  [magenta]LLM advisor[/magenta]: {advisor.model_name}{stub_note}\n")

    agent    = VulnFixAgent(
        providers=[aws, gcp],
        policy_config=policy,
        llm_advisor=advisor,
        dry_run=not execute,
    )
    report   = agent.run()

    dec_colors = {
        PolicyDecision.ALLOW:            "green",
        PolicyDecision.REQUIRE_APPROVAL: "yellow",
        PolicyDecision.DENY:             "red",
    }
    dec_labels = {
        PolicyDecision.ALLOW:            "[AUTO] Auto-fix",
        PolicyDecision.REQUIRE_APPROVAL: "[GATE] Needs approval",
        PolicyDecision.DENY:             "[DENY] Blocked",
    }

    for vm_report in report.vm_reports:
        vm = vm_report.vm
        console.rule(
            f"[bold blue]{vm.cloud.upper()} / {vm.vm_id}[/bold blue]  "
            f"[dim]({vm.os})[/dim]"
        )

        table = Table(
            title=f"{len(vm_report.plans)} remediation plan(s)",
            box=box.ROUNDED,
            border_style="blue",
            show_lines=True,
        )
        table.add_column("CVE",     style="bold white", no_wrap=True)
        table.add_column("Package", style="yellow")
        table.add_column("Action",  style="cyan")
        table.add_column("Risk",    no_wrap=True)
        table.add_column("Reboot?", justify="center")
        table.add_column("Command", style="dim", max_width=50, overflow="fold")
        table.add_column("Policy",  no_wrap=True)

        for vuln, plan, decision, reason in vm_report.plans:
            sev   = str(vuln.severity).upper()
            color = {"CRITICAL": "bold red", "HIGH": "red",
                     "MEDIUM": "yellow", "LOW": "green"}.get(sev, "white")
            dec_col   = dec_colors.get(decision, "white")
            dec_label = dec_labels.get(decision, str(decision))

            reboot_str = "[bold yellow][!] Yes[/bold yellow]" if plan.requires_reboot else "No"
            cmd_str    = (plan.shell_command or "—")[:80]

            table.add_row(
                f"[{color}]{vuln.cve}[/{color}]",
                plan.package or "—",
                plan.action,
                f"[{color}]{plan.risk}[/{color}]",
                reboot_str,
                cmd_str,
                f"[{dec_col}]{dec_label}[/{dec_col}]",
            )

        console.print(table)

        # Phase 6: LLM insights panel (one per CVE that has advice)
        if vm_report.llm_insights:
            console.print("  [magenta bold]LLM Advisory:[/magenta bold]")
            for cve, insight in vm_report.llm_insights.items():
                # Print first 4 lines; strip non-ASCII for Windows cp1252 safety
                preview_lines = insight.strip().splitlines()[:4]
                preview = "\n    ".join(
                    line.encode("ascii", errors="replace").decode("ascii")
                    for line in preview_lines
                )
                console.print(f"  [dim]{cve}:[/dim]\n    [italic]{preview}[/italic]")
            console.print()

        auto_n   = len(vm_report.auto_fixable)
        gate_n   = len(vm_report.needs_approval)
        no_fix_n = len(vm_report.no_fix)
        console.print(
            f"  [green]{auto_n} auto-fixable[/green]  "
            f"[yellow]{gate_n} need approval[/yellow]  "
            f"[dim]{no_fix_n} no fix available[/dim]\n"
        )

    console.rule("[bold]Run Summary[/bold]")
    console.print(
        f"  VMs analyzed   : [cyan]{len(report.vm_reports)}[/cyan]\n"
        f"  Total findings : [white]{report.total_findings}[/white]\n"
        f"  Auto-fixable   : [green]{report.total_auto_fixable}[/green]\n"
        f"  Need approval  : [yellow]{report.total_needs_approval}[/yellow]\n"
        f"  No fix         : [dim]{report.total_no_fix}[/dim]\n"
    )

    # Phase 6: LLM executive summary
    if report.llm_summary:
        console.rule("[magenta]AI Executive Summary[/magenta]")
        for line in report.llm_summary.strip().splitlines():
            safe = line.encode("ascii", errors="replace").decode("ascii")
            console.print(f"  [italic]{safe}[/italic]")
        console.print()

    if not execute:
        console.print(
            "[dim]Run with [bold]analyze --execute[/bold] to apply auto-fixable plans.[/dim]\n"
        )
        _write_report(report, [], report_dir, dry_run=True)
        status = "DRY_RUN"
        if ci_summary:
            console.print(
                f"[bold]CI SUMMARY[/bold] status={status} "
                f"findings={report.total_findings} "
                f"auto_fix={report.total_auto_fixable} "
                f"approval={report.total_needs_approval}"
            )
        return status

    # --- Phase 2: Live Execute -----------------------------------------
    console.rule("[bold red]Executing Auto-Fixable Plans[/bold red]")

    exec_results = report.execution_results
    if not exec_results:
        console.print("[yellow]No auto-fixable plans were executed.[/yellow]\n")
        _write_report(report, [], report_dir, dry_run=False)
        return

    for res in exec_results:
        vuln  = res.plan.vulnerability
        label = f"{vuln.cve} / {res.plan.package}" if vuln else res.plan.package or "?"
        color = {
            "FIXED":             "green",
            "FAILED":            "red",
            "AWAITING_APPROVAL": "yellow",
            "SKIPPED":           "dim",
            "PENDING":           "cyan",
        }.get(res.status, "white")
        console.print(f"  [{color}]{res.status:20s}[/{color}] {label}")

    # Phase 8: SnapshotManager shared across all verifiers
    from app.agent.snapshot_manager import SnapshotManager

    rb_note = " [bold yellow](auto-rollback ON)[/bold yellow]" if auto_rollback else ""
    retry_note = f" retries={max_retries}" if max_retries != 2 else ""
    console.rule(f"[bold cyan]Verifying Fixes{rb_note}[/bold cyan]")
    if auto_rollback or retry_note:
        console.print(f"  [dim]Rollback: auto={auto_rollback}  max_retries={max_retries}[/dim]\n")

    provider_map = {aws.cloud_name: aws, gcp.cloud_name: gcp}
    verify_pairs: list = []

    for vm_report in report.vm_reports:
        cloud_name   = vm_report.vm.cloud.lower()
        provider     = provider_map.get(cloud_name)
        snapshot_mgr = SnapshotManager(provider=provider)
        verifier     = RemediationVerifier(
            provider=provider,
            snapshot_mgr=snapshot_mgr,
            auto_rollback=auto_rollback,
            max_retries=max_retries,
        )
        for res in exec_results:
            vuln = res.plan.vulnerability
            if vuln and vuln.vm_id == vm_report.vm.vm_id:
                vr = verifier.verify(res, vm_report.vm)
                verify_pairs.append(vr)
                if vr.verified:
                    icon = "[OK]"
                elif vr.rolled_back:
                    rb_strat = ""
                    if vr.rollback_result:
                        rb_strat = f" ({vr.rollback_result.strategy_used.value})"
                    icon = f"[ROLLBACK{rb_strat}]"
                else:
                    icon = "[WARN]"
                retry_info = f" (retries={vr.retry_count})" if vr.retry_count else ""
                console.print(f"  {icon}{retry_info} {vr.summary}")

    # --- Phase 4: Write Report -----------------------------------------
    _write_report(report, verify_pairs, report_dir, dry_run=False)

    # Phase 9: determine status from report counts
    failed_n = report.failed_count
    fixed_n = report.fixed_count

    if report.total_findings == 0 or report.total_auto_fixable == 0:
        status = "DRY_RUN"
    elif failed_n > 0 and fixed_n == 0:
        status = "FAIL"
    elif failed_n > 0:
        status = "PARTIAL"
    else:
        status = "PASS"

    if ci_summary:
        console.print(
            f"[bold]CI SUMMARY[/bold] status={status} "
            f"fixed={fixed_n} "
            f"failed={failed_n}"
        )
    return status

# ---------------------------------------------------------------------------
# Report helper
# ---------------------------------------------------------------------------

def _write_report(
    agent_report,
    verifications: list,
    report_dir: str,
    dry_run: bool,
) -> None:
    """Build and write Markdown + JSON reports to *report_dir*."""
    from app.reports.report import ReportGenerator, ReportFormat
    from app.reports.metrics import MetricsCollector
    from app.reports.trend_tracker import TrendTracker
    from pathlib import Path
    from datetime import datetime, timezone

    gen    = ReportGenerator()

    # Phase 9: build a preliminary report (no metrics yet) for MetricsCollector
    pre_report = gen.build(agent_report, verifications or None)

    # Phase 9: Compute metrics
    collector = MetricsCollector()
    metrics   = collector.collect(pre_report, verifications or [])

    # Phase 9: Trend delta (compare vs previous run before recording)
    tracker   = TrendTracker(history_path=Path(report_dir) / ".vulnfix_history.jsonl")
    cve_ids   = [f.cve for f in pre_report.findings if f.cve]
    fixed_ids = [f.cve for f in pre_report.findings if f.exec_status == "FIXED" and f.cve]
    trend     = tracker.delta(metrics, cve_ids, fixed_ids)

    # Build final report with metrics + trend embedded
    report = gen.build(agent_report, verifications or None,
                       metrics=metrics, trend_delta=trend)

    # Record this run to history (after delta so previous run is still latest)
    if not dry_run:
        tracker.record(metrics, cve_ids, fixed_ids)

    ts     = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
    prefix = "dryrun" if dry_run else "live"
    out    = Path(report_dir)

    md_path   = gen.write(report, out / f"vulnfix_{prefix}_{ts}.md",   fmt=ReportFormat.MARKDOWN)
    json_path = gen.write(report, out / f"vulnfix_{prefix}_{ts}.json", fmt=ReportFormat.JSON)

    # Phase 9: Console metrics summary
    fix_pct = f"{metrics.fix_rate * 100:.0f}%"
    console.print(f"\n[bold]Reports written:[/bold]")
    console.print(f"  Markdown : [cyan]{md_path}[/cyan]")
    console.print(f"  JSON     : [cyan]{json_path}[/cyan]")
    console.print(
        f"\n  Overall status : [bold {'green' if report.overall_status == 'PASS' else 'yellow'}]"
        f"{report.overall_status}[/bold {'green' if report.overall_status == 'PASS' else 'yellow'}]"
    )

    # Phase 9: Metrics one-liner
    cvss_str = f"  mean_cvss={metrics.mean_cvss:.1f}" if metrics.mean_cvss else ""
    console.print(
        f"  Metrics: fix_rate={fix_pct}"
        f"  rollback={metrics.rollback_rate * 100:.0f}%"
        f"  gate={metrics.policy_gate_rate * 100:.0f}%"
        f"{cvss_str}"
    )

    # Phase 9: Trend regression alert
    if trend.has_previous and trend.regression_detected:
        console.print(
            f"\n  [bold red][!] REGRESSION: {len(trend.regression_cves)} CVE(s) reappeared "
            f"after being previously fixed![/bold red]"
        )
    if trend.has_previous and trend.new_cves:
        console.print(
            f"  [yellow]New CVEs since last run: {len(trend.new_cves)}[/yellow]"
        )
    if trend.has_previous and trend.resolved_cves:
        console.print(
            f"  [green]CVEs resolved since last run: {len(trend.resolved_cves)}[/green]"
        )


# ---------------------------------------------------------------------------
# Subcommand: serve (Phase 10)
# ---------------------------------------------------------------------------

def _cmd_serve(
    host:      str  = "127.0.0.1",
    port:      int  = 8080,
    reload:    bool = False,
    log_level: str  = "info",
) -> None:
    """Launch the VulnFix AI REST API via uvicorn."""
    try:
        import uvicorn
    except ImportError:
        console.print("[red][!!][/red] uvicorn not found. Install with: pip install uvicorn[standard]")
        return

    console.print(f"\n[bold cyan]>> VulnFix AI REST API[/bold cyan]")
    console.print(f"   Listening on : [green]http://{host}:{port}[/green]")
    console.print(f"   Interactive docs : [cyan]http://{host}:{port}/docs[/cyan]")
    console.print(f"   Redoc            : [cyan]http://{host}:{port}/redoc[/cyan]")
    console.print(f"   Hot-reload : {'on' if reload else 'off'}  |  Log level : {log_level}")
    console.print("\n[dim]Press Ctrl+C to stop.[/dim]\n")

    uvicorn.run(
        "app.api.server:app",
        host=host,
        port=port,
        reload=reload,
        log_level=log_level,
    )


# ---------------------------------------------------------------------------
# Subcommand: trivy-check
# ---------------------------------------------------------------------------

def cmd_trivy_check() -> None:
    """Verify Trivy is installed and show version info."""
    scanner = TrivyScanner()

    console.print("\n[bold cyan]>> Trivy Installation Check[/bold cyan]\n")

    if scanner.is_trivy_available():
        version = scanner.trivy_version()
        console.print(f"[green][OK][/green] Trivy found: [bold]{scanner.trivy_path}[/bold]")
        if version:
            console.print(f"    Version : [cyan]{version}[/cyan]")
        console.print(f"    Scan target  : [yellow]{scanner.scan_target}[/yellow]")
        console.print(f"    Offline mode : [yellow]{scanner.offline}[/yellow]")
        console.print(
            "\n[dim]Run [bold]python app/main.py scan[/bold] to use real Trivy findings.[/dim]"
        )
    else:
        console.print("[red][!!][/red] Trivy not found on PATH.")
        console.print("\n  Install options:")
        console.print("    Windows : [cyan]winget install aquasecurity.trivy[/cyan]")
        console.print("    Ubuntu  : [cyan]sudo apt install trivy[/cyan]  (after adding repo)")
        console.print("    Script  : [cyan]curl -sfL https://raw.githubusercontent.com/")
        console.print("              [cyan]aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b /usr/local/bin[/cyan]")
        console.print(
            "\n[dim]Without Trivy, scan returns [bold]stub findings[/bold] for development.[/dim]"
        )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vulnfix",
        description="VulnFix AI — Autonomous Multi-Cloud Vulnerability Remediation",
    )

    subparsers = parser.add_subparsers(dest="command")

    scan_p = subparsers.add_parser("scan", help="Run vulnerability scanner")
    scan_p.add_argument(
        "--format",
        choices=["table", "json"],
        default="table",
        help="Output format (default: table)",
    )

    analyze_p = subparsers.add_parser("analyze", help="Scan + build remediation plans")
    analyze_p.add_argument(
        "--execute",
        action="store_true",
        default=False,
        help="Execute auto-fixable plans, verify fixes, write report (default: dry-run only)",
    )
    analyze_p.add_argument(
        "--llm",
        action="store_true",
        default=False,
        help="Enable Gemini LLM advisory (CVE analysis, mitigations, executive summary)",
    )
    analyze_p.add_argument(
        "--report-dir",
        default="reports",
        help="Directory to write the remediation report (default: reports/)",
    )
    analyze_p.add_argument(
        "--policy-file",
        default="",
        metavar="FILE",
        help="Path to a custom policy YAML file (default: auto-detect .vulnfix-policy.yaml)",
    )
    analyze_p.add_argument(
        "--env",
        default="",
        choices=["", "lab", "staging", "prod"],
        metavar="TIER",
        help="Environment tier override: lab | staging | prod (default: from policy file)",
    )
    analyze_p.add_argument(
        "--auto-rollback",
        action="store_true",
        default=False,
        help="Automatically rollback failed fixes (package downgrade -> snapshot restore)",
    )
    analyze_p.add_argument(
        "--max-retries",
        type=int,
        default=2,
        metavar="N",
        help="Number of re-scan retries before triggering rollback (default: 2)",
    )
    analyze_p.add_argument(
        "--summary",
        action="store_true",
        default=False,
        help="Print one-line CI summary and exit with structured code: 0=PASS 1=FAIL 2=PARTIAL 3=DRY_RUN",
    )
    subparsers.add_parser("trivy-check", help="Verify Trivy binary is installed and show version")

    # Phase 10: REST API server
    serve_p = subparsers.add_parser("serve", help="Start the VulnFix AI REST API server")
    serve_p.add_argument("--host",      default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    serve_p.add_argument("--port",      type=int, default=8080, help="Bind port (default: 8080)")
    serve_p.add_argument("--reload",    action="store_true", default=False,
                         help="Enable hot-reload (dev only)")
    serve_p.add_argument("--log-level", default="info",
                         choices=["debug", "info", "warning", "error"],
                         help="Uvicorn log level (default: info)")

    prov = subparsers.add_parser("provision", help="Provision lab VMs in AWS and GCP")
    prov.add_argument("--aws-only",  action="store_true", help="Only provision AWS VM")
    prov.add_argument("--gcp-only",  action="store_true", help="Only provision GCP VM")
    prov.add_argument("--dry-run",   action="store_true", help="Plan only, no real resources")

    td = subparsers.add_parser("teardown", help="Terminate lab VMs")
    td.add_argument("--aws-only",  action="store_true")
    td.add_argument("--gcp-only",  action="store_true")
    td.add_argument("--confirm",   action="store_true", help="Skip confirmation prompt")

    return parser


# ---------------------------------------------------------------------------
# Entrypoint
# ---------------------------------------------------------------------------

def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    if args.command == "trivy-check":
        cmd_trivy_check()
        return 0

    if args.command == "serve":
        _cmd_serve(
            host=getattr(args, "host", "127.0.0.1"),
            port=getattr(args, "port", 8080),
            reload=getattr(args, "reload", False),
            log_level=getattr(args, "log_level", "info"),
        )
        return 0

    if args.command == "provision":
        import importlib.util, pathlib
        sys.argv = [sys.argv[0]] + sys.argv[2:]
        spec = importlib.util.spec_from_file_location(
            "provision",
            pathlib.Path(__file__).resolve().parent.parent / "infra" / "provision.py",
        )
        mod = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
        spec.loader.exec_module(mod)  # type: ignore[union-attr]
        return mod.main()

    if args.command == "teardown":
        import importlib.util, pathlib
        sys.argv = [sys.argv[0]] + sys.argv[2:]
        spec = importlib.util.spec_from_file_location(
            "teardown",
            pathlib.Path(__file__).resolve().parent.parent / "infra" / "teardown.py",
        )
        mod = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
        spec.loader.exec_module(mod)  # type: ignore[union-attr]
        return mod.main()

    aws, gcp = build_providers()

    if args.command == "scan":
        cmd_scan(aws, gcp, output_format=getattr(args, "format", "table"))
    elif args.command == "analyze":
        status = cmd_analyze(
            aws, gcp,
            execute=getattr(args, "execute", False),
            report_dir=getattr(args, "report_dir", "reports"),
            use_llm=getattr(args, "llm", False),
            policy_file=getattr(args, "policy_file", ""),
            env_tier=getattr(args, "env", ""),
            auto_rollback=getattr(args, "auto_rollback", False),
            max_retries=getattr(args, "max_retries", 2),
            ci_summary=getattr(args, "summary", False),
        )
        # Phase 9: CI-friendly exit codes
        # 0=PASS  1=FAIL  2=PARTIAL  3=DRY_RUN  4=NEEDS_APPROVAL
        _exit_codes = {"PASS": 0, "FAIL": 1, "PARTIAL": 2, "DRY_RUN": 3}
        return _exit_codes.get(status or "DRY_RUN", 1)
    else:
        cmd_info(aws, gcp)

    return 0


if __name__ == "__main__":
    sys.exit(main())
