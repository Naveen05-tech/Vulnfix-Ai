"""
VulnFix AI — FastAPI REST server — Phase 10.

Endpoints:
    GET  /health                   Health check + version
    GET  /metrics                  Latest run metrics (from most recent DONE run)
    GET  /runs                     List all runs (newest first, limit=50)
    GET  /runs/{run_id}            Get run detail + status
    POST /analyze                  Queue a new analysis run (async background task)
    DELETE /runs/{run_id}          Remove a run from the store

Background task flow:
    POST /analyze
      -> creates run record (PENDING)
      -> launches _run_analysis() as a FastAPI BackgroundTask
      -> returns {run_id, status: PENDING} immediately

    _run_analysis():
      -> marks run RUNNING
      -> calls _execute_analysis() (blocking, reuses main.py pipeline)
      -> marks run DONE or ERROR

Safety:
    - LLM is for advisory only. No LLM output goes to RemediationExecutor.
    - execute=False by default (dry-run is the safe default).
    - All request parameters are validated by Pydantic before processing.
"""

from __future__ import annotations

import sys
import time
import traceback
from pathlib import Path
from typing import Optional

# Ensure project root is on sys.path (same trick as main.py)
_HERE = Path(__file__).resolve().parent.parent.parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

from fastapi import BackgroundTasks, FastAPI, HTTPException, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.logging_config import get_logger, setup_logging
from app.api.models import (
    AnalyzeRequest,
    AnalyzeResponse,
    HealthResponse,
    MetricsSummary,
    RunDetail,
    RunSummary,
)
from app.api.run_store import RunStore

# ---------------------------------------------------------------------------
# App setup
# ---------------------------------------------------------------------------

setup_logging()
logger = get_logger(__name__)


# ---------------------------------------------------------------------------
# Lifespan (startup / shutdown) — modern FastAPI pattern
# ---------------------------------------------------------------------------

from contextlib import asynccontextmanager

@asynccontextmanager
async def _lifespan(application: FastAPI):  # noqa: ARG001
    restored = _store.load_from_disk()
    logger.info("VulnFix AI API started. Restored %d run(s) from disk.", restored)
    yield
    logger.info("VulnFix AI API shutting down.")


app = FastAPI(
    title="VulnFix AI",
    description="Autonomous Multi-Cloud Vulnerability Remediation Agent — REST API",
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=_lifespan,
)

# CORS — allow localhost dev frontends
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://localhost:8080"],
    allow_methods=["GET", "POST", "DELETE"],
    allow_headers=["*"],
)

# Single global store (swappable in tests via dependency override)
_store = RunStore()


# ---------------------------------------------------------------------------
# Startup / shutdown

# ---------------------------------------------------------------------------
# Request ID middleware
# ---------------------------------------------------------------------------

@app.middleware("http")
async def _request_id_middleware(request: Request, call_next):
    import uuid
    req_id = request.headers.get("X-Request-ID", str(uuid.uuid4())[:8])
    start  = time.perf_counter()
    response = await call_next(request)
    elapsed = (time.perf_counter() - start) * 1000
    response.headers["X-Request-ID"] = req_id
    response.headers["X-Response-Time-Ms"] = f"{elapsed:.1f}"
    logger.debug(
        "%s %s -> %d (%.1fms) [%s]",
        request.method, request.url.path, response.status_code, elapsed, req_id,
    )
    return response


# ---------------------------------------------------------------------------
# Error handlers
# ---------------------------------------------------------------------------

@app.exception_handler(Exception)
async def _unhandled_exception(request: Request, exc: Exception) -> JSONResponse:
    logger.error("Unhandled exception on %s: %s", request.url, exc, exc_info=True)
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"error": "internal_server_error", "detail": str(exc)},
    )


# ---------------------------------------------------------------------------
# Health
# ---------------------------------------------------------------------------

@app.get("/health", response_model=HealthResponse, tags=["system"])
async def health() -> HealthResponse:
    """Health check — always returns 200 if the server is up."""
    return HealthResponse()


# ---------------------------------------------------------------------------
# Metrics
# ---------------------------------------------------------------------------

@app.get("/metrics", response_model=MetricsSummary, tags=["metrics"])
async def latest_metrics() -> MetricsSummary:
    """
    Return metrics from the most recent completed run.
    404 if no completed run exists.
    """
    runs = _store.list_all()
    done = [r for r in runs if r.status == "DONE"]
    if not done:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No completed run found. POST /analyze to start one.",
        )
    latest = _store.get(done[0].run_id)
    m = latest.metrics or {}
    return MetricsSummary(
        run_id=latest.run_id,
        fix_rate=m.get("fix_rate"),
        rollback_rate=m.get("rollback_rate"),
        mean_cvss=m.get("mean_cvss"),
        total_findings=m.get("total_findings", 0),
        severity_dist=m.get("severity_dist", {}),
        cloud_breakdown=m.get("cloud_breakdown", {}),
    )


# ---------------------------------------------------------------------------
# Runs — list / get / delete
# ---------------------------------------------------------------------------

@app.get("/runs", response_model=list[RunSummary], tags=["runs"])
async def list_runs(limit: int = 20) -> list[RunSummary]:
    """List all runs, newest first. Max 50."""
    limit = min(max(limit, 1), 50)
    return _store.list_all(limit=limit)


@app.get("/runs/{run_id}", response_model=RunDetail, tags=["runs"])
async def get_run(run_id: str) -> RunDetail:
    """Get full detail for a specific run."""
    run = _store.get(run_id)
    if run is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Run '{run_id}' not found.",
        )
    return run


@app.delete("/runs/{run_id}", status_code=status.HTTP_204_NO_CONTENT, tags=["runs"])
async def delete_run(run_id: str) -> None:
    """Remove a run from the store."""
    run = _store.get(run_id)
    if run is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Run '{run_id}' not found.",
        )
    with _store._lock:
        _store._runs.pop(run_id, None)
        _store._persist()


# ---------------------------------------------------------------------------
# Analyze
# ---------------------------------------------------------------------------

@app.post(
    "/analyze",
    response_model=AnalyzeResponse,
    status_code=status.HTTP_202_ACCEPTED,
    tags=["analyze"],
)
async def start_analysis(
    req: AnalyzeRequest,
    background_tasks: BackgroundTasks,
) -> AnalyzeResponse:
    """
    Queue a new analysis run. Returns immediately with a run_id.
    Poll GET /runs/{run_id} for status and results.

    Safety note: execute=False by default. Set execute=True only for
    auto-approved fixes; CRITICAL/HIGH findings are always gated by policy.
    """
    run_id = _store.create()
    logger.info(
        "Analysis queued: run_id=%s execute=%s use_llm=%s",
        run_id, req.execute, req.use_llm,
    )
    background_tasks.add_task(_run_analysis, run_id, req)
    return AnalyzeResponse(run_id=run_id)


# ---------------------------------------------------------------------------
# Background task: execute analysis pipeline
# ---------------------------------------------------------------------------

def _run_analysis(run_id: str, req: AnalyzeRequest) -> None:
    """
    Execute the full VulnFix pipeline in a background thread.
    Updates the RunStore on completion or error.
    """
    _store.mark_running(run_id)
    logger.info("Analysis started: run_id=%s", run_id)

    try:
        # Import lazily to keep startup fast
        from app.cloud.aws import AWSProvider
        from app.cloud.gcp import GCPProvider
        from app.agent.agent import VulnFixAgent
        from app.agent.executor import RemediationExecutor
        from app.agent.verifier import RemediationVerifier
        from app.agent.snapshot_manager import SnapshotManager
        from app.agent.rollback_engine import RollbackEngine
        from app.reports.report import ReportGenerator, ReportFormat
        from app.reports.metrics import MetricsCollector
        from app.reports.trend_tracker import TrendTracker
        from datetime import datetime, timezone

        aws = AWSProvider()
        gcp = GCPProvider()

        # Build providers list based on cloud_filter
        if req.cloud_filter.value == "aws":
            providers = [aws]
        elif req.cloud_filter.value == "gcp":
            providers = [gcp]
        else:
            providers = [aws, gcp]

        # Scan + plan
        agent = VulnFixAgent(providers=providers, use_llm=req.use_llm)
        agent_report = agent.run(
            policy_file=req.policy_file or "",
            env_tier=req.env_tier or "",
        )

        verify_pairs = []

        if req.execute:
            for vm_report in agent_report.vm_reports:
                executor = RemediationExecutor(provider=vm_report.provider)
                exec_results = executor.execute_batch(
                    vm_report.execution_results,
                    vm=vm_report.vm,
                )
                snapshot_mgr = SnapshotManager(provider=vm_report.provider)
                rollback_eng = RollbackEngine(
                    snapshot_mgr=snapshot_mgr,
                    provider=vm_report.provider,
                )
                verifier = RemediationVerifier(
                    scanner=agent._scanner,
                    provider=vm_report.provider,
                    auto_rollback=req.auto_rollback,
                    max_retries=req.max_retries,
                    snapshot_mgr=snapshot_mgr,
                    rollback_engine=rollback_eng,
                )
                for res in exec_results:
                    vuln = res.plan.vulnerability
                    if vuln and vuln.vm_id == vm_report.vm.vm_id:
                        vr = verifier.verify(res, vm_report.vm)
                        verify_pairs.append(vr)

        # Build report + metrics
        gen = ReportGenerator()
        pre_report = gen.build(agent_report, verify_pairs or None)

        collector = MetricsCollector()
        metrics   = collector.collect(pre_report, verify_pairs)

        report_dir = Path(req.report_dir)
        tracker = TrendTracker(
            history_path=report_dir / ".vulnfix_history.jsonl"
        )
        cve_ids   = [f.cve for f in pre_report.findings if f.cve]
        fixed_ids = [f.cve for f in pre_report.findings if f.exec_status == "FIXED" and f.cve]
        trend     = tracker.delta(metrics, cve_ids, fixed_ids)

        report = gen.build(
            agent_report, verify_pairs or None,
            metrics=metrics, trend_delta=trend,
        )

        if req.execute:
            tracker.record(metrics, cve_ids, fixed_ids)

        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
        prefix = "dryrun" if not req.execute else "live"
        report_dir.mkdir(parents=True, exist_ok=True)

        json_path = gen.write(report, report_dir / f"vulnfix_{prefix}_{ts}.json",
                              fmt=ReportFormat.JSON)
        md_path   = gen.write(report, report_dir / f"vulnfix_{prefix}_{ts}.md",
                              fmt=ReportFormat.MARKDOWN)

        # Determine overall result
        if not req.execute or agent_report.total_findings == 0:
            overall = "DRY_RUN"
        elif report.total_failed > 0 and report.total_fixed == 0:
            overall = "FAIL"
        elif report.total_failed > 0:
            overall = "PARTIAL"
        else:
            overall = "PASS"

        _store.mark_done(
            run_id,
            overall_result=overall,
            total_findings=report.total_findings,
            total_fixed=report.total_fixed,
            total_failed=report.total_failed,
            report_json_path=str(json_path),
            report_md_path=str(md_path),
            metrics=metrics.as_dict(),
            trend_delta=trend.as_dict(),
        )
        logger.info(
            "Analysis complete: run_id=%s result=%s findings=%d fixed=%d",
            run_id, overall, report.total_findings, report.total_fixed,
        )

    except Exception as exc:  # noqa: BLE001
        err_detail = traceback.format_exc()
        logger.error("Analysis failed: run_id=%s error=%s", run_id, exc)
        _store.mark_error(run_id, error=err_detail)
