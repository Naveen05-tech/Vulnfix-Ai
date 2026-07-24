"""
Pydantic request/response models for the VulnFix AI REST API.

All models use Pydantic v2. Field aliases follow JSON:API conventions.
"""

from __future__ import annotations

from enum import Enum
from typing import Optional
from pydantic import BaseModel, Field


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------

class CloudFilter(str, Enum):
    ALL = "all"
    AWS = "aws"
    GCP = "gcp"


class ReportFormatEnum(str, Enum):
    JSON     = "json"
    MARKDOWN = "md"


# ---------------------------------------------------------------------------
# Request models
# ---------------------------------------------------------------------------

class AnalyzeRequest(BaseModel):
    """Body for POST /analyze and POST /analyze/execute."""

    execute: bool = Field(
        default=False,
        description="If true, execute auto-fixable plans (live mode). "
                    "If false, return a dry-run analysis.",
    )
    use_llm: bool = Field(
        default=False,
        description="Enrich findings with Gemini LLM advisory analysis.",
    )
    policy_file: str = Field(
        default="",
        description="Path to a custom policy YAML file. Empty = auto-detect.",
    )
    env_tier: str = Field(
        default="",
        description="Environment tier override: lab | staging | prod.",
        pattern="^(|lab|staging|prod)$",
    )
    auto_rollback: bool = Field(
        default=False,
        description="Auto-rollback failed fixes (Phase 8).",
    )
    max_retries: int = Field(
        default=2,
        ge=0,
        le=10,
        description="Re-scan retries before triggering rollback.",
    )
    cloud_filter: CloudFilter = Field(
        default=CloudFilter.ALL,
        description="Limit scan to a specific cloud provider.",
    )
    report_dir: str = Field(
        default="reports",
        description="Directory where report files are written.",
    )


# ---------------------------------------------------------------------------
# Response models
# ---------------------------------------------------------------------------

class RunSummary(BaseModel):
    """Lightweight per-run summary returned in list endpoints."""

    run_id:        str
    started_at:    str
    completed_at:  Optional[str] = None
    status:        str                    # PENDING | RUNNING | DONE | ERROR
    overall_result: Optional[str] = None # PASS | FAIL | PARTIAL | DRY_RUN
    total_findings: int  = 0
    total_fixed:    int  = 0
    total_failed:   int  = 0


class RunDetail(RunSummary):
    """Full run result including report data and metrics."""

    report_json_path: Optional[str] = None
    report_md_path:   Optional[str] = None
    metrics:          Optional[dict] = None
    trend_delta:      Optional[dict] = None
    error:            Optional[str]  = None


class HealthResponse(BaseModel):
    status:  str   = "ok"
    version: str   = "1.0.0"
    phase:   str   = "10"


class MetricsSummary(BaseModel):
    """Latest metrics from the most recent completed run."""

    run_id:        Optional[str]   = None
    fix_rate:      Optional[float] = None
    rollback_rate: Optional[float] = None
    mean_cvss:     Optional[float] = None
    total_findings: int            = 0
    severity_dist: dict            = Field(default_factory=dict)
    cloud_breakdown: dict          = Field(default_factory=dict)


class AnalyzeResponse(BaseModel):
    """Response from POST /analyze (async — returns immediately)."""

    run_id:  str
    status:  str = "PENDING"
    message: str = "Analysis queued. Poll GET /runs/{run_id} for status."
