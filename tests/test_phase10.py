"""
Phase 10 tests — FastAPI REST API + Production Hardening.

Tests cover:

  HealthResponse / API models:
    - HealthResponse default values
    - AnalyzeRequest defaults and validation
    - AnalyzeRequest env_tier validation (invalid rejected)
    - AnalyzeRequest max_retries bounds validated

  RunStore:
    - create() returns unique run_ids
    - mark_running() updates status
    - mark_done() updates all fields
    - mark_error() records error string
    - get() returns None for unknown id
    - list_all() returns newest first
    - list_all() respects limit
    - persist / load_from_disk roundtrip
    - load_from_disk returns 0 on missing file
    - load_from_disk recovers from corrupt file (returns empty)

  FastAPI endpoints (via TestClient):
    GET /health           -> 200, status=ok
    GET /metrics          -> 404 when no run
    GET /runs             -> 200, empty list
    GET /runs/{bad_id}    -> 404
    POST /analyze         -> 202, run_id present, status=PENDING
    POST /analyze (invalid env_tier) -> 422
    GET /runs/{run_id}    -> PENDING immediately, eventually DONE
    DELETE /runs/{run_id} -> 204 then 404

  Logging:
    - setup_logging() doesn't raise
    - get_logger() returns a Logger
    - JSON formatter produces valid JSON

  Structured output:
    - MetricsSummary serializable to JSON
    - RunDetail serializable to JSON

Run with:
    pytest tests/test_phase10.py -v
"""

from __future__ import annotations

import json
import logging
import tempfile
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

# --------------------------------------------------------------------------
# Guard: skip entire module if fastapi/httpx not installed
# --------------------------------------------------------------------------
fastapi = pytest.importorskip("fastapi", reason="fastapi not installed")
httpx   = pytest.importorskip("httpx",   reason="httpx not installed")

from fastapi.testclient import TestClient

from app.api.models import (
    AnalyzeRequest,
    AnalyzeResponse,
    HealthResponse,
    MetricsSummary,
    RunDetail,
    RunSummary,
)
from app.api.run_store import RunStore
from app.api.logging_config import setup_logging, get_logger, _JsonFormatter


# ===========================================================================
# Helpers
# ===========================================================================

def _fresh_client(store: RunStore | None = None) -> TestClient:
    """
    Create a TestClient with an isolated RunStore so tests don't share state.
    We monkey-patch the module-level _store in server.py.
    """
    import app.api.server as srv_module
    if store is None:
        store = RunStore()   # in-memory, no persistence
    srv_module._store = store
    return TestClient(srv_module.app, raise_server_exceptions=False)


# ===========================================================================
# Pydantic models
# ===========================================================================

class TestApiModels:
    def test_health_defaults(self):
        h = HealthResponse()
        assert h.status == "ok"
        assert h.phase  == "10"

    def test_analyze_request_defaults(self):
        r = AnalyzeRequest()
        assert r.execute is False
        assert r.use_llm is False
        assert r.max_retries == 2
        assert r.env_tier == ""

    def test_analyze_request_valid_env_tier(self):
        r = AnalyzeRequest(env_tier="prod")
        assert r.env_tier == "prod"

    def test_analyze_request_invalid_env_tier(self):
        from pydantic import ValidationError
        with pytest.raises(ValidationError):
            AnalyzeRequest(env_tier="INVALID_TIER")

    def test_analyze_request_max_retries_bounds(self):
        from pydantic import ValidationError
        with pytest.raises(ValidationError):
            AnalyzeRequest(max_retries=11)
        with pytest.raises(ValidationError):
            AnalyzeRequest(max_retries=-1)

    def test_run_summary_serializable(self):
        rs = RunSummary(run_id="abc", started_at="2026-01-01T00:00:00Z", status="DONE")
        json.dumps(rs.model_dump())

    def test_run_detail_serializable(self):
        rd = RunDetail(run_id="abc", started_at="2026-01-01T00:00:00Z", status="DONE")
        json.dumps(rd.model_dump())

    def test_metrics_summary_defaults(self):
        m = MetricsSummary()
        assert m.total_findings == 0
        assert m.severity_dist == {}


# ===========================================================================
# RunStore
# ===========================================================================

class TestRunStore:
    def test_create_returns_unique_ids(self):
        store = RunStore()
        ids = {store.create() for _ in range(5)}
        assert len(ids) == 5

    def test_initial_status_pending(self):
        store = RunStore()
        rid = store.create()
        assert store.get(rid).status == "PENDING"

    def test_mark_running(self):
        store = RunStore()
        rid = store.create()
        store.mark_running(rid)
        assert store.get(rid).status == "RUNNING"

    def test_mark_done(self):
        store = RunStore()
        rid = store.create()
        store.mark_done(rid, overall_result="PASS", total_findings=3, total_fixed=3)
        run = store.get(rid)
        assert run.status == "DONE"
        assert run.overall_result == "PASS"
        assert run.total_findings == 3

    def test_mark_error(self):
        store = RunStore()
        rid = store.create()
        store.mark_error(rid, "Something went wrong")
        run = store.get(rid)
        assert run.status == "ERROR"
        assert "Something went wrong" in run.error

    def test_get_unknown_id_returns_none(self):
        store = RunStore()
        assert store.get("does-not-exist") is None

    def test_list_all_newest_first(self):
        store = RunStore()
        r1 = store.create()
        time.sleep(0.01)
        r2 = store.create()
        runs = store.list_all()
        assert runs[0].run_id == r2    # newest first
        assert runs[1].run_id == r1

    def test_list_all_limit(self):
        store = RunStore()
        for _ in range(5):
            store.create()
        assert len(store.list_all(limit=3)) == 3

    def test_persist_and_load(self, tmp_path):
        store = RunStore(persist_path=tmp_path / "store.jsonl")
        rid = store.create()
        store.mark_done(rid, overall_result="PASS")

        store2 = RunStore(persist_path=tmp_path / "store.jsonl")
        restored = store2.load_from_disk()
        assert restored >= 1
        assert store2.get(rid).overall_result == "PASS"

    def test_load_from_disk_missing_file_returns_zero(self, tmp_path):
        store = RunStore(persist_path=tmp_path / "missing.jsonl")
        assert store.load_from_disk() == 0

    def test_load_from_disk_corrupt_file(self, tmp_path):
        p = tmp_path / "bad.jsonl"
        p.write_text("NOT_JSON\n{bad json\n", encoding="utf-8")
        store = RunStore(persist_path=p)
        # Must not raise
        count = store.load_from_disk()
        assert count == 0


# ===========================================================================
# FastAPI endpoints
# ===========================================================================

class TestHealthEndpoint:
    def test_health_200(self):
        client = _fresh_client()
        r = client.get("/health")
        assert r.status_code == 200
        assert r.json()["status"] == "ok"
        assert r.json()["phase"] == "10"


class TestMetricsEndpoint:
    def test_metrics_404_when_no_done_run(self):
        client = _fresh_client()
        r = client.get("/metrics")
        assert r.status_code == 404

    def test_metrics_200_after_done_run(self):
        store  = RunStore()
        rid    = store.create()
        store.mark_done(rid, overall_result="PASS", total_findings=2, total_fixed=2,
                        metrics={"fix_rate": 1.0, "mean_cvss": 7.5,
                                 "total_findings": 2, "severity_dist": {},
                                 "cloud_breakdown": {}})
        client = _fresh_client(store)
        r = client.get("/metrics")
        assert r.status_code == 200
        data = r.json()
        assert data["fix_rate"] == 1.0
        assert data["run_id"] == rid


class TestRunsEndpoints:
    def test_list_runs_empty(self):
        client = _fresh_client()
        r = client.get("/runs")
        assert r.status_code == 200
        assert r.json() == []

    def test_list_runs_returns_created(self):
        store = RunStore()
        rid = store.create()
        client = _fresh_client(store)
        r = client.get("/runs")
        assert r.status_code == 200
        ids = [x["run_id"] for x in r.json()]
        assert rid in ids

    def test_get_run_404_unknown(self):
        client = _fresh_client()
        r = client.get("/runs/does-not-exist")
        assert r.status_code == 404

    def test_get_run_200_known(self):
        store = RunStore()
        rid = store.create()
        client = _fresh_client(store)
        r = client.get(f"/runs/{rid}")
        assert r.status_code == 200
        assert r.json()["run_id"] == rid

    def test_delete_run_204(self):
        store = RunStore()
        rid = store.create()
        client = _fresh_client(store)
        r = client.delete(f"/runs/{rid}")
        assert r.status_code == 204
        # Confirm gone
        r2 = client.get(f"/runs/{rid}")
        assert r2.status_code == 404

    def test_delete_run_404_unknown(self):
        client = _fresh_client()
        r = client.delete("/runs/not-a-run")
        assert r.status_code == 404

    def test_list_runs_limit_query_param(self):
        store = RunStore()
        for _ in range(5):
            store.create()
        client = _fresh_client(store)
        r = client.get("/runs?limit=2")
        assert r.status_code == 200
        assert len(r.json()) == 2


class TestAnalyzeEndpoint:
    def test_analyze_returns_202(self):
        store  = RunStore()
        client = _fresh_client(store)
        r = client.post("/analyze", json={})
        assert r.status_code == 202

    def test_analyze_returns_run_id(self):
        store  = RunStore()
        client = _fresh_client(store)
        r = client.post("/analyze", json={})
        data = r.json()
        assert "run_id" in data
        assert data["status"] == "PENDING"

    def test_analyze_run_id_in_store(self):
        store  = RunStore()
        client = _fresh_client(store)
        r = client.post("/analyze", json={})
        run_id = r.json()["run_id"]
        # Run should appear in store (may still be RUNNING as BG task fires)
        r2 = client.get(f"/runs/{run_id}")
        assert r2.status_code == 200

    def test_analyze_invalid_env_tier_422(self):
        store  = RunStore()
        client = _fresh_client(store)
        r = client.post("/analyze", json={"env_tier": "INVALID"})
        assert r.status_code == 422

    def test_analyze_invalid_max_retries_422(self):
        store  = RunStore()
        client = _fresh_client(store)
        r = client.post("/analyze", json={"max_retries": 99})
        assert r.status_code == 422


class TestResponseHeaders:
    def test_request_id_header_returned(self):
        client = _fresh_client()
        r = client.get("/health")
        assert "X-Request-ID" in r.headers

    def test_response_time_header_returned(self):
        client = _fresh_client()
        r = client.get("/health")
        assert "X-Response-Time-Ms" in r.headers


# ===========================================================================
# Logging
# ===========================================================================

class TestLogging:
    def test_setup_logging_does_not_raise(self):
        setup_logging("WARNING")

    def test_get_logger_returns_logger(self):
        logger = get_logger("vulnfix.test")
        assert isinstance(logger, logging.Logger)

    def test_json_formatter_produces_valid_json(self):
        formatter = _JsonFormatter()
        record = logging.LogRecord(
            name="test", level=logging.INFO,
            pathname="", lineno=0,
            msg="Hello %s", args=("world",),
            exc_info=None,
        )
        output = formatter.format(record)
        data = json.loads(output)   # must not raise
        assert data["message"] == "Hello world"
        assert data["level"] == "INFO"

    def test_json_formatter_extra_fields(self):
        formatter = _JsonFormatter()
        record = logging.LogRecord(
            name="test", level=logging.WARNING,
            pathname="", lineno=0,
            msg="test", args=(),
            exc_info=None,
        )
        record.run_id = "abc123"
        output = formatter.format(record)
        data = json.loads(output)
        assert data.get("run_id") == "abc123"
