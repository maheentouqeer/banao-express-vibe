"""Tests for Agent Stack 48 Remediation Agent, Sandcovery client, Triage reliability, and MCP tools."""
from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import httpx
import pytest
from fastapi.testclient import TestClient

from agents import triage_agent
from agents.remediation_agent import (
    approve_remediation_plan,
    execute_and_verify_remediation,
    prepare_remediation_plan,
)
from agents.verify_agent import fingerprint as compute_fingerprint
from backend import db
from backend.main import app
import mcp_remote
from scanner.sandcovery_client import (
    SandcoveryClient,
    SandcoveryNotConfiguredError,
)


@pytest.fixture()
def db_session(tmp_path, monkeypatch):
    db_path = tmp_path / "test_remediation.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_path}")
    db.Base.metadata.create_all(bind=db.engine)
    session = db.SessionLocal()
    try:
        yield session
    finally:
        session.close()


def test_triage_never_silently_deletes_findings(monkeypatch):
    """If Gemini returns only 1 of 2 findings, triage preserves both with provenance."""
    raw = [
        {"category": "cors", "label": "Wildcard CORS", "file": "app.py", "severity": "high"},
        {"category": "secrets", "label": "Hardcoded Key", "file": "cfg.py", "severity": "critical"},
    ]

    class FakeResp:
        text = json.dumps([
            {"id": "finding_0", "category": "cors", "label": "Wildcard CORS", "file": "app.py", "severity": "critical"}
        ])

    class FakeModels:
        def generate_content(self, **kwargs):
            return FakeResp()

    class FakeClient:
        models = FakeModels()

    monkeypatch.setenv("GEMINI_API_KEY", "test_key_for_mock")
    with patch("google.genai.Client", return_value=FakeClient()):
        result = triage_agent.triage(raw)

    assert len(result) == 2
    by_id = {item["id"]: item for item in result}
    assert by_id["finding_0"]["analysis_provenance"] == "ai"
    assert by_id["finding_0"]["severity"] == "critical"
    assert by_id["finding_1"]["analysis_provenance"] == "deterministic"
    assert by_id["finding_1"]["severity"] in {"critical", "high", "medium", "low"}


def test_sandcovery_client_rest_lifecycle():
    """Verify SandcoveryClient calls official REST endpoints and cleans up."""
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, str(request.url)))
        if request.method == "POST" and request.url.path == "/api/sandboxes":
            return httpx.Response(201, json={"id": "sbx_123"})
        if request.method == "POST" and request.url.path == "/api/sandboxes/sbx_123/exec":
            return httpx.Response(200, json={"exit_code": 0, "stdout": "ok", "stderr": ""})
        if request.method == "DELETE" and request.url.path == "/api/sandboxes/sbx_123":
            return httpx.Response(204)
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    with httpx.Client(transport=transport) as mock_http:
        client = SandcoveryClient(api_key="ak_test", http_client=mock_http)
        sid = client.create_sandbox()
        assert sid == "sbx_123"
        res = client.exec_command(sid, "pytest -q")
        assert res.exit_code == 0
        assert res.stdout == "ok"
        client.destroy_sandbox(sid)

    assert calls == [
        ("POST", "https://www.sandcovery.com/api/sandboxes"),
        ("POST", "https://www.sandcovery.com/api/sandboxes/sbx_123/exec"),
        ("DELETE", "https://www.sandcovery.com/api/sandboxes/sbx_123"),
    ]


def test_remediation_approval_gate_and_cors_verification(tmp_path, db_session, monkeypatch):
    """End-to-end: vulnerable CORS repo -> plan -> approval gate -> isolated patch -> verified_resolved."""
    monkeypatch.delenv("SANDCOVERY_API_KEY", raising=False)

    repo_dir = tmp_path / "sample_app"
    repo_dir.mkdir()
    app_file = repo_dir / "server.js"
    app_file.write_text(
        'const express = require("express");\n'
        'const cors = require("cors");\n'
        'const app = express();\n'
        'app.use(cors({ origin: "*" }));\n',
        encoding="utf-8",
    )

    from orchestrator import scan_path

    raw_findings, _ = scan_path(repo_dir)
    cors_findings = [f for f in raw_findings if "cors" in f["category"].lower()]
    assert cors_findings, "Expected wildcard CORS finding in sample_app/main.py"
    cf = cors_findings[0]
    fp = compute_fingerprint(cf)

    scan = db.Scan(target=str(repo_dir), status="done", owner_token="tok_demo")
    db_session.add(scan)
    db_session.flush()
    finding = db.Finding(
        scan_id=scan.id,
        category=cf["category"],
        label=cf["label"],
        file=cf["file"],
        severity=cf.get("severity") or cf.get("raw_severity", "high"),
        what_it_means="Wildcard CORS allows any origin.",
        why_it_matters="Cross-origin data exposure.",
        fix_prompt="Replace allow_origins=['*'] with trusted origin.",
        status="open",
        fingerprint=fp,
    )
    db_session.add(finding)
    db_session.commit()
    db_session.refresh(scan)

    # 1. Prepare remediation plan
    plan = prepare_remediation_plan(
        db_session, scan, finding_id=finding.id, target_origin="https://app.example.com"
    )
    assert plan.status == "awaiting_approval"
    assert 'allow_origins=["https://app.example.com"]' in plan.proposed_patch

    # 2. Execution before approval MUST fail
    with pytest.raises(PermissionError):
        execute_and_verify_remediation(db_session, plan, workspace_dir=repo_dir)

    # 3. Require Sandcovery without key MUST fail honestly
    approve_remediation_plan(db_session, plan, actor="maheen")
    assert plan.status == "approved"
    with pytest.raises(SandcoveryNotConfiguredError):
        execute_and_verify_remediation(db_session, plan, workspace_dir=repo_dir, require_sandcovery=True)

    # Reset back to approved and execute in isolated tempdir
    plan.status = "approved"
    db_session.commit()
    verified = execute_and_verify_remediation(db_session, plan, workspace_dir=repo_dir)

    assert verified.status == "verified_resolved"
    assert verified.execution_backend == "local_isolated_tempdir"
    assert fp in json.loads(verified.before_fingerprints)
    assert fp not in json.loads(verified.after_fingerprints)
    # Original workspace must remain untouched
    assert 'origin: "*"' in app_file.read_text(encoding="utf-8")


def test_mcp_remediation_tools_registered():
    """Verify all 5 new MCP remediation tools are registered on mcp_remote.mcp."""
    tool_names = set(mcp_remote.mcp._tool_manager._tools.keys())
    expected = {
        "scan_repository",
        "scan_live_url",
        "get_scan_status",
        "get_findings",
        "rescan",
        "get_security_context",
        "prepare_remediation",
        "approve_remediation",
        "execute_remediation",
        "verify_remediation",
    }
    assert expected <= tool_names


def test_remediation_api_routes(tmp_path, monkeypatch):
    """Verify /api/remediations/prepare -> /approve -> /execute via FastAPI TestClient."""
    monkeypatch.delenv("SANDCOVERY_API_KEY", raising=False)
    client = TestClient(app)

    repo_dir = tmp_path / "api_sample"
    repo_dir.mkdir()
    (repo_dir / "app.py").write_text(
        'from fastapi import FastAPI\n'
        'from fastapi.middleware.cors import CORSMiddleware\n'
        'app = FastAPI()\n'
        'app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)\n',
        encoding="utf-8",
    )

    with db.SessionLocal() as session:
        scan = db.Scan(target=str(repo_dir), status="done", owner_token="tok_api")
        session.add(scan)
        session.flush()
        fp = compute_fingerprint({"category": "cors", "label": "Wildcard CORS", "file": "app.py"})
        finding = db.Finding(
            scan_id=scan.id,
            category="cors",
            label="Wildcard CORS",
            file="app.py",
            severity="high",
            what_it_means="Wildcard CORS",
            why_it_matters="Data exposure",
            fix_prompt="Restrict origin",
            status="open",
            fingerprint=fp,
        )
        session.add(finding)
        session.commit()
        scan_id = scan.id
        finding_id = finding.id

    headers = {"X-Owner-Token": "tok_api"}
    prep = client.post(
        "/api/remediations/prepare",
        json={"scan_id": scan_id, "finding_id": finding_id, "target_origin": "https://trusted.example.com"},
        headers=headers,
    )
    assert prep.status_code == 200
    plan_id = prep.json()["id"]
    assert prep.json()["status"] == "awaiting_approval"

    # Unapproved execute returns 403
    unauth_exec = client.post(
        f"/api/remediations/{plan_id}/execute",
        json={"workspace_path": str(repo_dir)},
        headers=headers,
    )
    assert unauth_exec.status_code == 403

    # Approve then execute
    appr = client.post(f"/api/remediations/{plan_id}/approve", json={"actor": "judge"}, headers=headers)
    assert appr.status_code == 200
    assert appr.json()["status"] == "approved"

    exe = client.post(
        f"/api/remediations/{plan_id}/execute",
        json={"workspace_path": str(repo_dir)},
        headers=headers,
    )
    assert exe.status_code == 200
    assert exe.json()["status"] == "verified_resolved"
