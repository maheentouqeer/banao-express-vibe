"""Remediation API routes: prepare, list, inspect, approve, reject, execute & verify."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from agents.remediation_agent import (
    approve_remediation_plan,
    execute_and_verify_remediation,
    prepare_remediation_plan,
    reject_remediation_plan,
)
from backend import db
from backend.auth import Actor, get_actor
from scanner.sandcovery_client import SandcoveryNotConfiguredError

router = APIRouter(prefix="/api/remediations", tags=["remediation"])


class PrepareRemediationRequest(BaseModel):
    scan_id: str = Field(..., min_length=1)
    finding_id: Optional[str] = None
    target_origin: Optional[str] = Field(default="https://app.example.com", max_length=256)


class ApprovalRequest(BaseModel):
    actor: str = Field(default="developer", min_length=1, max_length=128)


class ExecuteRemediationRequest(BaseModel):
    workspace_path: Optional[str] = None
    require_sandcovery: bool = False


def _serialize_plan(plan: db.RemediationPlan) -> dict:
    return {
        "id": plan.id,
        "scan_id": plan.scan_id,
        "finding_id": plan.finding_id,
        "fingerprint": plan.fingerprint,
        "status": plan.status,
        "file_path": plan.file_path,
        "line_number": plan.line_number,
        "rule_id": plan.rule_id,
        "masked_evidence": plan.masked_evidence,
        "analysis_provenance": plan.analysis_provenance,
        "plan_summary": plan.plan_summary,
        "expected_improvement": plan.expected_improvement,
        "proposed_patch": plan.proposed_patch,
        "target_origin": plan.target_origin,
        "approved_by": plan.approved_by,
        "approved_at": plan.approved_at.isoformat() if plan.approved_at else None,
        "execution_backend": plan.execution_backend,
        "sandbox_id": plan.sandbox_id,
        "execution_logs": plan.execution_logs,
        "test_results": plan.test_results,
        "verification_summary": plan.verification_summary,
        "before_fingerprints": json.loads(plan.before_fingerprints) if plan.before_fingerprints else [],
        "after_fingerprints": json.loads(plan.after_fingerprints) if plan.after_fingerprints else [],
        "created_at": plan.created_at.isoformat() if plan.created_at else None,
        "updated_at": plan.updated_at.isoformat() if plan.updated_at else None,
    }


def _assert_scan_access(scan: db.Scan, actor: Actor) -> None:
    if actor.user and scan.owner_user_id == actor.user.id:
        return
    if actor.owner_token and scan.owner_token == actor.owner_token:
        return
    if not scan.owner_user_id and not scan.owner_token:
        return
    raise HTTPException(status_code=404, detail="Scan not found")


def _assert_plan_access(plan: db.RemediationPlan, actor: Actor) -> None:
    if actor.user and plan.owner_user_id == actor.user.id:
        return
    if actor.owner_token and plan.owner_token == actor.owner_token:
        return
    if not plan.owner_user_id and not plan.owner_token:
        return
    raise HTTPException(status_code=404, detail="Remediation plan not found")


@router.post("/prepare")
def prepare_remediation(
    req: PrepareRemediationRequest,
    actor: Actor = Depends(get_actor),
    session: Session = Depends(db.get_db),
):
    scan = session.query(db.Scan).filter(db.Scan.id == req.scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    _assert_scan_access(scan, actor)

    try:
        plan = prepare_remediation_plan(
            db_session=session,
            scan=scan,
            finding_id=req.finding_id,
            target_origin=req.target_origin,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return _serialize_plan(plan)


@router.get("")
def list_remediations(
    scan_id: Optional[str] = None,
    actor: Actor = Depends(get_actor),
    session: Session = Depends(db.get_db),
):
    q = session.query(db.RemediationPlan)
    if scan_id:
        q = q.filter(db.RemediationPlan.scan_id == scan_id)
    if actor.user:
        q = q.filter(db.RemediationPlan.owner_user_id == actor.user.id)
    elif actor.owner_token:
        q = q.filter(db.RemediationPlan.owner_token == actor.owner_token)
    else:
        return {"remediations": []}

    plans = q.order_by(db.RemediationPlan.created_at.desc()).limit(50).all()
    return {"remediations": [_serialize_plan(p) for p in plans]}


@router.get("/{plan_id}")
def get_remediation(
    plan_id: str,
    actor: Actor = Depends(get_actor),
    session: Session = Depends(db.get_db),
):
    plan = session.query(db.RemediationPlan).filter(db.RemediationPlan.id == plan_id).first()
    if not plan:
        raise HTTPException(status_code=404, detail="Remediation plan not found")
    _assert_plan_access(plan, actor)
    return _serialize_plan(plan)


@router.post("/{plan_id}/approve")
def approve_remediation(
    plan_id: str,
    req: ApprovalRequest,
    actor: Actor = Depends(get_actor),
    session: Session = Depends(db.get_db),
):
    plan = session.query(db.RemediationPlan).filter(db.RemediationPlan.id == plan_id).first()
    if not plan:
        raise HTTPException(status_code=404, detail="Remediation plan not found")
    _assert_plan_access(plan, actor)
    try:
        updated = approve_remediation_plan(session, plan, actor=req.actor)
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    return _serialize_plan(updated)


@router.post("/{plan_id}/reject")
def reject_remediation(
    plan_id: str,
    req: ApprovalRequest,
    actor: Actor = Depends(get_actor),
    session: Session = Depends(db.get_db),
):
    plan = session.query(db.RemediationPlan).filter(db.RemediationPlan.id == plan_id).first()
    if not plan:
        raise HTTPException(status_code=404, detail="Remediation plan not found")
    _assert_plan_access(plan, actor)
    updated = reject_remediation_plan(session, plan, actor=req.actor)
    return _serialize_plan(updated)


@router.post("/{plan_id}/execute")
def execute_remediation(
    plan_id: str,
    req: ExecuteRemediationRequest,
    actor: Actor = Depends(get_actor),
    session: Session = Depends(db.get_db),
):
    plan = session.query(db.RemediationPlan).filter(db.RemediationPlan.id == plan_id).first()
    if not plan:
        raise HTTPException(status_code=404, detail="Remediation plan not found")
    _assert_plan_access(plan, actor)

    workspace = Path(req.workspace_path).resolve() if req.workspace_path else Path.cwd()
    if not workspace.exists():
        raise HTTPException(status_code=400, detail=f"Workspace path does not exist: {workspace}")

    try:
        updated = execute_and_verify_remediation(
            db_session=session,
            plan=plan,
            workspace_dir=workspace,
            require_sandcovery=req.require_sandcovery,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except SandcoveryNotConfiguredError as exc:
        raise HTTPException(status_code=503, detail=str(exc))

    return _serialize_plan(updated)
