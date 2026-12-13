"""Remediation Agent: OBSERVE -> REASON -> PLAN -> REQUEST APPROVAL -> EXECUTE -> TEST -> VERIFY.

Never auto-approves or auto-executes. Never allows an LLM to invent
successful execution or verification results.
"""
from __future__ import annotations

import json
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from sqlalchemy.orm import Session

from agents.verify_agent import fingerprint as compute_fingerprint
from backend import db
from scanner.sandcovery_client import (
    SandcoveryClient,
    SandcoveryNotConfiguredError,
    run_in_isolated_tempdir,
)


_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def select_prioritized_finding(
    findings: list[db.Finding],
    finding_id: Optional[str] = None,
) -> db.Finding:
    """Selects the requested finding or the highest-severity open finding."""
    if finding_id:
        for f in findings:
            if f.id == finding_id:
                return f
        raise ValueError(f"Finding {finding_id} not found in scan.")

    open_findings = [f for f in findings if f.status == "open"]
    pool = open_findings or findings
    if not pool:
        raise ValueError("No findings available to remediate.")

    return sorted(
        pool,
        key=lambda f: (
            _SEVERITY_RANK.get(f.severity, 9),
            0 if "cors" in f.category.lower() else 1,
            f.file,
        ),
    )[0]


def _generate_cors_patch(file_path: str, target_origin: str) -> tuple[str, str, str]:
    plan_summary = (
        f"Replace wildcard CORS origin ('*') in {file_path} with explicitly approved "
        f"trusted origin '{target_origin}'."
    )
    expected_improvement = (
        "Eliminates cross-origin credentialed data exposure by restricting "
        f"Access-Control-Allow-Origin to {target_origin}."
    )
    proposed_patch = (
        f"--- a/{file_path}\n"
        f"+++ b/{file_path}\n"
        f"@@ CORS configuration @@\n"
        f'-allow_origins=["*"]\n'
        f'+allow_origins=["{target_origin}"]\n'
    )
    return plan_summary, expected_improvement, proposed_patch


def _generate_generic_patch(finding: db.Finding) -> tuple[str, str, str]:
    plan_summary = (
        f"Remediate {finding.severity.upper()} {finding.category} finding "
        f"({finding.label}) in {finding.file}."
    )
    expected_improvement = (
        f"Closes the {finding.category} exposure in {finding.file} and removes "
        f"fingerprint {finding.fingerprint or 'unknown'}."
    )
    proposed_patch = (
        f"# Grounded remediation guidance for {finding.file}\n"
        f"# Finding: {finding.label}\n"
        f"{finding.fix_prompt}\n"
    )
    return plan_summary, expected_improvement, proposed_patch


def prepare_remediation_plan(
    db_session: Session,
    scan: db.Scan,
    finding_id: Optional[str] = None,
    target_origin: Optional[str] = None,
) -> db.RemediationPlan:
    """OBSERVE -> REASON -> PLAN -> REQUEST APPROVAL."""
    finding = select_prioritized_finding(scan.findings, finding_id=finding_id)
    fp = finding.fingerprint or compute_fingerprint(
        {"category": finding.category, "label": finding.label, "file": finding.file}
    )

    is_cors = "cors" in finding.category.lower() or "wildcard" in finding.label.lower()
    approved_origin = (target_origin or "https://app.example.com").strip()

    if is_cors:
        plan_summary, expected_improvement, proposed_patch = _generate_cors_patch(
            finding.file, approved_origin
        )
    else:
        plan_summary, expected_improvement, proposed_patch = _generate_generic_patch(finding)

    plan = db.RemediationPlan(
        scan_id=scan.id,
        finding_id=finding.id,
        fingerprint=fp,
        owner_token=scan.owner_token,
        owner_user_id=scan.owner_user_id,
        org_id=scan.org_id,
        status="awaiting_approval",
        file_path=finding.file,
        line_number=None,
        rule_id=finding.category,
        masked_evidence=finding.what_it_means,
        analysis_provenance="deterministic",
        plan_summary=plan_summary,
        expected_improvement=expected_improvement,
        proposed_patch=proposed_patch,
        target_origin=approved_origin if is_cors else None,
    )
    db_session.add(plan)
    db_session.commit()
    db_session.refresh(plan)
    return plan


def approve_remediation_plan(
    db_session: Session,
    plan: db.RemediationPlan,
    actor: str = "developer",
) -> db.RemediationPlan:
    """Explicit human approval gate."""
    if plan.status not in ("awaiting_approval", "rejected"):
        raise ValueError(f"Cannot approve remediation in status '{plan.status}'.")
    plan.status = "approved"
    plan.approved_by = actor
    plan.approved_at = _now()
    db_session.commit()
    db_session.refresh(plan)
    return plan


def reject_remediation_plan(
    db_session: Session,
    plan: db.RemediationPlan,
    actor: str = "developer",
) -> db.RemediationPlan:
    """Explicit human rejection."""
    plan.status = "rejected"
    plan.approved_by = actor
    db_session.commit()
    db_session.refresh(plan)
    return plan


def _apply_patch_to_workspace(work_dir: Path, plan: db.RemediationPlan) -> bool:
    """Applies the approved patch to the isolated workspace copy."""
    target_file = work_dir / plan.file_path
    if not target_file.exists():
        return False

    content = target_file.read_text(encoding="utf-8", errors="ignore")
    origin = plan.target_origin or "https://app.example.com"

    # Reliable wildcard CORS replacement
    if 'origin: "*"' in content:
        updated = content.replace('origin: "*"', f'origin: "{origin}"')
        target_file.write_text(updated, encoding="utf-8")
        return True
    if "origin: '*'" in content:
        updated = content.replace("origin: '*'", f"origin: '{origin}'")
        target_file.write_text(updated, encoding="utf-8")
        return True
    if 'allow_origins=["*"]' in content:
        updated = content.replace('allow_origins=["*"]', f'allow_origins=["{origin}"]')
        target_file.write_text(updated, encoding="utf-8")
        return True
    if "allow_origins=['*']" in content:
        updated = content.replace("allow_origins=['*']", f"allow_origins=['{origin}']")
        target_file.write_text(updated, encoding="utf-8")
        return True
    if '"*"' in content and ("Access-Control-Allow-Origin" in content or "allow_origins" in content):
        updated = content.replace('"*"', f'"{origin}"')
        target_file.write_text(updated, encoding="utf-8")
        return True

    return False


def execute_and_verify_remediation(
    db_session: Session,
    plan: db.RemediationPlan,
    workspace_dir: Path,
    require_sandcovery: bool = False,
    test_command: Optional[list[str]] = None,
) -> db.RemediationPlan:
    """EXECUTE -> TEST -> VERIFY in an isolated environment."""
    if plan.status != "approved":
        raise PermissionError(
            f"Remediation plan {plan.id} must be explicitly approved before execution (current status: {plan.status})."
        )

    from orchestrator import scan_path

    plan.status = "executing"
    db_session.commit()

    # 1. Capture before-state fingerprints
    before_raw, _ = scan_path(workspace_dir)
    before_fps = sorted({compute_fingerprint(f) for f in before_raw})
    plan.before_fingerprints = json.dumps(before_fps)

    sandcovery = SandcoveryClient()
    if require_sandcovery and not sandcovery.is_configured():
        plan.status = "execution_failed"
        plan.execution_backend = "sandcovery"
        plan.execution_logs = "SANDCOVERY_API_KEY is not configured; refusing to simulate Sandcovery execution."
        db_session.commit()
        db_session.refresh(plan)
        raise SandcoveryNotConfiguredError(plan.execution_logs)

    temp_root: Optional[Path] = None
    try:
        # Execute in isolated temporary copy of workspace
        run_res, temp_root = run_in_isolated_tempdir(
            source_dir=workspace_dir,
            apply_patch_fn=lambda wd: _apply_patch_to_workspace(wd, plan),
            test_command=test_command,
        )
        plan.execution_backend = run_res.execution_backend
        plan.sandbox_id = run_res.sandbox_id
        plan.execution_logs = "\n".join(run_res.logs)
        plan.test_results = run_res.test_output

        if not run_res.patch_applied:
            plan.status = "execution_failed"
            plan.verification_summary = run_res.error or "Patch could not be applied."
            db_session.commit()
            db_session.refresh(plan)
            return plan

        if run_res.tests_passed is False:
            plan.status = "verification_incomplete"
            plan.verification_summary = "Patch applied, but isolated test suite failed."
            db_session.commit()
            db_session.refresh(plan)
            return plan

        # 2. Re-scan isolated patched workspace
        isolated_repo = temp_root / "repo"
        after_raw, _ = scan_path(isolated_repo)
        after_fps = sorted({compute_fingerprint(f) for f in after_raw})
        plan.after_fingerprints = json.dumps(after_fps)

        new_fps = set(after_fps) - set(before_fps)
        target_resolved = plan.fingerprint not in set(after_fps)

        if new_fps:
            plan.status = "new_findings_introduced"
            plan.verification_summary = (
                f"New findings introduced ({len(new_fps)}). Target resolved: {target_resolved}."
            )
        elif target_resolved:
            plan.status = "verified_resolved"
            plan.verification_summary = (
                f"Verified resolved: fingerprint {plan.fingerprint} is no longer present "
                f"and 0 new findings were introduced."
            )
        else:
            plan.status = "still_present"
            plan.verification_summary = (
                f"Still present: fingerprint {plan.fingerprint} was still detected after patching."
            )

        db_session.commit()
        db_session.refresh(plan)
        return plan
    finally:
        if temp_root and temp_root.exists():
            shutil.rmtree(temp_root, ignore_errors=True)
