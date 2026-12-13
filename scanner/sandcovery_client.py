"""Sandcovery isolated sandbox integration and honest local tempdir fallback.

Official Sandcovery REST API:
  POST   https://www.sandcovery.com/api/sandboxes
  POST   https://www.sandcovery.com/api/sandboxes/{sandbox_id}/exec
  DELETE https://www.sandcovery.com/api/sandboxes/{sandbox_id}
"""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

import httpx


DEFAULT_SANDCOVERY_BASE_URL = "https://www.sandcovery.com/api"
DEFAULT_SANDCOVERY_SLUG = "sandcovery/2x4:cheapest"


class SandcoveryError(RuntimeError):
    """Raised when Sandcovery API interaction fails."""


class SandcoveryNotConfiguredError(SandcoveryError):
    """Raised when SANDCOVERY_API_KEY is missing and Sandcovery is required."""


@dataclass
class SandboxExecResult:
    exit_code: int
    stdout: str
    stderr: str = ""


@dataclass
class IsolatedRunResult:
    execution_backend: str  # "sandcovery" | "local_isolated_tempdir"
    sandbox_id: Optional[str]
    patch_applied: bool
    tests_passed: Optional[bool]
    test_output: str
    logs: list[str] = field(default_factory=list)
    error: Optional[str] = None


class SandcoveryClient:
    """Thin, documented REST client for Sandcovery ephemeral sandboxes."""

    def __init__(
        self,
        api_key: Optional[str] = None,
        base_url: Optional[str] = None,
        timeout_seconds: float = 30.0,
        http_client: Optional[httpx.Client] = None,
    ):
        self.api_key = (api_key or os.getenv("SANDCOVERY_API_KEY", "")).strip()
        self.base_url = (base_url or os.getenv("SANDCOVERY_BASE_URL", DEFAULT_SANDCOVERY_BASE_URL)).rstrip("/")
        self.timeout_seconds = timeout_seconds
        self._external_client = http_client

    def is_configured(self) -> bool:
        return bool(self.api_key)

    def _headers(self) -> dict[str, str]:
        if not self.api_key:
            raise SandcoveryNotConfiguredError("SANDCOVERY_API_KEY is not configured.")
        return {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }

    def _client(self) -> httpx.Client:
        if self._external_client is not None:
            return self._external_client
        return httpx.Client(timeout=self.timeout_seconds)

    def create_sandbox(self, slug: str = DEFAULT_SANDCOVERY_SLUG, ttl_seconds: int = 300) -> str:
        payload = {"slug": slug, "ttl_seconds": ttl_seconds}
        close_after = self._external_client is None
        client = self._client()
        try:
            res = client.post(f"{self.base_url}/sandboxes", json=payload, headers=self._headers())
            res.raise_for_status()
            data = res.json()
            sandbox_id = data.get("id") or data.get("sandbox_id")
            if not sandbox_id:
                raise SandcoveryError(f"Sandcovery create_sandbox returned no id: {data}")
            return str(sandbox_id)
        except httpx.HTTPError as exc:
            raise SandcoveryError(f"Sandcovery create_sandbox failed: {exc}") from exc
        finally:
            if close_after:
                client.close()

    def exec_command(self, sandbox_id: str, command: str) -> SandboxExecResult:
        payload = {"command": command}
        close_after = self._external_client is None
        client = self._client()
        try:
            res = client.post(
                f"{self.base_url}/sandboxes/{sandbox_id}/exec",
                json=payload,
                headers=self._headers(),
            )
            res.raise_for_status()
            data = res.json()
            return SandboxExecResult(
                exit_code=int(data.get("exit_code", 0)),
                stdout=str(data.get("stdout", "")),
                stderr=str(data.get("stderr", "")),
            )
        except httpx.HTTPError as exc:
            raise SandcoveryError(f"Sandcovery exec_command failed: {exc}") from exc
        finally:
            if close_after:
                client.close()

    def destroy_sandbox(self, sandbox_id: str) -> None:
        close_after = self._external_client is None
        client = self._client()
        try:
            res = client.delete(f"{self.base_url}/sandboxes/{sandbox_id}", headers=self._headers())
            res.raise_for_status()
        except httpx.HTTPError as exc:
            raise SandcoveryError(f"Sandcovery destroy_sandbox failed: {exc}") from exc
        finally:
            if close_after:
                client.close()


def run_in_isolated_tempdir(
    source_dir: Path,
    apply_patch_fn: Callable[[Path], bool],
    test_command: Optional[list[str]] = None,
) -> tuple[IsolatedRunResult, Optional[Path]]:
    """Execute patch + tests inside a temporary isolated copy of source_dir.

    Note: Caller is responsible for cleaning up or using the returned temp_dir
    if post-patch scanning is needed before cleanup.
    """
    logs: list[str] = []
    temp_root = Path(tempfile.mkdtemp(prefix="vibesecure_isolated_"))
    work_dir = temp_root / "repo"
    shutil.copytree(
        source_dir,
        work_dir,
        ignore=shutil.ignore_patterns(".git", ".venv", "node_modules", ".next", "__pycache__"),
    )
    logs.append(f"[ISOLATED] Copied workspace to temporary directory {work_dir}")

    patch_applied = apply_patch_fn(work_dir)
    if not patch_applied:
        return (
            IsolatedRunResult(
                execution_backend="local_isolated_tempdir",
                sandbox_id=None,
                patch_applied=False,
                tests_passed=None,
                test_output="",
                logs=logs + ["[ISOLATED] Patch application returned False."],
                error="Failed to apply proposed patch in isolated workspace.",
            ),
            temp_root,
        )
    logs.append("[ISOLATED] Applied approved patch in isolated workspace.")

    tests_passed: Optional[bool] = None
    test_output = ""
    if test_command:
        proc = subprocess.run(
            test_command,
            cwd=str(work_dir),
            capture_output=True,
            text=True,
            timeout=60,
        )
        tests_passed = proc.returncode == 0
        test_output = (proc.stdout + "\n" + proc.stderr).strip()
        logs.append(f"[ISOLATED] Test command exited with code {proc.returncode}")

    return (
        IsolatedRunResult(
            execution_backend="local_isolated_tempdir",
            sandbox_id=None,
            patch_applied=True,
            tests_passed=tests_passed,
            test_output=test_output,
            logs=logs,
        ),
        temp_root,
    )
