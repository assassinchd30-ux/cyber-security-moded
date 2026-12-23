"""Deterministic patch verification harness for Band 2 and GRPO rewards.

PROTOTYPE / LAB — enforces:
1. Pre-patch reproduction test FAILS (proving the issue reproduces).
2. Candidate patch applies safely inside an isolated temp copy (no traversal).
3. Post-patch reproduction test PASSES.
4. Regression test suite PASSES.

Supports optional gVisor (`runsc`) execution wrapper; for GRPO reward
verification (`for_grpo_reward=True`) or `require_gvisor=True`, execution fails
closed with `SandboxUnavailableError` when `runsc` is unavailable.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from gateway.rev_c_controls import AnalystQueue, QuarantineQueue


class SandboxUnavailableError(RuntimeError):
    """Raised when gVisor/runsc is required but unavailable on the host."""


@dataclass(frozen=True)
class SandboxConfig:
    """Configuration controlling isolated command execution and gVisor wrapping."""

    use_gvisor: bool = False
    require_gvisor: bool = False
    for_grpo_reward: bool = False
    runsc_bin: str = "runsc"
    docker_bin: str = "docker"
    gvisor_image: str = "python:3.12-slim"
    timeout_seconds: int = 30


def is_gvisor_available(
    runsc_bin: str = "runsc",
    docker_bin: str = "docker",
) -> bool:
    """Return True if both `runsc` and `docker` are discoverable on PATH."""
    return bool(shutil.which(runsc_bin) and shutil.which(docker_bin))


def build_gvisor_argv(
    workspace_dir: Path,
    command: Sequence[str],
    *,
    docker_bin: str = "docker",
    image: str = "python:3.12-slim",
) -> list[str]:
    """Build a shell-free Docker + gVisor (`--runtime=runsc`) command argv."""
    resolved = str(workspace_dir.resolve())
    return [
        docker_bin,
        "run",
        "--rm",
        "--runtime=runsc",
        "--network=none",
        "--read-only",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid",
        "--mount",
        f"type=bind,src={resolved},dst=/workspace",
        "--workdir",
        "/workspace",
        image,
        *[str(arg) for arg in command],
    ]


def _validate_candidate_paths(
    workspace_dir: Path,
    candidate_files: Mapping[str, str],
) -> list[tuple[Path, str]]:
    root = workspace_dir.resolve()
    resolved_pairs: list[tuple[Path, str]] = []
    for rel_path, content in candidate_files.items():
        if not isinstance(rel_path, str) or not rel_path.strip():
            raise ValueError(f"Invalid candidate path: {rel_path!r}")
        if not isinstance(content, str):
            raise TypeError(
                f"Expected str content for {rel_path!r}, got {type(content).__name__}"
            )
        candidate = Path(rel_path)
        if candidate.is_absolute() or "\\" in rel_path:
            raise ValueError(f"Disallowed absolute or backslash path: {rel_path!r}")
        if any(part == ".." for part in candidate.parts):
            raise ValueError(f"Path traversal blocked in candidate patch: {rel_path!r}")
        target = (root / candidate).resolve()
        if not target.is_relative_to(root):
            raise ValueError(f"Candidate path escaped workspace: {rel_path!r}")
        resolved_pairs.append((target, content))
    return resolved_pairs


def _run_stage_cmd(
    command: Sequence[str],
    workspace_dir: Path,
    cfg: SandboxConfig,
    *,
    use_gvisor: bool,
) -> dict[str, Any]:
    if not command:
        raise ValueError("Verification command must not be empty")
    argv = (
        build_gvisor_argv(
            workspace_dir,
            command,
            docker_bin=cfg.docker_bin,
            image=cfg.gvisor_image,
        )
        if use_gvisor
        else [str(arg) for arg in command]
    )
    minimal_env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONNOUSERSITE": "1",
    }
    try:
        proc = subprocess.run(
            argv,
            cwd=str(workspace_dir),
            env=minimal_env,
            capture_output=True,
            text=True,
            timeout=cfg.timeout_seconds,
            shell=False,
            check=False,
        )
        return {
            "returncode": proc.returncode,
            "timed_out": False,
            "stdout_tail": proc.stdout[-500:],
            "stderr_tail": proc.stderr[-500:],
        }
    except subprocess.TimeoutExpired:
        return {
            "returncode": -1,
            "timed_out": True,
            "stdout_tail": "",
            "stderr_tail": f"timed out after {cfg.timeout_seconds}s",
        }


def _emit_rejection(
    *,
    proposal_id: str,
    failure_stage: str,
    failure_reason: str,
    sandbox_mode: str,
    stage_results: dict[str, Any],
    analyst_queue: AnalystQueue | None,
    quarantine_queue: QuarantineQueue | None,
) -> dict[str, Any]:
    rejection_record: dict[str, Any] = {
        "rejected_by": "verifier",
        "proposal_type": "patch",
        "reason": failure_reason,
        "proposal": {
            "proposal_id": proposal_id,
            "failure_stage": failure_stage,
            "sandbox_mode": sandbox_mode,
            "stage_results": stage_results,
        },
    }
    if analyst_queue is not None:
        analyst_queue.enqueue_rejected_proposal(
            rejection_record["proposal"],
            rejected_by="verifier",
            reason=failure_reason,
            proposal_type="patch",
        )
    if quarantine_queue is not None:
        quarantine_queue.enqueue(
            {
                "proposal_id": proposal_id,
                "failure_stage": failure_stage,
                "sandbox_mode": sandbox_mode,
                "sanitized": True,
                "redacted": True,
            },
            category="failed_run",
            reason=failure_reason,
        )
    return rejection_record


def verify_patch(
    *,
    source_dir: Path,
    repro_cmd: Sequence[str],
    regression_cmd: Sequence[str],
    candidate_files: Mapping[str, str],
    proposal_id: str = "patch-candidate",
    sandbox_config: SandboxConfig | None = None,
    analyst_queue: AnalystQueue | None = None,
    quarantine_queue: QuarantineQueue | None = None,
) -> dict[str, Any]:
    """Verify a candidate patch (pre-fail, post-pass, regression pass)."""
    cfg = sandbox_config if sandbox_config is not None else SandboxConfig()
    gvisor_ready = is_gvisor_available(cfg.runsc_bin, cfg.docker_bin)
    must_use_gvisor = cfg.for_grpo_reward or cfg.require_gvisor
    if must_use_gvisor and not gvisor_ready:
        raise SandboxUnavailableError(
            "gVisor (runsc + docker) is required for GRPO reward/isolated "
            "verification but is not available on this host."
        )
    use_gvisor = must_use_gvisor or (cfg.use_gvisor and gvisor_ready)
    sandbox_mode = "gvisor_runsc" if use_gvisor else "local_tempdir_lab"

    if not source_dir.is_dir():
        raise FileNotFoundError(f"source_dir not found: {source_dir}")

    stage_results: dict[str, Any] = {}
    with tempfile.TemporaryDirectory(prefix="sandbox_verify_") as tmp:
        workspace = Path(tmp) / "workspace"
        shutil.copytree(source_dir, workspace)
        target_pairs = _validate_candidate_paths(workspace, candidate_files)

        pre_res = _run_stage_cmd(repro_cmd, workspace, cfg, use_gvisor=use_gvisor)
        stage_results["pre_patch_repro"] = pre_res
        if pre_res["timed_out"] or pre_res["returncode"] == 0:
            stage = "pre_patch_repro_unexpected_pass"
            reason = (
                "Pre-patch repro test timed out"
                if pre_res["timed_out"]
                else "Pre-patch repro test unexpectedly passed before patch"
            )
            rej = _emit_rejection(
                proposal_id=proposal_id,
                failure_stage=stage,
                failure_reason=reason,
                sandbox_mode=sandbox_mode,
                stage_results=stage_results,
                analyst_queue=analyst_queue,
                quarantine_queue=quarantine_queue,
            )
            return {
                "schema": "sandbox_verify_v1",
                "proposal_id": proposal_id,
                "passed": False,
                "sandbox_mode": sandbox_mode,
                "failure_stage": stage,
                "failure_reason": reason,
                "stage_results": stage_results,
                "rejection_record": rej,
            }

        for target, content in target_pairs:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")

        post_res = _run_stage_cmd(repro_cmd, workspace, cfg, use_gvisor=use_gvisor)
        stage_results["post_patch_repro"] = post_res
        if post_res["timed_out"] or post_res["returncode"] != 0:
            stage = "post_patch_repro_failed"
            reason = (
                "Post-patch repro test timed out"
                if post_res["timed_out"]
                else f"Post-patch repro test failed (rc={post_res['returncode']})"
            )
            rej = _emit_rejection(
                proposal_id=proposal_id,
                failure_stage=stage,
                failure_reason=reason,
                sandbox_mode=sandbox_mode,
                stage_results=stage_results,
                analyst_queue=analyst_queue,
                quarantine_queue=quarantine_queue,
            )
            return {
                "schema": "sandbox_verify_v1",
                "proposal_id": proposal_id,
                "passed": False,
                "sandbox_mode": sandbox_mode,
                "failure_stage": stage,
                "failure_reason": reason,
                "stage_results": stage_results,
                "rejection_record": rej,
            }

        reg_res = _run_stage_cmd(regression_cmd, workspace, cfg, use_gvisor=use_gvisor)
        stage_results["regression_suite"] = reg_res
        if reg_res["timed_out"] or reg_res["returncode"] != 0:
            stage = "regression_suite_failed"
            reason = (
                "Regression suite timed out"
                if reg_res["timed_out"]
                else f"Regression suite failed (rc={reg_res['returncode']})"
            )
            rej = _emit_rejection(
                proposal_id=proposal_id,
                failure_stage=stage,
                failure_reason=reason,
                sandbox_mode=sandbox_mode,
                stage_results=stage_results,
                analyst_queue=analyst_queue,
                quarantine_queue=quarantine_queue,
            )
            return {
                "schema": "sandbox_verify_v1",
                "proposal_id": proposal_id,
                "passed": False,
                "sandbox_mode": sandbox_mode,
                "failure_stage": stage,
                "failure_reason": reason,
                "stage_results": stage_results,
                "rejection_record": rej,
            }

    return {
        "schema": "sandbox_verify_v1",
        "proposal_id": proposal_id,
        "passed": True,
        "sandbox_mode": sandbox_mode,
        "failure_stage": None,
        "failure_reason": None,
        "stage_results": stage_results,
        "rejection_record": None,
    }
