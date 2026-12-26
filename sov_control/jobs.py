"""Bounded asynchronous job runner (max 1 active job per program) with restart reconciliation."""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import subprocess
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .models import (
    DEFAULT_BLUEPRINT_FAMILY,
    DEFAULT_BLUEPRINT_MODEL,
    PHASE_CHUNGUS,
    VALID_CHUNGUS_SEQUENCES,
    RailViolation,
    append_audit_jsonl,
    atomic_write_json,
    file_lock,
    now_utc,
    owner_alive,
    proc_start_ticks,
    require_positive_int,
    sanitize_untrusted_text,
    validate_blueprint_family,
    validate_blueprint_feedback,
    validate_blueprint_model,
    validate_identifier,
    validate_program_code,
)
from .state_machine import ControlPlane

StageRunner = Callable[[str, dict[str, Any]], dict[str, Any]]
_SAFE_ERR_KEYS = ("call_id", "lane_key", "screens_count", "coverage_pct")


def _extract_safe_failure(stage: str, returncode: int, raw_stdout: str) -> dict[str, Any]:
    """Build an authoritative failure payload from child exit code + stdout without trusting child ok/stage."""
    out = raw_stdout.strip()
    if not out:
        return {"error": f"exit_{returncode}", "ok": False, "stage": stage, "exit_code": returncode}
    try:
        parsed = json.loads(out)
    except ValueError:
        return {
            "error": f"exit_{returncode}_unparseable_stdout",
            "detail": sanitize_untrusted_text(out, max_len=240),
            "ok": False,
            "stage": stage,
            "exit_code": returncode,
        }
    if not isinstance(parsed, dict):
        return {
            "error": f"exit_{returncode}_non_object_stdout",
            "ok": False,
            "stage": stage,
            "exit_code": returncode,
        }
    err_msg = sanitize_untrusted_text(str(parsed.get("error") or f"exit_{returncode}"), max_len=300)
    result: dict[str, Any] = {"error": err_msg}
    for key in _SAFE_ERR_KEYS:
        if key in parsed and isinstance(parsed[key], (str, int, float)):
            val = parsed[key]
            result[key] = sanitize_untrusted_text(val, max_len=160) if isinstance(val, str) else val
    val_errs = parsed.get("validation_errors")
    if isinstance(val_errs, list):
        result["validation_errors"] = [sanitize_untrusted_text(str(e), max_len=200) for e in val_errs[:10]]
    # Authoritative keys LAST so child stdout can never spoof success or stage identity
    result["ok"] = False
    result["stage"] = stage
    result["exit_code"] = returncode
    return result


def _default_plan_runner(stage: str, params: dict[str, Any]) -> dict[str, Any]:
    if stage == "blueprint":
        py_bin = os.environ.get("SOV_WORKFLOW_PYTHON", "/opt/sovworks/workflow-venv/bin/python")
        cmd = [
            py_bin, "-m", "sov_workflow.blueprint",
            f"--program={params['program']}",
            f"--repo={params['repo_slug']}",
            f"--agent-token-file={params['agent_token_file']}",
            f"--agile-token-file={params['agile_token_file']}",
            f"--blueprint-json-out={params['blueprint_json_out']}",
            f"--html-out={params['html_out']}",
            f"--select-family={params['select_family']}",
            f"--select-model={params['select_model']}",
        ]
        if params.get("prior_blueprint_json"):
            cmd.append(f"--prior-blueprint-json={params['prior_blueprint_json']}")
        if params.get("target_version") is not None:
            cmd.append(f"--target-version={int(params['target_version'])}")
        if params.get("human_feedback"):
            cmd.append(f"--human-feedback={params['human_feedback']}")
        env = dict(os.environ)
    else:
        cmd = [
            "/usr/bin/python3", "-m", "sov_qa.plan", stage,
            "--program", params["program"], "--repo", params["repo_slug"],
            "--agent-token-file", params["agent_token_file"], "--agile-token-file", params["agile_token_file"],
        ]
        if params.get("sprint_id"):
            cmd.extend(["--sprint-id", params["sprint_id"]])
        if params.get("oracle_contract_path"):
            cmd.extend(["--oracle-contract", params["oracle_contract_path"]])
        if params.get("human_feedback"):
            cmd.extend(["--human-feedback", params["human_feedback"]])
        env = {**os.environ, "PYTHONPATH": "/opt/sovworks/sov-qa/current"}
    try:
        proc = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=1200, check=False)
    except FileNotFoundError as exc:
        err_code = f"workflow_python_missing:{exc.filename or cmd[0]}" if stage == "blueprint" else f"subprocess_missing:{exc}"
        return {"ok": False, "stage": stage, "error": sanitize_untrusted_text(err_code, max_len=240)}
    except (subprocess.TimeoutExpired, OSError) as exc:
        return {"ok": False, "stage": stage, "error": sanitize_untrusted_text(f"subprocess_error:{exc}", max_len=240)}
    if proc.returncode != 0:
        return _extract_safe_failure(stage, proc.returncode, proc.stdout)
    out = proc.stdout.strip()
    try:
        parsed = json.loads(out)
    except ValueError:
        if stage == "blueprint":
            return {"ok": False, "stage": stage, "error": "blueprint_unparseable_stdout"}
        return {"ok": True, "stage": stage}
    if not isinstance(parsed, dict):
        if stage == "blueprint":
            return {"ok": False, "stage": stage, "error": "blueprint_non_object_stdout"}
        return {"ok": True, "stage": stage}
    return parsed


class JobManager:
    """Persisted background job runner enforcing max 1 concurrent job per program."""

    def __init__(
        self,
        *,
        state_dir: Path,
        control: ControlPlane,
        agent_token_file: str = "/etc/sovworks/agent_token_author",
        agile_token_file: str = "/etc/sovworks/agile_token_author",
        stage_runner: StageRunner | None = None,
        workflow_backend: Any = None,
    ) -> None:
        self.jobs_dir = state_dir.resolve() / "jobs"
        self.control = control
        self.agent_token_file = agent_token_file
        self.agile_token_file = agile_token_file
        self.stage_runner = stage_runner or _default_plan_runner
        self.workflow_backend = workflow_backend
        self._lock = threading.Lock()
        self._active_by_program: dict[str, str] = {}
        self._reconcile_stale_jobs()

    def _reconcile_job_file(self, p: Path) -> dict[str, Any] | None:
        try:
            with file_lock(p):
                rec = json.loads(p.read_text(encoding="utf-8"))
                if not isinstance(rec, dict):
                    return None
                if rec.get("status") == "running" and not owner_alive(rec):
                    rec.update({"status": "interrupted_by_restart", "finished_at": now_utc(), "error": "process_restarted_while_running"})
                    atomic_write_json(p, rec, mode=0o600)
                return rec
        except (OSError, ValueError):
            return None

    def _reconcile_stale_jobs(self) -> None:
        if not self.jobs_dir.is_dir():
            return
        for p in self.jobs_dir.glob("job_*.json"):
            self._reconcile_job_file(p)

    def _job_path(self, job_id: str) -> Path:
        return self.jobs_dir / f"{validate_identifier(job_id, 'job_id')}.json"

    def get_job(self, job_id: str) -> dict[str, Any]:
        p = self._job_path(job_id)
        if p.is_file():
            try:
                return json.loads(p.read_text(encoding="utf-8"))
            except ValueError as exc:
                raise RailViolation("job_corrupt", f"Job record {job_id} is malformed.") from exc
        if self.workflow_backend is not None:
            try:
                wf_job = self.workflow_backend.get_job(job_id)
            except RailViolation:
                raise
            except Exception as exc:  # noqa: BLE001
                raise RailViolation("workflow_backend_error", f"Unable to query durable workflow {job_id}: {type(exc).__name__}") from exc
            if wf_job is not None:
                return wf_job
        raise RailViolation("job_not_found", f"Job {job_id} not found.")

    def _reserve_slot(self, program: str, kind: str, meta: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            if existing := self._active_by_program.get(program):
                raise RailViolation("job_already_running", f"Program {program} already has active job {existing}.")
            self.jobs_dir.mkdir(parents=True, exist_ok=True)
            with file_lock(self.jobs_dir / f".slot_{program}"):
                for p in self.jobs_dir.glob("job_*.json"):
                    disk_rec = self._reconcile_job_file(p)
                    if disk_rec and disk_rec.get("program") == program and disk_rec.get("status") == "running":
                        raise RailViolation("job_already_running", f"Program {program} already has active job {disk_rec.get('job_id')}.")
                job_id = f"job_{secrets.token_hex(8)}"
                rec = {
                    "job_id": job_id, "program": program, "kind": kind, "status": "running",
                    "owner_pid": os.getpid(), "owner_start_ticks": proc_start_ticks(os.getpid()),
                    "started_at": now_utc(), "finished_at": None, "meta": meta, "results": [], "error": "",
                }
                atomic_write_json(self._job_path(job_id), rec, mode=0o600)
                self._active_by_program[program] = job_id
                return rec

    def _release_slot(self, program: str, job_id: str) -> None:
        with self._lock:
            if self._active_by_program.get(program) == job_id:
                self._active_by_program.pop(program, None)

    def _finish_job(self, program: str, job_id: str, *, status: str, results: list[dict[str, Any]], error: str = "") -> None:
        try:
            p = self._job_path(job_id)
            with file_lock(p):
                rec = json.loads(p.read_text(encoding="utf-8"))
                rec.update({"status": status, "finished_at": now_utc(), "results": results, "error": error[:400]})
                atomic_write_json(p, rec, mode=0o600)
        finally:
            self._release_slot(program, job_id)

    def _abort_launch(self, program: str, job_id: str, error: str) -> None:
        try:
            self._finish_job(program, job_id, status="failed", results=[], error=error)
        except Exception:  # noqa: BLE001 - preserve the original launch failure while freeing the slot
            self._release_slot(program, job_id)

    def _launch(self, program: str, job_id: str, fn: Callable[[], None]) -> None:
        try:
            threading.Thread(target=fn, daemon=True).start()
        except BaseException as exc:
            self._abort_launch(program, job_id, f"launch_failed:{type(exc).__name__}")
            raise

    def start_chungus(self, *, program: str, stages: list[str] | None = None) -> dict[str, Any]:
        code = validate_program_code(program)
        prog = self.control.get_program_state(code)
        if not prog["registered"] or prog["phase"] != PHASE_CHUNGUS:
            raise RailViolation("invalid_phase_transition", f"run_chungus requires phase {PHASE_CHUNGUS} (currently {prog['phase']}).", current_phase=str(prog["phase"]), allowed_next_actions=tuple(prog["allowed_next_actions"]))
        seq = tuple(stages) if stages is not None else ("backlog", "breakdown", "audit")
        if seq not in VALID_CHUNGUS_SEQUENCES:
            raise RailViolation("invalid_chungus_stages", f"stages must be one of {[list(s) for s in VALID_CHUNGUS_SEQUENCES]} (always ending with audit).")
        if self.workflow_backend is not None:
            job_id = str(self.workflow_backend.enqueue_chungus(program=code, repo_slug=str(prog["repo_slug"]), stages=list(seq)))
            return {"ok": True, "job_id": job_id, "program": code, "kind": "chungus", "status": "running", "stages": list(seq), "backend": "dbos"}
        rec = self._reserve_slot(code, "chungus", {"stages": list(seq)})
        job_id = str(rec["job_id"])

        def _worker() -> None:
            results: list[dict[str, Any]] = []
            try:
                for st in seq:
                    stage_params: dict[str, Any] = {
                        "program": code, "repo_slug": prog["repo_slug"],
                        "agent_token_file": self.agent_token_file, "agile_token_file": self.agile_token_file,
                    }
                    bp_target: dict[str, Any] | None = None
                    if st == "blueprint":
                        bp_target = self.control.prepare_blueprint_target(program=code, job_id=job_id)
                        stage_params.update({
                            "blueprint_json_out": bp_target["staged_json"],
                            "html_out": bp_target["staged_html"],
                            "prior_blueprint_json": bp_target["prior_json"],
                            "target_version": bp_target["target_version"],
                            "select_family": DEFAULT_BLUEPRINT_FAMILY,
                            "select_model": DEFAULT_BLUEPRINT_MODEL,
                        })
                    res = self.stage_runner(st, stage_params)
                    results.append(res)
                    if not res.get("ok"):
                        self._finish_job(code, job_id, status="failed", results=results, error=f"stage_{st}_failed")
                        return
                    if st == "blueprint":
                        assert bp_target is not None
                        ver = require_positive_int(res.get("version"), "blueprint_version")
                        self.control.record_blueprint(
                            program=code,
                            job_id=job_id,
                            staged_html=bp_target["staged_html"],
                            staged_json=bp_target["staged_json"],
                            version=ver,
                            expected_version=int(bp_target["target_version"]),
                        )
                sprints = self.control.agile.rpc("list_sprints", program_code=code) or []
                planned = sorted(
                    (s for s in sprints if isinstance(s, dict) and str(s.get("status") or "").lower() == "planned"),
                    key=lambda s: str(s.get("created_at") or s.get("id") or ""),
                )
                if not planned:
                    self._finish_job(code, job_id, status="failed", results=results, error="no_planned_sprint_after_audit")
                    return
                self.control.complete_chungus(program=code, sprint_id=str(planned[0]["id"]))
                self._finish_job(code, job_id, status="succeeded", results=results)
            except Exception as exc:  # noqa: BLE001
                self._finish_job(code, job_id, status="failed", results=results, error=str(exc))

        try:
            append_audit_jsonl(self.control.audit_path, {"event": "start_chungus", "program": code, "job_id": job_id, "stages": list(seq)})
        except BaseException as exc:
            self._abort_launch(code, job_id, f"audit_failed:{type(exc).__name__}")
            raise
        self._launch(code, job_id, _worker)
        return {"ok": True, "job_id": job_id, "program": code, "kind": "chungus", "status": "running", "stages": list(seq)}

    def start_sprint_review(self, *, program: str, human_feedback: str, reeval_specs: bool = True) -> dict[str, Any]:
        code = validate_program_code(program)
        prog = self.control.assert_ready_for_sprint_review(program=code, human_feedback=human_feedback)
        sid = str(prog.get("current_sprint_id") or "")
        if self.workflow_backend is not None:
            job_id = str(
                self.workflow_backend.enqueue_sprint_review(
                    program=code,
                    repo_slug=str(prog["repo_slug"]),
                    sprint_id=sid,
                    oracle_contract_path=str(prog.get("oracle_contract_path") or ""),
                    human_feedback=human_feedback,
                    reeval_specs=bool(reeval_specs),
                )
            )
            return {"ok": True, "job_id": job_id, "program": code, "kind": "sprint_review", "status": "running", "sprint_id": sid, "backend": "dbos"}
        rec = self._reserve_slot(code, "sprint_review", {"sprint_id": sid, "reeval_specs": bool(reeval_specs)})
        job_id = str(rec["job_id"])

        def _worker() -> None:
            results: list[dict[str, Any]] = []
            try:
                fb = human_feedback.strip()
                if reeval_specs:
                    fb = "[Re-evaluate specs/architecture.md, specs/statechart.md, and backlog stories against live learnings]\n" + fb
                res = self.stage_runner("sprint-review", {
                    "program": code, "repo_slug": prog["repo_slug"], "sprint_id": sid,
                    "oracle_contract_path": prog.get("oracle_contract_path") or "",
                    "human_feedback": fb, "agent_token_file": self.agent_token_file, "agile_token_file": self.agile_token_file,
                })
                results.append(res)
                if not res.get("ok"):
                    self._finish_job(code, job_id, status="failed", results=results, error="sprint_review_failed")
                    return
                sprints = self.control.agile.rpc("list_sprints", program_code=code) or []
                planned = sorted(
                    (s for s in sprints if isinstance(s, dict) and str(s.get("status") or "").lower() == "planned" and str(s.get("id")) != sid),
                    key=lambda s: str(s.get("created_at") or s.get("id") or ""),
                )
                next_sid = str(planned[0]["id"]) if planned else ""
                self.control.complete_sprint_review(program=code, expected_sprint_id=sid, next_sprint_id=next_sid)
                self._finish_job(code, job_id, status="succeeded", results=results)
            except Exception as exc:  # noqa: BLE001
                self._finish_job(code, job_id, status="failed", results=results, error=str(exc))

        try:
            append_audit_jsonl(self.control.audit_path, {"event": "start_sprint_review", "program": code, "job_id": job_id, "sprint_id": sid})
        except BaseException as exc:
            self._abort_launch(code, job_id, f"audit_failed:{type(exc).__name__}")
            raise
        self._launch(code, job_id, _worker)
        return {"ok": True, "job_id": job_id, "program": code, "kind": "sprint_review", "status": "running", "sprint_id": sid}

    def start_blueprint(
        self,
        *,
        program: str,
        human_feedback: str = "",
        select_family: str = DEFAULT_BLUEPRINT_FAMILY,
        select_model: str = DEFAULT_BLUEPRINT_MODEL,
    ) -> dict[str, Any]:
        code = validate_program_code(program)
        family = validate_blueprint_family(select_family)
        model = validate_blueprint_model(select_model)
        feedback = validate_blueprint_feedback(human_feedback)
        fb_sha = hashlib.sha256(feedback.encode("utf-8")).hexdigest()[:16] if feedback else ""
        prog = self.control.assert_ready_for_blueprint(program=code)
        if self.workflow_backend is not None:
            job_id = str(
                self.workflow_backend.enqueue_blueprint(
                    program=code,
                    repo_slug=str(prog["repo_slug"]),
                    human_feedback=feedback,
                    select_family=family,
                    select_model=model,
                    human_feedback_sha256=fb_sha,
                )
            )
            return {
                "ok": True, "job_id": job_id, "program": code, "kind": "blueprint", "status": "running",
                "select_family": family, "select_model": model, "backend": "dbos",
            }
        rec = self._reserve_slot(code, "blueprint", {"select_family": family, "select_model": model})
        job_id = str(rec["job_id"])

        def _worker() -> None:
            results: list[dict[str, Any]] = []
            try:
                bp_target = self.control.prepare_blueprint_target(program=code, job_id=job_id)
                res = self.stage_runner("blueprint", {
                    "program": code, "repo_slug": prog["repo_slug"],
                    "agent_token_file": self.agent_token_file, "agile_token_file": self.agile_token_file,
                    "blueprint_json_out": bp_target["staged_json"], "html_out": bp_target["staged_html"],
                    "prior_blueprint_json": bp_target["prior_json"], "target_version": bp_target["target_version"],
                    "human_feedback": feedback, "select_family": family, "select_model": model,
                })
                results.append(res)
                if not res.get("ok"):
                    self._finish_job(code, job_id, status="failed", results=results, error=str(res.get("error") or "blueprint_failed"))
                    return
                ver = require_positive_int(res.get("version"), "blueprint_version")
                self.control.record_blueprint(
                    program=code,
                    job_id=job_id,
                    staged_html=bp_target["staged_html"],
                    staged_json=bp_target["staged_json"],
                    version=ver,
                    expected_version=int(bp_target["target_version"]),
                )
                self._finish_job(code, job_id, status="succeeded", results=results)
            except Exception as exc:  # noqa: BLE001
                self._finish_job(code, job_id, status="failed", results=results, error=sanitize_untrusted_text(str(exc), max_len=300))

        try:
            append_audit_jsonl(
                self.control.audit_path,
                {
                    "event": "start_blueprint",
                    "program": code,
                    "job_id": job_id,
                    "select_family": family,
                    "select_model": model,
                    "human_feedback_sha256": fb_sha,
                },
            )
        except BaseException as exc:
            self._abort_launch(code, job_id, f"audit_failed:{type(exc).__name__}")
            raise
        self._launch(code, job_id, _worker)
        return {"ok": True, "job_id": job_id, "program": code, "kind": "blueprint", "status": "running", "select_family": family, "select_model": model}
