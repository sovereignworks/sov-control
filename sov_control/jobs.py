"""Bounded asynchronous job runner (max 1 active job per program) with restart reconciliation."""
from __future__ import annotations

import json
import os
import secrets
import subprocess
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .models import (
    PHASE_CHUNGUS,
    VALID_CHUNGUS_SEQUENCES,
    RailViolation,
    append_audit_jsonl,
    atomic_write_json,
    file_lock,
    now_utc,
    validate_identifier,
    validate_program_code,
)
from .state_machine import ControlPlane

StageRunner = Callable[[str, dict[str, Any]], dict[str, Any]]


def _default_plan_runner(stage: str, params: dict[str, Any]) -> dict[str, Any]:
    if stage == "blueprint":
        py_bin = "/opt/sovworks/workflow-venv/bin/python"
        cmd = [
            py_bin, "-m", "sov_workflow.blueprint",
            "--program", params["program"], "--repo", params["repo_slug"],
            "--agent-token-file", params["agent_token_file"], "--agile-token-file", params["agile_token_file"],
            "--blueprint-json-out", params["blueprint_json_out"],
            "--html-out", params["html_out"],
            "--select-family", str(params.get("select_family") or "google"),
            "--select-model", str(params.get("select_model") or "gemini-4-neon-high"),
        ]
        if params.get("human_feedback"):
            cmd.extend(["--human-feedback", str(params["human_feedback"])])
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
    except (subprocess.TimeoutExpired, OSError) as exc:
        return {"ok": False, "stage": stage, "error": f"subprocess_error:{exc}"}
    out = proc.stdout.strip()
    if proc.returncode != 0:
        try:
            parsed_err = json.loads(out)
            if isinstance(parsed_err, dict):
                return {"ok": False, "stage": stage, **parsed_err}
        except ValueError:
            pass
        return {"ok": False, "stage": stage, "error": f"exit_{proc.returncode}"}
    try:
        parsed = json.loads(out)
        return parsed if isinstance(parsed, dict) else {"ok": True, "stage": stage}
    except ValueError:
        return {"ok": True, "stage": stage}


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

    def _reconcile_stale_jobs(self) -> None:
        if not self.jobs_dir.is_dir():
            return
        for p in self.jobs_dir.glob("job_*.json"):
            try:
                with file_lock(p):
                    rec = json.loads(p.read_text(encoding="utf-8"))
                    if isinstance(rec, dict) and rec.get("status") == "running":
                        rec["status"] = "interrupted_by_restart"
                        rec["finished_at"] = now_utc()
                        rec["error"] = "process_restarted_while_running"
                        atomic_write_json(p, rec, mode=0o600)
            except (OSError, ValueError):
                continue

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
            existing = self._active_by_program.get(program)
            if existing:
                raise RailViolation("job_already_running", f"Program {program} already has active job {existing}.")
            job_id = f"job_{secrets.token_hex(8)}"
            rec = {
                "job_id": job_id, "program": program, "kind": kind, "status": "running",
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
                rec["status"] = status
                rec["finished_at"] = now_utc()
                rec["results"] = results
                rec["error"] = error[:400]
                atomic_write_json(p, rec, mode=0o600)
        finally:
            self._release_slot(program, job_id)

    def _launch(self, program: str, job_id: str, fn: Callable[[], None]) -> None:
        try:
            threading.Thread(target=fn, daemon=True).start()
        except BaseException:
            self._release_slot(program, job_id)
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
                bp_html_name = f"{code.lower()}-blueprint.html"
                bp_json_path = str(self.control.contracts.oracles_dir.parent / "blueprints" / f"{code.lower()}-blueprint.json")
                bp_html_path = str(self.control.gallery.bundles_dir / bp_html_name)
                for st in seq:
                    stage_params: dict[str, Any] = {
                        "program": code, "repo_slug": prog["repo_slug"],
                        "agent_token_file": self.agent_token_file, "agile_token_file": self.agile_token_file,
                    }
                    if st == "blueprint":
                        stage_params["blueprint_json_out"] = bp_json_path
                        stage_params["html_out"] = bp_html_path
                    res = self.stage_runner(st, stage_params)
                    results.append(res)
                    if not res.get("ok"):
                        self._finish_job(code, job_id, status="failed", results=results, error=f"stage_{st}_failed")
                        return
                    if st == "blueprint":
                        self.control.record_blueprint(program=code, blueprint_html=bp_html_name, version=int(res.get("version") or 1))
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
        except BaseException:
            self._release_slot(code, job_id)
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
        except BaseException:
            self._release_slot(code, job_id)
            raise
        self._launch(code, job_id, _worker)
        return {"ok": True, "job_id": job_id, "program": code, "kind": "sprint_review", "status": "running", "sprint_id": sid}

    def start_blueprint(
        self,
        *,
        program: str,
        human_feedback: str = "",
        select_family: str = "google",
        select_model: str = "gemini-4-neon-high",
    ) -> dict[str, Any]:
        code = validate_program_code(program)
        prog = self.control.assert_ready_for_blueprint(program=code)
        bp_html_name = f"{code.lower()}-blueprint.html"
        bp_json_path = str(self.control.contracts.oracles_dir.parent / "blueprints" / f"{code.lower()}-blueprint.json")
        bp_html_path = str(self.control.gallery.bundles_dir / bp_html_name)
        if self.workflow_backend is not None:
            job_id = str(
                self.workflow_backend.enqueue_blueprint(
                    program=code,
                    repo_slug=str(prog["repo_slug"]),
                    blueprint_json_out=bp_json_path,
                    html_out=bp_html_path,
                    blueprint_html_name=bp_html_name,
                    human_feedback=human_feedback,
                    select_family=select_family,
                    select_model=select_model,
                )
            )
            return {
                "ok": True, "job_id": job_id, "program": code, "kind": "blueprint", "status": "running",
                "select_family": select_family, "select_model": select_model, "backend": "dbos",
            }
        rec = self._reserve_slot(code, "blueprint", {"select_family": select_family, "select_model": select_model})
        job_id = str(rec["job_id"])

        def _worker() -> None:
            results: list[dict[str, Any]] = []
            try:
                res = self.stage_runner("blueprint", {
                    "program": code, "repo_slug": prog["repo_slug"],
                    "agent_token_file": self.agent_token_file, "agile_token_file": self.agile_token_file,
                    "blueprint_json_out": bp_json_path, "html_out": bp_html_path,
                    "human_feedback": human_feedback, "select_family": select_family, "select_model": select_model,
                })
                results.append(res)
                if not res.get("ok"):
                    self._finish_job(code, job_id, status="failed", results=results, error=str(res.get("error") or "blueprint_failed"))
                    return
                self.control.record_blueprint(program=code, blueprint_html=bp_html_name, version=int(res.get("version") or 1))
                self._finish_job(code, job_id, status="succeeded", results=results)
            except Exception as exc:  # noqa: BLE001
                self._finish_job(code, job_id, status="failed", results=results, error=str(exc))

        try:
            append_audit_jsonl(self.control.audit_path, {"event": "start_blueprint", "program": code, "job_id": job_id, "select_model": select_model})
        except BaseException:
            self._release_slot(code, job_id)
            raise
        self._launch(code, job_id, _worker)
        return {"ok": True, "job_id": job_id, "program": code, "kind": "blueprint", "status": "running", "select_family": select_family, "select_model": select_model}
