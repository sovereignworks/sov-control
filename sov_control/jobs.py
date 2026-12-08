"""Bounded asynchronous job runner (max 1 active job per program) for Big Chungus & Stage 8 sprint-review."""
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
    cmd = [
        "/usr/bin/python3", "-m", "sov_qa.plan", stage,
        "--program", params["program"],
        "--repo", params["repo_slug"],
        "--agent-token-file", params["agent_token_file"],
        "--agile-token-file", params["agile_token_file"],
    ]
    if params.get("sprint_id"):
        cmd.extend(["--sprint-id", params["sprint_id"]])
    if params.get("oracle_contract_path"):
        cmd.extend(["--oracle-contract", params["oracle_contract_path"]])
    if params.get("human_feedback"):
        cmd.extend(["--human-feedback", params["human_feedback"]])
    env = {**os.environ, "PYTHONPATH": "/opt/sovworks/sov-qa/current"}
    proc = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=1200, check=False)
    out = proc.stdout.strip()
    if proc.returncode != 0:
        return {"ok": False, "stage": stage, "error": (proc.stderr or out)[-1200:]}
    try:
        return json.loads(out)
    except ValueError:
        return {"ok": True, "stage": stage, "raw": out[-1200:]}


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
    ) -> None:
        self.jobs_dir = state_dir.resolve() / "jobs"
        self.control = control
        self.agent_token_file = agent_token_file
        self.agile_token_file = agile_token_file
        self.stage_runner = stage_runner or _default_plan_runner
        self._lock = threading.Lock()
        self._active_by_program: dict[str, str] = {}

    def _job_path(self, job_id: str) -> Path:
        return self.jobs_dir / f"{validate_identifier(job_id, 'job_id')}.json"

    def get_job(self, job_id: str) -> dict[str, Any]:
        p = self._job_path(job_id)
        if not p.is_file():
            raise RailViolation("job_not_found", f"Job {job_id} not found.")
        return json.loads(p.read_text(encoding="utf-8"))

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
            atomic_write_json(self._job_path(job_id), rec)
            self._active_by_program[program] = job_id
            return rec

    def _finish_job(self, program: str, job_id: str, *, status: str, results: list[dict[str, Any]], error: str = "") -> None:
        p = self._job_path(job_id)
        with file_lock(p):
            rec = json.loads(p.read_text(encoding="utf-8"))
            rec["status"] = status
            rec["finished_at"] = now_utc()
            rec["results"] = results
            rec["error"] = error[:1200]
            atomic_write_json(p, rec)
        with self._lock:
            if self._active_by_program.get(program) == job_id:
                self._active_by_program.pop(program, None)

    def start_chungus(self, *, program: str, stages: list[str] | None = None) -> dict[str, Any]:
        code = validate_program_code(program)
        prog = self.control.get_program_state(code)
        if not prog["registered"] or prog["phase"] != PHASE_CHUNGUS:
            raise RailViolation(
                "invalid_phase_transition",
                f"run_chungus requires phase {PHASE_CHUNGUS} (currently {prog['phase']}).",
                current_phase=str(prog["phase"]),
                allowed_next_actions=tuple(prog["allowed_next_actions"]),
            )
        seq = [s for s in (stages or ["backlog", "breakdown", "audit"]) if s in ("backlog", "breakdown", "audit")]
        if not seq:
            raise RailViolation("invalid_stages", "stages must be a non-empty subset of backlog, breakdown, audit.")
        rec = self._reserve_slot(code, "chungus", {"stages": seq})
        append_audit_jsonl(self.control.audit_path, {"event": "start_chungus", "program": code, "job_id": rec["job_id"], "stages": seq})

        def _worker() -> None:
            results: list[dict[str, Any]] = []
            try:
                for st in seq:
                    res = self.stage_runner(st, {
                        "program": code, "repo_slug": prog["repo_slug"],
                        "agent_token_file": self.agent_token_file, "agile_token_file": self.agile_token_file,
                    })
                    results.append(res)
                    if not res.get("ok"):
                        self._finish_job(code, rec["job_id"], status="failed", results=results, error=f"stage_{st}_failed")
                        return
                sprints = self.control.agile.rpc("list_sprints", program_code=code) or []
                planned = [s for s in sprints if str(s.get("status") or "").lower() == "planned"]
                if not planned:
                    self._finish_job(code, rec["job_id"], status="failed", results=results, error="no_planned_sprint_after_audit")
                    return
                self.control.complete_chungus(program=code, sprint_id=str(planned[0]["id"]))
                self._finish_job(code, rec["job_id"], status="succeeded", results=results)
            except Exception as exc:  # noqa: BLE001
                self._finish_job(code, rec["job_id"], status="failed", results=results, error=str(exc))

        threading.Thread(target=_worker, daemon=True).start()
        return {"ok": True, "job_id": rec["job_id"], "program": code, "kind": "chungus", "status": "running", "stages": seq}

    def start_sprint_review(self, *, program: str, human_feedback: str, reeval_specs: bool = True) -> dict[str, Any]:
        code = validate_program_code(program)
        prog = self.control.assert_ready_for_sprint_review(program=code, human_feedback=human_feedback)
        sid = str(prog.get("current_sprint_id") or "")
        rec = self._reserve_slot(code, "sprint_review", {"sprint_id": sid, "reeval_specs": bool(reeval_specs)})
        append_audit_jsonl(self.control.audit_path, {"event": "start_sprint_review", "program": code, "job_id": rec["job_id"], "sprint_id": sid})

        def _worker() -> None:
            results: list[dict[str, Any]] = []
            try:
                fb = human_feedback.strip()
                if reeval_specs:
                    fb = "[Re-evaluate specs/architecture.md, specs/statechart.md, and backlog stories against live learnings]\n" + fb
                res = self.stage_runner("sprint-review", {
                    "program": code, "repo_slug": prog["repo_slug"], "sprint_id": sid,
                    "oracle_contract_path": prog.get("oracle_contract_path") or "",
                    "human_feedback": fb,
                    "agent_token_file": self.agent_token_file, "agile_token_file": self.agile_token_file,
                })
                results.append(res)
                if not res.get("ok"):
                    self._finish_job(code, rec["job_id"], status="failed", results=results, error="sprint_review_failed")
                    return
                sprints = self.control.agile.rpc("list_sprints", program_code=code) or []
                planned = [s for s in sprints if str(s.get("status") or "").lower() == "planned" and str(s.get("id")) != sid]
                next_sid = str(planned[0]["id"]) if planned else ""
                self.control.complete_sprint_review(program=code, next_sprint_id=next_sid)
                self._finish_job(code, rec["job_id"], status="succeeded", results=results)
            except Exception as exc:  # noqa: BLE001
                self._finish_job(code, rec["job_id"], status="failed", results=results, error=str(exc))

        threading.Thread(target=_worker, daemon=True).start()
        return {"ok": True, "job_id": rec["job_id"], "program": code, "kind": "sprint_review", "status": "running", "sprint_id": sid}
