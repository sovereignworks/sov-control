"""Optional DBOS Transact durable workflow backend for sov-control (loaded when --dbos-dsn-file is set)."""
from __future__ import annotations

import importlib
import secrets
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .models import RailViolation, validate_identifier
from .state_machine import ControlPlane

StageRunner = Callable[[str, dict[str, Any]], dict[str, Any]]

CONTROL_QUEUE_NAME = "control_jobs"

_ACTIVE_BACKEND: DBOSControlBackend | None = None
_WORKFLOWS: dict[str, Any] = {}


def _fmt_epoch_ms(ms: int | None) -> str | None:
    if ms is None:
        return None
    try:
        return datetime.fromtimestamp(float(ms) / 1000.0, tz=UTC).isoformat()
    except (ValueError, OSError, OverflowError):
        return None


def _map_status(dbos_status: str, output: Any) -> str:
    st = dbos_status.upper()
    if st in ("PENDING", "ENQUEUED", "DELAYED"):
        return "running"
    if st == "SUCCESS":
        if isinstance(output, dict) and output.get("status") in ("succeeded", "failed"):
            return str(output["status"])
        return "succeeded"
    return "failed"


def _ensure_workflows_registered(dbos_cls: Any) -> dict[str, Any]:
    if _WORKFLOWS:
        return _WORKFLOWS

    def _require_backend() -> DBOSControlBackend:
        if _ACTIVE_BACKEND is None:
            raise RuntimeError("dbos_control_backend_not_active")
        return _ACTIVE_BACKEND

    @dbos_cls.step(name="sov_control_run_stage")
    def run_stage_step(stage: str, params: dict[str, Any]) -> dict[str, Any]:
        be = _require_backend()
        full_params = {
            **params,
            "agent_token_file": be.agent_token_file,
            "agile_token_file": be.agile_token_file,
        }
        return dict(be.stage_runner(stage, full_params))

    @dbos_cls.step(name="sov_control_find_planned_sprint")
    def find_planned_sprint_step(program: str, exclude_sprint_id: str = "") -> str:
        be = _require_backend()
        sprints = be.control.agile.rpc("list_sprints", program_code=program) or []
        planned = sorted(
            (
                s for s in sprints
                if isinstance(s, dict)
                and str(s.get("status") or "").lower() == "planned"
                and str(s.get("id") or "") != exclude_sprint_id
            ),
            key=lambda s: str(s.get("created_at") or s.get("id") or ""),
        )
        return str(planned[0]["id"]) if planned else ""

    @dbos_cls.step(name="sov_control_complete_chungus")
    def complete_chungus_step(program: str, sprint_id: str) -> dict[str, Any]:
        return _require_backend().control.complete_chungus(program=program, sprint_id=sprint_id)

    @dbos_cls.step(name="sov_control_complete_sprint_review")
    def complete_sprint_review_step(program: str, expected_sprint_id: str, next_sprint_id: str) -> dict[str, Any]:
        return _require_backend().control.complete_sprint_review(
            program=program, expected_sprint_id=expected_sprint_id, next_sprint_id=next_sprint_id,
        )

    @dbos_cls.workflow(name="sov_control_chungus_workflow")
    def chungus_workflow(program: str, repo_slug: str, stages: list[str]) -> dict[str, Any]:
        results: list[dict[str, Any]] = []
        for st in stages:
            dbos_cls.set_event("progress", {"program": program, "kind": "chungus", "stage": st})
            res = run_stage_step(st, {"program": program, "repo_slug": repo_slug})
            results.append(res)
            if not res.get("ok"):
                return {"status": "failed", "program": program, "kind": "chungus", "results": results, "error": f"stage_{st}_failed"}
        planned_sid = find_planned_sprint_step(program, "")
        if not planned_sid:
            return {"status": "failed", "program": program, "kind": "chungus", "results": results, "error": "no_planned_sprint_after_audit"}
        complete_chungus_step(program, planned_sid)
        dbos_cls.set_event("progress", {"program": program, "kind": "chungus", "stage": "completed", "sprint_id": planned_sid})
        return {"status": "succeeded", "program": program, "kind": "chungus", "sprint_id": planned_sid, "results": results, "error": ""}

    @dbos_cls.workflow(name="sov_control_sprint_review_workflow")
    def sprint_review_workflow(
        program: str,
        repo_slug: str,
        sprint_id: str,
        oracle_contract_path: str,
        human_feedback: str,
        reeval_specs: bool,
    ) -> dict[str, Any]:
        dbos_cls.set_event("progress", {"program": program, "kind": "sprint_review", "sprint_id": sprint_id, "stage": "sprint-review"})
        fb = human_feedback.strip()
        if reeval_specs:
            fb = "[Re-evaluate specs/architecture.md, specs/statechart.md, and backlog stories against live learnings]\n" + fb
        res = run_stage_step(
            "sprint-review",
            {
                "program": program,
                "repo_slug": repo_slug,
                "sprint_id": sprint_id,
                "oracle_contract_path": oracle_contract_path,
                "human_feedback": fb,
            },
        )
        results = [res]
        if not res.get("ok"):
            return {"status": "failed", "program": program, "kind": "sprint_review", "results": results, "error": "sprint_review_failed"}
        next_sid = find_planned_sprint_step(program, sprint_id)
        complete_sprint_review_step(program, sprint_id, next_sid)
        dbos_cls.set_event("progress", {"program": program, "kind": "sprint_review", "stage": "completed", "next_sprint_id": next_sid})
        return {"status": "succeeded", "program": program, "kind": "sprint_review", "next_sprint_id": next_sid, "results": results, "error": ""}

    _WORKFLOWS["chungus"] = chungus_workflow
    _WORKFLOWS["sprint_review"] = sprint_review_workflow
    return _WORKFLOWS


class DBOSControlBackend:
    """PostgreSQL-backed durable job execution for sov-control via DBOS Transact."""

    def __init__(
        self,
        *,
        dsn_file: Path | str | None = None,
        dsn: str | None = None,
        schema: str = "wf_control",
        control: ControlPlane,
        stage_runner: StageRunner,
        agent_token_file: str,
        agile_token_file: str,
        app_version: str = "sov-control-v1",
    ) -> None:
        global _ACTIVE_BACKEND
        try:
            dbos_mod = importlib.import_module("dbos")
            wf_rt = importlib.import_module("sov_workflow.runtime")
        except ImportError as exc:
            raise RuntimeError(f"dbos_backend_unavailable:{exc}") from exc

        self._dbos = dbos_mod.DBOS
        self._wf_rt = wf_rt
        self.control = control
        self.stage_runner = stage_runner
        self.agent_token_file = agent_token_file
        self.agile_token_file = agile_token_file
        self.schema = schema

        _ACTIVE_BACKEND = self
        self._workflows = _ensure_workflows_registered(self._dbos)
        self._runtime = wf_rt.launch_service_dbos(
            "sov-control",
            dsn=dsn,
            dsn_file=dsn_file,
            schema=schema,
            app_version=app_version,
        )
        wf_rt.make_queue(CONTROL_QUEUE_NAME, partition_concurrency=1)

    def _assert_no_active_job(self, program: str) -> None:
        active = self._dbos.list_workflows(status=["PENDING", "ENQUEUED"], queue_name=CONTROL_QUEUE_NAME)
        for wf in active:
            if getattr(wf, "queue_partition_key", None) == program:
                raise RailViolation("job_already_running", f"Program {program} already has active job {wf.workflow_id}.")

    def enqueue_chungus(self, *, program: str, repo_slug: str, stages: list[str]) -> str:
        self._assert_no_active_job(program)
        job_id = f"job_{secrets.token_hex(8)}"
        self._wf_rt.enqueue_partitioned(
            CONTROL_QUEUE_NAME,
            self._workflows["chungus"],
            program,
            repo_slug,
            stages,
            partition_key=program,
            workflow_id=job_id,
        )
        return job_id

    def enqueue_sprint_review(
        self,
        *,
        program: str,
        repo_slug: str,
        sprint_id: str,
        oracle_contract_path: str,
        human_feedback: str,
        reeval_specs: bool,
    ) -> str:
        self._assert_no_active_job(program)
        job_id = f"job_{secrets.token_hex(8)}"
        self._wf_rt.enqueue_partitioned(
            CONTROL_QUEUE_NAME,
            self._workflows["sprint_review"],
            program,
            repo_slug,
            sprint_id,
            oracle_contract_path,
            human_feedback,
            bool(reeval_specs),
            partition_key=program,
            workflow_id=job_id,
        )
        return job_id

    def get_job(self, job_id: str) -> dict[str, Any] | None:
        jid = validate_identifier(job_id, "job_id")
        wfs = self._dbos.list_workflows(workflow_ids=[jid])
        if not wfs:
            return None
        wf = wfs[0]
        output = getattr(wf, "output", None)
        out_dict = output if isinstance(output, dict) else {}
        steps_raw = self._dbos.list_workflow_steps(jid)
        steps = [
            {
                "function_id": s.get("function_id") if isinstance(s, dict) else getattr(s, "function_id", 0),
                "function_name": s.get("function_name") if isinstance(s, dict) else getattr(s, "function_name", ""),
                "status": "failed" if (s.get("error") if isinstance(s, dict) else getattr(s, "error", None)) else "succeeded",
            }
            for s in steps_raw
        ]
        kind = str(out_dict.get("kind") or ("sprint_review" if "sprint_review" in str(getattr(wf, "name", "")) else "chungus"))
        err_val = out_dict.get("error") or (str(getattr(wf, "error", "")) if getattr(wf, "error", None) else "")
        return {
            "job_id": jid,
            "program": str(out_dict.get("program") or getattr(wf, "queue_partition_key", "") or ""),
            "kind": kind,
            "status": _map_status(str(getattr(wf, "status", "UNKNOWN")), output),
            "backend": "dbos",
            "schema": self.schema,
            "recovery_attempts": int(getattr(wf, "recovery_attempts", 0) or 0),
            "started_at": _fmt_epoch_ms(getattr(wf, "created_at", None)),
            "finished_at": _fmt_epoch_ms(getattr(wf, "completed_at", None)),
            "meta": {"queue": CONTROL_QUEUE_NAME, "workflow_name": str(getattr(wf, "name", ""))},
            "results": list(out_dict.get("results") or []),
            "steps": steps,
            "error": str(err_val)[:400],
        }

    def shutdown(self) -> None:
        global _ACTIVE_BACKEND
        try:
            self._runtime.shutdown()
        finally:
            if _ACTIVE_BACKEND is self:
                _ACTIVE_BACKEND = None


def create_workflow_inspector(*, reader_dsn_file: Path | str, schemas: tuple[str, ...]) -> Any:
    """Instantiate the read-only cross-service WorkflowInspector from sov-workflow."""
    try:
        wf_rt = importlib.import_module("sov_workflow.runtime")
        wf_insp = importlib.import_module("sov_workflow.inspector")
    except ImportError as exc:
        raise RuntimeError(f"workflow_inspector_unavailable:{exc}") from exc
    dsn = wf_rt.load_dsn_file(reader_dsn_file)
    return wf_insp.WorkflowInspector(dsn, schemas=schemas)
