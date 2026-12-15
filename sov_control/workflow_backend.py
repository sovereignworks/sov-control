"""Optional DBOS Transact durable workflow backend for sov-control (loaded when --dbos-dsn-file is set)."""
from __future__ import annotations

import importlib
import re
import secrets
import threading
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import __version__
from .bounded_worker import BoundedJobSpec, ModelCaller, run_bounded_coding_job
from .models import (
    BLUEPRINT_ALLOWED_PHASES,
    DEFAULT_BLUEPRINT_FAMILY,
    DEFAULT_BLUEPRINT_MODEL,
    PHASE_AFTER_ACTION,
    PHASE_CHUNGUS,
    PHASE_PRE_SPRINT,
    PHASE_REEVAL_DONE,
    RailViolation,
    append_audit_jsonl,
    require_positive_int,
    validate_identifier,
)
from .state_machine import ControlPlane

StageRunner = Callable[[str, dict[str, Any]], dict[str, Any]]

CONTROL_QUEUE_NAME = "control_jobs"
_ACTIVE_STATUSES = ["PENDING", "ENQUEUED", "DELAYED"]
_SENSITIVE_KEY_RE = re.compile(r"(token|password|passwd|secret|dsn|authorization|api[_-]?key|cookie)", re.IGNORECASE)
_DSN_CRED_RE = re.compile(r"(postgres(?:ql)?(?:\+\w+)?://[^:/@\s]+:)([^@\s]+)(@)")
_MAX_RESULT_STR = 2000

_ACTIVE_BACKEND: DBOSControlBackend | None = None
_WORKFLOWS: dict[str, Any] = {}


def _fmt_epoch_ms(ms: int | None) -> str | None:
    if ms is None:
        return None
    try:
        return datetime.fromtimestamp(float(ms) / 1000.0, tz=UTC).isoformat()
    except (ValueError, OSError, OverflowError):
        return None


def _sanitize_value(value: Any, *, _depth: int = 0) -> Any:
    if _depth > 10:
        return "<truncated>"
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            ks = str(k)
            out[ks] = "<redacted>" if _SENSITIVE_KEY_RE.search(ks) else _sanitize_value(v, _depth=_depth + 1)
        return out
    if isinstance(value, (list, tuple)):
        return [_sanitize_value(item, _depth=_depth + 1) for item in value[:50]]
    if isinstance(value, str):
        redacted = _DSN_CRED_RE.sub(r"\1***\3", value)
        return redacted if len(redacted) <= _MAX_RESULT_STR else redacted[:_MAX_RESULT_STR] + "...<truncated>"
    return value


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

    @dbos_cls.step(name="sov_control_check_phase")
    def check_phase_step(program: str, expected_phase: str) -> bool:
        st = _require_backend().control.get_program_state(program)
        return bool(st.get("registered")) and str(st.get("phase") or "") == expected_phase

    @dbos_cls.step(name="sov_control_check_blueprint_phase")
    def check_blueprint_phase_step(program: str) -> bool:
        st = _require_backend().control.get_program_state(program)
        return bool(st.get("registered")) and str(st.get("phase") or "") in BLUEPRINT_ALLOWED_PHASES

    @dbos_cls.step(name="sov_control_prepare_blueprint")
    def prepare_blueprint_step(program: str, job_id: str) -> dict[str, Any]:
        return _require_backend().control.prepare_blueprint_target(program=program, job_id=job_id)

    @dbos_cls.step(name="sov_control_run_stage")
    def run_stage_step(stage: str, params: dict[str, Any]) -> dict[str, Any]:
        be = _require_backend()
        full_params = {
            **params,
            "agent_token_file": be.agent_token_file,
            "agile_token_file": be.agile_token_file,
        }
        raw = dict(be.stage_runner(stage, full_params))
        return dict(_sanitize_value(raw))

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
        be = _require_backend()
        st = be.control.get_program_state(program)
        # Idempotent on crash recovery if phase already transitioned before checkpoint commit
        if str(st.get("phase") or "") == PHASE_PRE_SPRINT and str(st.get("current_sprint_id") or "") == sprint_id:
            return st
        return be.control.complete_chungus(program=program, sprint_id=sprint_id)

    @dbos_cls.step(name="sov_control_complete_sprint_review")
    def complete_sprint_review_step(program: str, expected_sprint_id: str, next_sprint_id: str) -> dict[str, Any]:
        be = _require_backend()
        st = be.control.get_program_state(program)
        if str(st.get("phase") or "") == PHASE_REEVAL_DONE and str(st.get("current_sprint_id") or "") == expected_sprint_id:
            return st
        return be.control.complete_sprint_review(
            program=program, expected_sprint_id=expected_sprint_id, next_sprint_id=next_sprint_id,
        )

    @dbos_cls.step(name="sov_control_record_blueprint")
    def record_blueprint_step(
        program: str,
        job_id: str,
        staged_html: str,
        staged_json: str,
        version: int,
        expected_version: int,
    ) -> dict[str, Any]:
        return _require_backend().control.record_blueprint(
            program=program,
            job_id=job_id,
            staged_html=staged_html,
            staged_json=staged_json,
            version=version,
            expected_version=expected_version,
        )

    @dbos_cls.step(name="sov_control_audit_job_finish")
    def audit_job_finish_step(program: str, kind: str, status: str, error: str = "") -> None:
        be = _require_backend()
        append_audit_jsonl(
            be.control.audit_path,
            {"event": f"finish_{kind}", "program": program, "status": status, "error": error[:200], "backend": "dbos"},
        )

    def _safe_audit_failure(program: str, kind: str, err: str) -> None:
        try:
            audit_job_finish_step(program, kind, "failed", err)
        except Exception as audit_exc:  # noqa: BLE001
            if type(audit_exc).__module__.startswith("dbos"):
                raise

    def _require_workflow_id() -> str:
        raw = getattr(dbos_cls, "workflow_id", None)
        if not isinstance(raw, str) or not raw.strip():
            raise RailViolation("workflow_id_unavailable", "DBOS workflow_id is missing or empty.")
        return validate_identifier(raw.strip(), "job_id")

    @dbos_cls.workflow(name="sov_control_chungus_workflow")
    def chungus_workflow(program: str, repo_slug: str, stages: list[str]) -> dict[str, Any]:
        meta = {"stages": list(stages)}
        results: list[dict[str, Any]] = []
        try:
            wf_id = _require_workflow_id() if "blueprint" in stages else ""
            if not check_phase_step(program, PHASE_CHUNGUS):
                audit_job_finish_step(program, "chungus", "failed", "phase_changed_before_execution")
                return {"status": "failed", "program": program, "kind": "chungus", "meta": meta, "results": [], "error": "phase_changed_before_execution"}
            for st in stages:
                dbos_cls.set_event("progress", {"program": program, "kind": "chungus", "stage": st})
                params: dict[str, Any] = {"program": program, "repo_slug": repo_slug}
                bp_target: dict[str, Any] | None = None
                if st == "blueprint":
                    target_dict = dict(prepare_blueprint_step(program, wf_id))
                    bp_target = target_dict
                    params.update({
                        "blueprint_json_out": target_dict["staged_json"],
                        "html_out": target_dict["staged_html"],
                        "prior_blueprint_json": target_dict["prior_json"],
                        "target_version": target_dict["target_version"],
                        "select_family": DEFAULT_BLUEPRINT_FAMILY,
                        "select_model": DEFAULT_BLUEPRINT_MODEL,
                    })
                res = run_stage_step(st, params)
                results.append(res)
                if not res.get("ok"):
                    err = f"stage_{st}_failed"
                    audit_job_finish_step(program, "chungus", "failed", err)
                    return {"status": "failed", "program": program, "kind": "chungus", "meta": meta, "results": results, "error": err}
                if st == "blueprint":
                    assert bp_target is not None
                    raw_ver = res.get("version")
                    try:
                        ver = require_positive_int(raw_ver, "blueprint_version")
                    except RailViolation:
                        audit_job_finish_step(program, "chungus", "failed", "blueprint_result_missing_version")
                        return {"status": "failed", "program": program, "kind": "chungus", "meta": meta, "results": results, "error": "blueprint_result_missing_version"}
                    record_blueprint_step(
                        program,
                        wf_id,
                        str(bp_target["staged_html"]),
                        str(bp_target["staged_json"]),
                        ver,
                        int(bp_target["target_version"]),
                    )
            planned_sid = find_planned_sprint_step(program, "")
            if not planned_sid:
                audit_job_finish_step(program, "chungus", "failed", "no_planned_sprint_after_audit")
                return {"status": "failed", "program": program, "kind": "chungus", "meta": meta, "results": results, "error": "no_planned_sprint_after_audit"}
            complete_chungus_step(program, planned_sid)
            audit_job_finish_step(program, "chungus", "succeeded", "")
            dbos_cls.set_event("progress", {"program": program, "kind": "chungus", "stage": "completed", "sprint_id": planned_sid})
            return {"status": "succeeded", "program": program, "kind": "chungus", "meta": meta, "sprint_id": planned_sid, "results": results, "error": ""}
        except Exception as exc:  # noqa: BLE001
            if type(exc).__module__.startswith("dbos"):
                raise
            err = str(_sanitize_value(f"{type(exc).__name__}: {exc}"))[:300]
            _safe_audit_failure(program, "chungus", err)
            return {"status": "failed", "program": program, "kind": "chungus", "meta": meta, "results": results, "error": err}

    @dbos_cls.workflow(name="sov_control_sprint_review_workflow")
    def sprint_review_workflow(
        program: str,
        repo_slug: str,
        sprint_id: str,
        oracle_contract_path: str,
        human_feedback: str,
        reeval_specs: bool,
    ) -> dict[str, Any]:
        meta = {"sprint_id": sprint_id, "reeval_specs": bool(reeval_specs)}
        results: list[dict[str, Any]] = []
        try:
            if not check_phase_step(program, PHASE_AFTER_ACTION):
                audit_job_finish_step(program, "sprint_review", "failed", "phase_changed_before_execution")
                return {"status": "failed", "program": program, "kind": "sprint_review", "meta": meta, "results": [], "error": "phase_changed_before_execution"}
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
                audit_job_finish_step(program, "sprint_review", "failed", "sprint_review_failed")
                return {"status": "failed", "program": program, "kind": "sprint_review", "meta": meta, "results": results, "error": "sprint_review_failed"}
            next_sid = find_planned_sprint_step(program, sprint_id)
            complete_sprint_review_step(program, sprint_id, next_sid)
            audit_job_finish_step(program, "sprint_review", "succeeded", "")
            dbos_cls.set_event("progress", {"program": program, "kind": "sprint_review", "stage": "completed", "next_sprint_id": next_sid})
            return {"status": "succeeded", "program": program, "kind": "sprint_review", "meta": meta, "next_sprint_id": next_sid, "results": results, "error": ""}
        except Exception as exc:  # noqa: BLE001
            if type(exc).__module__.startswith("dbos"):
                raise
            err = str(_sanitize_value(f"{type(exc).__name__}: {exc}"))[:300]
            _safe_audit_failure(program, "sprint_review", err)
            return {"status": "failed", "program": program, "kind": "sprint_review", "meta": meta, "results": results, "error": err}

    @dbos_cls.workflow(name="sov_control_blueprint_workflow")
    def blueprint_workflow(
        program: str,
        repo_slug: str,
        human_feedback: str,
        select_family: str,
        select_model: str,
    ) -> dict[str, Any]:
        meta = {"select_family": select_family, "select_model": select_model}
        results: list[dict[str, Any]] = []
        try:
            wf_id = _require_workflow_id()
            if not check_blueprint_phase_step(program):
                audit_job_finish_step(program, "blueprint", "failed", "phase_changed_before_execution")
                return {"status": "failed", "program": program, "kind": "blueprint", "meta": meta, "results": [], "error": "phase_changed_before_execution"}
            dbos_cls.set_event("progress", {"program": program, "kind": "blueprint", "stage": "blueprint", "model": select_model})
            bp_target = prepare_blueprint_step(program, wf_id)
            res = run_stage_step(
                "blueprint",
                {
                    "program": program,
                    "repo_slug": repo_slug,
                    "blueprint_json_out": bp_target["staged_json"],
                    "html_out": bp_target["staged_html"],
                    "prior_blueprint_json": bp_target["prior_json"],
                    "target_version": bp_target["target_version"],
                    "human_feedback": human_feedback,
                    "select_family": select_family,
                    "select_model": select_model,
                },
            )
            results = [res]
            if not res.get("ok"):
                err = str(res.get("error") or "blueprint_failed")
                audit_job_finish_step(program, "blueprint", "failed", err)
                return {"status": "failed", "program": program, "kind": "blueprint", "meta": meta, "results": results, "error": err}
            try:
                version = require_positive_int(res.get("version"), "blueprint_version")
            except RailViolation:
                audit_job_finish_step(program, "blueprint", "failed", "blueprint_result_missing_version")
                return {"status": "failed", "program": program, "kind": "blueprint", "meta": meta, "results": results, "error": "blueprint_result_missing_version"}
            record_blueprint_step(
                program,
                wf_id,
                str(bp_target["staged_html"]),
                str(bp_target["staged_json"]),
                version,
                int(bp_target["target_version"]),
            )
            audit_job_finish_step(program, "blueprint", "succeeded", "")
            dbos_cls.set_event("progress", {"program": program, "kind": "blueprint", "stage": "completed", "version": version})
            return {"status": "succeeded", "program": program, "kind": "blueprint", "meta": meta, "version": version, "results": results, "error": ""}
        except Exception as exc:  # noqa: BLE001
            if type(exc).__module__.startswith("dbos"):
                raise
            err = str(_sanitize_value(f"{type(exc).__name__}: {exc}"))[:300]
            _safe_audit_failure(program, "blueprint", err)
            return {"status": "failed", "program": program, "kind": "blueprint", "meta": meta, "results": results, "error": err}

    @dbos_cls.step(name="sov_control_run_bounded_coding")
    def run_bounded_coding_step(spec_dict: dict[str, Any]) -> dict[str, Any]:
        be = _require_backend()
        spec = BoundedJobSpec.from_dict(spec_dict)
        raw = run_bounded_coding_job(spec, model_caller=be.bounded_coding_caller)
        return dict(_sanitize_value(raw))

    @dbos_cls.workflow(name="sov_control_bounded_coding_workflow")
    def bounded_coding_workflow(spec_dict: dict[str, Any]) -> dict[str, Any]:
        program = str(spec_dict.get("program") or "")
        job_id = str(spec_dict.get("job_id") or "")
        try:
            res = run_bounded_coding_step(spec_dict)
            status = str(res.get("status") or "failed")
            audit_job_finish_step(program, "bounded_coding", status, str(res.get("error") or ""))
            return res
        except Exception as exc:  # noqa: BLE001
            if type(exc).__module__.startswith("dbos"):
                raise
            err = str(_sanitize_value(f"{type(exc).__name__}: {exc}"))[:300]
            _safe_audit_failure(program, "bounded_coding", err)
            return {
                "status": "failed",
                "state": "failed",
                "kind": "bounded_coding",
                "job_id": job_id,
                "program": program,
                "results": [],
                "error": err,
            }

    _WORKFLOWS["chungus"] = chungus_workflow
    _WORKFLOWS["sprint_review"] = sprint_review_workflow
    _WORKFLOWS["blueprint"] = blueprint_workflow
    _WORKFLOWS["bounded_coding"] = bounded_coding_workflow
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
        app_version: str | None = None,
        worker_mode: bool = True,
        executor_id: str | None = None,
    ) -> None:
        global _ACTIVE_BACKEND
        try:
            dbos_mod = importlib.import_module("dbos")
            wf_rt = importlib.import_module("sov_workflow.runtime")
        except ImportError as exc:
            raise RuntimeError(f"dbos_backend_unavailable:{exc}") from exc

        self._dbos = dbos_mod.DBOS
        self._wf_rt = wf_rt
        self._enqueue_lock = threading.Lock()
        self.control = control
        self.stage_runner = stage_runner
        self.bounded_coding_caller: ModelCaller | None = None
        self.agent_token_file = agent_token_file
        self.agile_token_file = agile_token_file
        self.schema = schema
        self.app_version = app_version or f"sov-control-{__version__}"
        self.worker_mode = bool(worker_mode)
        resolved_executor = executor_id or ("local" if self.worker_mode else f"client-{secrets.token_hex(4)}")

        _ACTIVE_BACKEND = self
        try:
            self._workflows = _ensure_workflows_registered(self._dbos)
            if self.worker_mode:
                self._runtime = wf_rt.launch_service_dbos(
                    "sov-control",
                    dsn=dsn,
                    dsn_file=dsn_file,
                    schema=schema,
                    app_version=self.app_version,
                    executor_id=resolved_executor,
                )
                wf_rt.make_queue(CONTROL_QUEUE_NAME, partition_concurrency=1)
                self._cancel_foreign_version_workflows()
            else:
                resolved_dsn = (dsn or "").strip() if dsn else (wf_rt.load_dsn_file(dsn_file) if dsn_file else "")
                if not resolved_dsn:
                    raise ValueError("workflow_dsn_required")
                validated_schema = wf_rt.validate_schema_name(schema)
                self._dbos(
                    config={
                        "name": "sov-control",
                        "system_database_url": resolved_dsn,
                        "dbos_system_schema": validated_schema,
                        "application_version": self.app_version,
                        "executor_id": resolved_executor,
                        "serializer": dbos_mod.DBOSPortableJSONSerializer(),
                        "enable_otlp": False,
                        "use_listen_notify": False,
                        "run_migrations": True,
                    }
                )
                self._dbos.listen_queues(["__control_client_no_listen__"])
                self._dbos.launch()
                wf_rt.make_queue(CONTROL_QUEUE_NAME, partition_concurrency=1)
                self._runtime = wf_rt.DBOSRuntime("sov-control", validated_schema, self.app_version)
        except BaseException:
            if _ACTIVE_BACKEND is self:
                _ACTIVE_BACKEND = None
            raise

    def _cancel_foreign_version_workflows(self) -> None:
        """Cancel orphaned PENDING/ENQUEUED/DELAYED workflows from older app versions so upgrades never wedge a program."""
        active = self._dbos.list_workflows(status=_ACTIVE_STATUSES, queue_name=CONTROL_QUEUE_NAME, load_input=False, load_output=False)
        for wf in active:
            old_ver = str(getattr(wf, "app_version", "") or "")
            if old_ver and old_ver != self.app_version:
                self._dbos.cancel_workflow(wf.workflow_id)
                append_audit_jsonl(
                    self.control.audit_path,
                    {
                        "event": "cancel_foreign_version_workflow",
                        "workflow_id": str(wf.workflow_id),
                        "program": str(getattr(wf, "queue_partition_key", "") or ""),
                        "old_version": old_ver,
                        "new_version": self.app_version,
                    },
                )

    def _assert_no_active_job(self, program: str) -> None:
        active = self._dbos.list_workflows(status=_ACTIVE_STATUSES, queue_name=CONTROL_QUEUE_NAME, load_input=False, load_output=False)
        for wf in active:
            if not hasattr(wf, "queue_partition_key"):
                raise RailViolation("workflow_backend_error", "DBOS workflow status missing queue_partition_key; failing closed.")
            if wf.queue_partition_key == program:
                raise RailViolation("job_already_running", f"Program {program} already has active job {wf.workflow_id}.")

    def _enqueue_exclusive(
        self,
        program: str,
        kind: str,
        fn: Any,
        *args: Any,
        extra_audit: dict[str, Any] | None = None,
    ) -> str:
        with self._enqueue_lock:
            try:
                self._assert_no_active_job(program)
                job_id = f"job_{secrets.token_hex(8)}"
                self._wf_rt.enqueue_partitioned(
                    CONTROL_QUEUE_NAME,
                    fn,
                    *args,
                    partition_key=program,
                    workflow_id=job_id,
                )
            except RailViolation:
                raise
            except Exception as exc:  # noqa: BLE001
                raise RailViolation("workflow_backend_error", f"Failed to enqueue durable workflow: {type(exc).__name__}") from exc
            audit_rec: dict[str, Any] = {"event": f"start_{kind}", "program": program, "job_id": job_id, "backend": "dbos"}
            if extra_audit:
                audit_rec.update(extra_audit)
            append_audit_jsonl(self.control.audit_path, audit_rec)
            return job_id

    def enqueue_chungus(self, *, program: str, repo_slug: str, stages: list[str]) -> str:
        return self._enqueue_exclusive(program, "chungus", self._workflows["chungus"], program, repo_slug, stages)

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
        return self._enqueue_exclusive(
            program,
            "sprint_review",
            self._workflows["sprint_review"],
            program,
            repo_slug,
            sprint_id,
            oracle_contract_path,
            human_feedback,
            bool(reeval_specs),
        )

    def enqueue_blueprint(
        self,
        *,
        program: str,
        repo_slug: str,
        human_feedback: str,
        select_family: str,
        select_model: str,
        human_feedback_sha256: str = "",
    ) -> str:
        return self._enqueue_exclusive(
            program,
            "blueprint",
            self._workflows["blueprint"],
            program,
            repo_slug,
            human_feedback,
            select_family,
            select_model,
            extra_audit={
                "select_family": select_family,
                "select_model": select_model,
                "human_feedback_sha256": human_feedback_sha256,
            },
        )

    def attach_bounded_coding_caller(self, caller: ModelCaller | None) -> None:
        """Optionally inject a deterministic model caller for isolated bounded-worker tests."""
        self.bounded_coding_caller = caller

    def enqueue_bounded_coding(self, spec: BoundedJobSpec) -> dict[str, Any]:
        """Durably enqueue one bounded coding job onto CONTROL_QUEUE_NAME with idempotent job_id dedup."""
        jid = validate_identifier(spec.job_id, "job_id")
        with self._enqueue_lock:
            existing = self._dbos.list_workflows(workflow_ids=[jid], load_input=False, load_output=False)
            if existing:
                return {
                    "job_id": jid,
                    "deduplicated": True,
                    "status": str(getattr(existing[0], "status", "") or "").upper(),
                    "job": self.get_job(jid),
                }
            self._wf_rt.enqueue_partitioned(
                CONTROL_QUEUE_NAME,
                self._workflows["bounded_coding"],
                spec.to_dict(),
                partition_key=spec.program,
                workflow_id=jid,
            )
            append_audit_jsonl(
                self.control.audit_path,
                {"event": "start_bounded_coding", "program": spec.program, "job_id": jid, "backend": "dbos"},
            )
            return {"job_id": jid, "deduplicated": False, "status": "ENQUEUED", "job": None}

    def get_job(self, job_id: str) -> dict[str, Any] | None:
        jid = validate_identifier(job_id, "job_id")
        wfs = self._dbos.list_workflows(workflow_ids=[jid], load_input=False, load_output=True)
        if not wfs:
            return None
        wf = wfs[0]
        output = getattr(wf, "output", None)
        out_dict = output if isinstance(output, dict) else {}
        steps_raw = self._dbos.list_workflow_steps(jid, load_output=False)
        steps = [
            {
                "function_id": s.get("function_id") if isinstance(s, dict) else getattr(s, "function_id", 0),
                "function_name": s.get("function_name") if isinstance(s, dict) else getattr(s, "function_name", ""),
                "status": "failed" if (s.get("error") if isinstance(s, dict) else getattr(s, "error", None)) else "succeeded",
            }
            for s in steps_raw
        ]
        wf_name = str(getattr(wf, "name", ""))
        default_kind = (
            "bounded_coding"
            if "bounded_coding" in wf_name
            else ("blueprint" if "blueprint" in wf_name else ("sprint_review" if "sprint_review" in wf_name else "chungus"))
        )
        kind = str(out_dict.get("kind") or default_kind)
        err_val = out_dict.get("error") or (str(getattr(wf, "error", "")) if getattr(wf, "error", None) else "")
        safe_err = str(_sanitize_value(str(err_val)))[:400] if err_val else ""
        completed_ms = getattr(wf, "completed_at", None)
        updated_ms = getattr(wf, "updated_at", None)
        mapped_status = _map_status(str(getattr(wf, "status", "UNKNOWN")), output)
        finished_at = _fmt_epoch_ms(completed_ms) or (_fmt_epoch_ms(updated_ms) if mapped_status != "running" else None)
        meta: dict[str, Any] = {
            "queue": CONTROL_QUEUE_NAME,
            "workflow_name": str(getattr(wf, "name", "")),
        }
        extra_meta = out_dict.get("meta")
        if isinstance(extra_meta, dict):
            meta.update(extra_meta)
        rec: dict[str, Any] = {
            "job_id": jid,
            "program": str(out_dict.get("program") or getattr(wf, "queue_partition_key", "") or ""),
            "kind": kind,
            "status": mapped_status,
            "backend": "dbos",
            "schema": self.schema,
            "recovery_attempts": int(getattr(wf, "recovery_attempts", 0) or 0),
            "started_at": _fmt_epoch_ms(getattr(wf, "created_at", None)),
            "finished_at": finished_at,
            "meta": meta,
            "results": list(out_dict.get("results") or []),
            "steps": steps,
            "error": safe_err,
        }
        for extra_key in ("state", "generation", "budget", "usage", "telemetry", "summary", "repo_hashes"):
            if extra_key in out_dict:
                rec[extra_key] = out_dict[extra_key]
        return rec

    def shutdown(self) -> None:
        global _ACTIVE_BACKEND
        try:
            # Stop DBOS worker threads before clearing _ACTIVE_BACKEND so in-flight steps finish cleanly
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
