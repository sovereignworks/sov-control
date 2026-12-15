"""Bounded local coding worker lifecycle, checkpoint safety, and DBOS queue integration helpers."""
from __future__ import annotations

import json
import os
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .bounded_tools import (
    BoundedJobSpec,
    ModelCaller,
    ScopedBoundedTools,
    call_local_qwen_agent,
    emit_telemetry,
    extract_json_action,
    snapshot_repo_hashes,
)
from .models import RailViolation, append_audit_jsonl, atomic_write_json, validate_identifier

__all__ = [
    "BoundedJobSpec",
    "ModelCaller",
    "ScopedBoundedTools",
    "call_local_qwen_agent",
    "emit_telemetry",
    "enqueue_bounded_coding_job",
    "enrich_job_record",
    "extract_json_action",
    "launch_control_runtime",
    "register_bounded_coding_workflow",
    "run_bounded_coding_job",
    "snapshot_repo_hashes",
]


def _epoch_s() -> int:
    return int(time.time())


def _checkpoint_path(spec: BoundedJobSpec) -> Path:
    return Path(spec.checkpoint_dir) / f"{spec.job_id}.json"


def _build_turn_prompt(spec: BoundedJobSpec, state: dict[str, Any]) -> str:
    rem_turns = spec.max_turns - int(state["usage"]["turns_used"])
    rem_tools = spec.max_tools - int(state["usage"]["tools_used"])
    hist_tail = state["history"][-10:]
    return (
        "You are a bounded local regression-test engineer working in a disposable repository.\n"
        f"TASK:\n{spec.task_spec}\n\n"
        f"CONSTRAINTS:\n"
        f"- Protected immutable files (DO NOT modify): {list(spec.protected_files)}\n"
        f"- Only writable file: {spec.target_test_file}\n"
        f"- Remaining budget: {rem_turns} model turns, {rem_tools} tool calls.\n"
        "- Respond with EXACTLY ONE JSON object and no other prose.\n"
        "- Allowed schemas:\n"
        '  {"tool": "list_files", "args": {}}\n'
        '  {"tool": "read_file", "args": {"path": "<relpath>"}}\n'
        '  {"tool": "write_file", "args": {"path": "' + spec.target_test_file + '", "content": "<full python file>"}}\n'
        '  {"tool": "run_tests", "args": {"argv": ["python3", "-B", "-m", "unittest", "discover", "-s", "tests", "-v"]}}\n'
        '  {"tool": "finish", "args": {"summary": "<brief summary>"}}\n\n'
        f"PRIOR STEPS ({len(state['history'])} total, showing latest {len(hist_tail)}):\n"
        f"{json.dumps(hist_tail, indent=2)}\n"
    )


def _load_or_init_checkpoint(spec: BoundedJobSpec, repo_dir: Path) -> dict[str, Any]:
    cp_path = _checkpoint_path(spec)
    if cp_path.is_file():
        return json.loads(cp_path.read_text(encoding="utf-8"))
    now = _epoch_s()
    state: dict[str, Any] = {
        "job_id": spec.job_id,
        "program": spec.program,
        "generation": 0,
        "state": "queued",
        "budget": {
            "max_turns": spec.max_turns,
            "max_tools": spec.max_tools,
            "max_seconds": spec.max_seconds,
            "started_at": now,
            "deadline_at": now + spec.max_seconds,
        },
        "usage": {"turns_used": 0, "tools_used": 0, "input_tokens": 0, "output_tokens": 0, "calls": []},
        "effect_in_flight": None,
        "safe_checkpoint": {"turn": 0, "files_sha256": snapshot_repo_hashes(repo_dir)},
        "history": [],
        "telemetry": None,
        "result": None,
    }
    atomic_write_json(cp_path, state, mode=0o600)
    return state


def _persist_state(spec: BoundedJobSpec, state: dict[str, Any], *, progress: bool = False) -> dict[str, Any]:
    now = _epoch_s()
    prev_progress = int((state.get("telemetry") or {}).get("progress_at") or state["budget"]["started_at"])
    tel = emit_telemetry(
        Path(spec.telemetry_path),
        job_id=spec.job_id,
        generation=int(state["generation"]),
        heartbeat_at=now,
        progress_at=now if progress else prev_progress,
        deadline_at=int(state["budget"]["deadline_at"]),
        state=str(state["state"]),
    )
    state["telemetry"] = tel
    atomic_write_json(_checkpoint_path(spec), state, mode=0o600)
    return tel


def _finalize(
    spec: BoundedJobSpec,
    state: dict[str, Any],
    *,
    status: str,
    final_state: str,
    repo_dir: Path,
    error: str = "",
    summary: str = "",
    test_result: dict[str, Any] | None = None,
) -> dict[str, Any]:
    now = _epoch_s()
    tel = emit_telemetry(
        Path(spec.telemetry_path),
        job_id=spec.job_id,
        generation=int(state["generation"]),
        heartbeat_at=now,
        progress_at=now,
        deadline_at=int(state["budget"]["deadline_at"]),
        state=final_state,
    )
    calls = state["usage"]["calls"]
    result = {
        "status": status,
        "state": final_state,
        "kind": "bounded_coding",
        "job_id": spec.job_id,
        "program": spec.program,
        "generation": int(state["generation"]),
        "budget": dict(state["budget"]),
        "usage": {
            "turns_used": int(state["usage"]["turns_used"]),
            "tools_used": int(state["usage"]["tools_used"]),
            "input_tokens": int(state["usage"]["input_tokens"]),
            "output_tokens": int(state["usage"]["output_tokens"]),
            "call_count": len(calls),
            "families": sorted({str(c.get("family") or "") for c in calls}),
            "lane_keys": sorted({str(c.get("lane_key") or "") for c in calls}),
        },
        "telemetry": tel,
        "summary": summary,
        "test_result": test_result,
        "repo_hashes": snapshot_repo_hashes(repo_dir),
        "error": error,
        "results": [test_result] if test_result else [],
        "meta": {"target_test_file": spec.target_test_file, "generation": int(state["generation"]), "state": final_state},
    }
    state["state"] = final_state
    state["telemetry"] = tel
    state["result"] = result
    atomic_write_json(_checkpoint_path(spec), state, mode=0o600)
    return result


def _recovery_uncertainty_error(state: dict[str, Any], repo_dir: Path) -> str | None:
    in_flight = state.get("effect_in_flight")
    if in_flight is not None:
        return f"uncertain_effect_in_flight:{in_flight.get('tool')}:{in_flight.get('path', '')}"
    expected_hashes = (state.get("safe_checkpoint") or {}).get("files_sha256")
    if isinstance(expected_hashes, dict) and snapshot_repo_hashes(repo_dir) != expected_hashes:
        return "uncertain_workspace_drift_since_safe_checkpoint"
    return None


def _next_turn_budget_error(state: dict[str, Any]) -> str | None:
    """Validate wall deadline, turn limit, and tool capacity before admitting a new turn."""
    budget, usage = state["budget"], state["usage"]
    if _epoch_s() >= int(budget["deadline_at"]):
        return "budget_deadline_exceeded"
    if int(usage["turns_used"]) >= int(budget["max_turns"]):
        return "budget_max_turns_exceeded"
    if int(usage["tools_used"]) >= int(budget["max_tools"]):
        return "budget_max_tools_exceeded"
    return None


def _current_tool_budget_error(state: dict[str, Any]) -> str | None:
    """Validate wall deadline and tool capacity for the already-admitted current turn."""
    budget, usage = state["budget"], state["usage"]
    if _epoch_s() >= int(budget["deadline_at"]):
        return "budget_deadline_exceeded"
    if int(usage["tools_used"]) + 1 > int(budget["max_tools"]):
        return "budget_max_tools_exceeded"
    return None


def _maybe_pause_safe_checkpoint(turn_num: int, generation: int) -> None:
    raw_turn = os.environ.get("SOV_SG_H2_PAUSE_AFTER_TURN", "").strip()
    if not raw_turn.isdigit() or int(raw_turn) != turn_num:
        return
    raw_gen = os.environ.get("SOV_SG_H2_PAUSE_ONLY_GEN", "1").strip()
    if raw_gen.isdigit() and int(raw_gen) != generation:
        return
    marker = os.environ.get("SOV_SG_H2_PAUSE_MARKER", "").strip()
    if marker:
        Path(marker).write_text(json.dumps({"pid": os.getpid(), "turn": turn_num, "generation": generation}), encoding="utf-8")
    time.sleep(30.0)


def _execute_turn_tool(
    spec: BoundedJobSpec,
    state: dict[str, Any],
    tools: ScopedBoundedTools,
    repo_dir: Path,
    turn_num: int,
    tool_name: str,
    tool_args: dict[str, Any],
    timeout_s: float,
) -> dict[str, Any]:
    if tool_name == "write_file":
        state["effect_in_flight"] = {
            "turn": turn_num,
            "generation": int(state["generation"]),
            "tool": "write_file",
            "path": str(tool_args.get("path") or ""),
            "started_at": _epoch_s(),
        }
        atomic_write_json(_checkpoint_path(spec), state, mode=0o600)
        tool_res = tools.execute_write(tool_args)
        state["effect_in_flight"] = None
    else:
        tool_res = tools.execute_read_only(tool_name, tool_args, timeout_s=timeout_s)
    state["safe_checkpoint"] = {"turn": turn_num, "files_sha256": snapshot_repo_hashes(repo_dir)}
    redacted_args = {k: (f"<{len(v)} chars>" if k == "content" and isinstance(v, str) else v) for k, v in tool_args.items()}
    state["history"].append({"turn": turn_num, "generation": int(state["generation"]), "tool": tool_name, "args": redacted_args, "result": tool_res, "completed_at": _epoch_s()})
    _persist_state(spec, state, progress=True)
    return tool_res


def _record_call_usage(state: dict[str, Any], turn_num: int, call_res: dict[str, Any]) -> None:
    usage = state["usage"]
    usage["turns_used"] = turn_num
    usage["input_tokens"] += int(call_res.get("input_tokens") or 0)
    usage["output_tokens"] += int(call_res.get("output_tokens") or 0)
    usage["calls"].append(
        {
            "turn": turn_num,
            "generation": int(state["generation"]),
            "call_id": str(call_res.get("call_id") or ""),
            "lane_key": str(call_res.get("lane_key") or ""),
            "family": str(call_res.get("family") or ""),
        }
    )


def _step_turn(
    spec: BoundedJobSpec,
    state: dict[str, Any],
    tools: ScopedBoundedTools,
    caller: ModelCaller,
    repo_dir: Path,
) -> dict[str, Any] | None:
    turn_num = int(state["usage"]["turns_used"]) + 1
    rem_wall = int(state["budget"]["deadline_at"]) - _epoch_s()
    if rem_wall <= 0:
        return _finalize(spec, state, status="failed", final_state="failed", error="budget_deadline_exceeded", repo_dir=repo_dir)
    _persist_state(spec, state, progress=False)
    call_res = caller(_build_turn_prompt(spec, state), f"{spec.job_id}:turn:{turn_num}", min(180, rem_wall))
    if str(call_res.get("family") or "") != "local":
        return _finalize(spec, state, status="failed", final_state="failed", error=f"non_local_model_rejected:{call_res.get('family')}", repo_dir=repo_dir)
    _record_call_usage(state, turn_num, call_res)
    if (tool_err := _current_tool_budget_error(state)) is not None:
        return _finalize(spec, state, status="failed", final_state="failed", error=tool_err, repo_dir=repo_dir)
    try:
        action = extract_json_action(str(call_res.get("answer") or ""))
    except Exception as exc:  # noqa: BLE001
        state["history"].append({"turn": turn_num, "error": f"invalid_json_action:{exc}"})
        state["safe_checkpoint"] = {"turn": turn_num, "files_sha256": snapshot_repo_hashes(repo_dir)}
        _persist_state(spec, state, progress=True)
        return None
    state["usage"]["tools_used"] = int(state["usage"]["tools_used"]) + 1
    tool_name = str(action.get("tool") or "").strip()
    raw_args = action.get("args")
    tool_args: dict[str, Any] = raw_args if isinstance(raw_args, dict) else {}
    tool_timeout = max(1, min(20, int(state["budget"]["deadline_at"]) - _epoch_s()))
    tool_res = _execute_turn_tool(spec, state, tools, repo_dir, turn_num, tool_name, tool_args, tool_timeout)
    completed_at = int(state["history"][-1]["completed_at"])
    if completed_at >= int(state["budget"]["deadline_at"]):
        return _finalize(spec, state, status="failed", final_state="failed", error="budget_deadline_exceeded", repo_dir=repo_dir)
    if tool_name == "finish" and tool_res.get("finished"):
        tr = tool_res.get("test_result") if isinstance(tool_res.get("test_result"), dict) else None
        return _finalize(spec, state, status="succeeded", final_state="succeeded", summary=str(tool_res.get("summary") or ""), test_result=tr, repo_dir=repo_dir)
    _maybe_pause_safe_checkpoint(turn_num, int(state["generation"]))
    return None


def _recover_completed_finish(spec: BoundedJobSpec, state: dict[str, Any], repo_dir: Path) -> dict[str, Any] | None:
    if not state.get("history"):
        return None
    last = state["history"][-1]
    lres = last.get("result") if isinstance(last, dict) else None
    if not (isinstance(last, dict) and last.get("tool") == "finish" and isinstance(lres, dict) and lres.get("finished")):
        return None
    completed_at = last.get("completed_at")
    if not isinstance(completed_at, int) or completed_at >= int(state["budget"]["deadline_at"]):
        return None
    tr = lres.get("test_result") if isinstance(lres.get("test_result"), dict) else None
    return _finalize(spec, state, status="succeeded", final_state="succeeded", summary=str(lres.get("summary") or ""), test_result=tr, repo_dir=repo_dir)


def run_bounded_coding_job(spec: BoundedJobSpec, *, model_caller: ModelCaller | None = None) -> dict[str, Any]:
    """Execute or safely recover one bounded local coding job with immutable budget and effect journal."""
    repo_dir = Path(spec.repo_path).resolve()
    if not repo_dir.is_dir():
        raise FileNotFoundError(f"repo_path_missing:{repo_dir}")
    state = _load_or_init_checkpoint(spec, repo_dir)
    if state.get("state") in ("succeeded", "failed", "uncertain_stopped") and isinstance(state.get("result"), dict):
        return dict(state["result"])
    state["generation"] = int(state.get("generation", 0)) + 1
    if (uncertain_err := _recovery_uncertainty_error(state, repo_dir)) is not None:
        return _finalize(spec, state, status="failed", final_state="uncertain_stopped", error=uncertain_err, repo_dir=repo_dir)
    if (recovered := _recover_completed_finish(spec, state, repo_dir)) is not None:
        return recovered
    state["state"] = "running"
    _persist_state(spec, state, progress=False)
    tools = ScopedBoundedTools(repo_dir, protected=spec.protected_files, target_test_file=spec.target_test_file)
    caller: ModelCaller = model_caller or (
        lambda prompt, idem, timeout_s: call_local_qwen_agent(prompt, idem, timeout_s, agent_url=spec.agent_url, agent_token_file=spec.agent_token_file)
    )
    try:
        while True:
            if (b_err := _next_turn_budget_error(state)) is not None:
                return _finalize(spec, state, status="failed", final_state="failed", error=b_err, repo_dir=repo_dir)
            terminal = _step_turn(spec, state, tools, caller, repo_dir)
            if terminal is not None:
                return terminal
    except Exception as exc:  # noqa: BLE001
        if type(exc).__module__.startswith("dbos"):
            raise
        err = f"{type(exc).__name__}: {exc}"[:300]
        return _finalize(spec, state, status="failed", final_state="failed", error=err, repo_dir=repo_dir)


def register_bounded_coding_workflow(
    dbos_cls: Any,
    require_backend: Callable[[], Any],
    audit_job_finish: Callable[[str, str, str, str], None],
    safe_audit_failure: Callable[[str, str, str], None],
    sanitize_fn: Callable[[Any], Any],
) -> Any:
    """Register the bounded coding DBOS workflow and step on the shared Control DBOS runtime."""

    @dbos_cls.step(name="sov_control_run_bounded_coding")
    def run_bounded_coding_step(spec_dict: dict[str, Any]) -> dict[str, Any]:
        be = require_backend()
        raw = run_bounded_coding_job(BoundedJobSpec.from_dict(spec_dict), model_caller=be.bounded_coding_caller)
        return dict(sanitize_fn(raw))

    @dbos_cls.workflow(name="sov_control_bounded_coding_workflow")
    def bounded_coding_workflow(spec_dict: dict[str, Any]) -> dict[str, Any]:
        program, job_id = str(spec_dict.get("program") or ""), str(spec_dict.get("job_id") or "")
        try:
            res = run_bounded_coding_step(spec_dict)
            audit_job_finish(program, "bounded_coding", str(res.get("status") or "failed"), str(res.get("error") or ""))
            return res
        except Exception as exc:  # noqa: BLE001
            if type(exc).__module__.startswith("dbos"):
                raise
            err = str(sanitize_fn(f"{type(exc).__name__}: {exc}"))[:300]
            safe_audit_failure(program, "bounded_coding", err)
            return {"status": "failed", "state": "failed", "kind": "bounded_coding", "job_id": job_id, "program": program, "results": [], "error": err}

    return bounded_coding_workflow


def launch_control_runtime(
    dbos_mod: Any,
    wf_rt: Any,
    *,
    worker_mode: bool,
    dsn: str | None,
    dsn_file: Path | str | None,
    schema: str,
    app_version: str,
    executor_id: str,
    queue_name: str,
    on_worker_launched: Callable[[], None],
) -> Any:
    """Launch DBOS in either full worker mode or non-listening client/reader mode."""
    if worker_mode:
        rt = wf_rt.launch_service_dbos(
            "sov-control", dsn=dsn, dsn_file=dsn_file, schema=schema,
            app_version=app_version, executor_id=executor_id,
        )
        wf_rt.make_queue(queue_name, partition_concurrency=1)
        on_worker_launched()
        return rt
    resolved_dsn = (dsn or "").strip() if dsn else (wf_rt.load_dsn_file(dsn_file) if dsn_file else "")
    if not resolved_dsn:
        raise ValueError("workflow_dsn_required")
    validated_schema = wf_rt.validate_schema_name(schema)
    dbos_mod.DBOS(
        config={
            "name": "sov-control",
            "system_database_url": resolved_dsn,
            "dbos_system_schema": validated_schema,
            "application_version": app_version,
            "executor_id": executor_id,
            "serializer": dbos_mod.DBOSPortableJSONSerializer(),
            "enable_otlp": False,
            "use_listen_notify": False,
            "run_migrations": True,
        }
    )
    dbos_mod.DBOS.listen_queues(["__control_client_no_listen__"])
    dbos_mod.DBOS.launch()
    wf_rt.make_queue(queue_name, partition_concurrency=1)
    return wf_rt.DBOSRuntime("sov-control", validated_schema, app_version)


def _extract_stored_spec_canonical(wf: Any) -> str | None:
    if str(getattr(wf, "name", "") or "") != "sov_control_bounded_coding_workflow":
        return None
    raw_in = getattr(wf, "input", None)
    args = raw_in.get("args") if isinstance(raw_in, dict) else None
    if not isinstance(args, (list, tuple)) or not args or not isinstance(args[0], dict):
        return None
    return json.dumps(args[0], sort_keys=True, separators=(",", ":"))


def _verify_existing_payload(wf: Any, spec: BoundedJobSpec) -> None:
    stored = _extract_stored_spec_canonical(wf)
    if stored != spec.canonical_json():
        raise RailViolation("job_id_payload_mismatch", f"Job {spec.job_id} already exists with a different payload.")


def enqueue_bounded_coding_job(backend: Any, spec: BoundedJobSpec, queue_name: str) -> dict[str, Any]:
    """Durably enqueue one bounded coding job with strict same-key payload verification."""
    jid = validate_identifier(spec.job_id, "job_id")
    existing = backend._dbos.list_workflows(workflow_ids=[jid], load_input=True, load_output=False)
    if existing:
        _verify_existing_payload(existing[0], spec)
        return {"job_id": jid, "deduplicated": True, "status": str(getattr(existing[0], "status", "") or "").upper(), "job": backend.get_job(jid)}
    try:
        backend._wf_rt.enqueue_partitioned(queue_name, backend._workflows["bounded_coding"], spec.to_dict(), partition_key=spec.program, workflow_id=jid)
    except Exception as exc:  # noqa: BLE001
        raced = backend._dbos.list_workflows(workflow_ids=[jid], load_input=True, load_output=False)
        if not raced:
            raise RailViolation("workflow_backend_error", f"Failed to enqueue bounded job: {type(exc).__name__}") from exc
        _verify_existing_payload(raced[0], spec)
        return {"job_id": jid, "deduplicated": True, "status": str(getattr(raced[0], "status", "") or "").upper(), "job": backend.get_job(jid)}
    stored_after = backend._dbos.list_workflows(workflow_ids=[jid], load_input=True, load_output=False)
    if stored_after:
        _verify_existing_payload(stored_after[0], spec)
    append_audit_jsonl(backend.control.audit_path, {"event": "start_bounded_coding", "program": spec.program, "job_id": jid, "backend": "dbos"})
    return {"job_id": jid, "deduplicated": False, "status": "ENQUEUED", "job": None}


def enrich_job_record(
    rec: dict[str, Any],
    out_dict: dict[str, Any],
    wf: Any,
    steps_raw: list[Any],
    queue_name: str,
) -> dict[str, Any]:
    """Populate step summaries, meta, and bounded_coding fields onto a get_job record."""
    wf_name = str(getattr(wf, "name", ""))
    meta: dict[str, Any] = {"queue": queue_name, "workflow_name": wf_name}
    if isinstance(out_dict.get("meta"), dict):
        meta.update(out_dict["meta"])
    rec["meta"] = meta
    rec["steps"] = [
        {
            "function_id": s.get("function_id") if isinstance(s, dict) else getattr(s, "function_id", 0),
            "function_name": s.get("function_name") if isinstance(s, dict) else getattr(s, "function_name", ""),
            "status": "failed" if (s.get("error") if isinstance(s, dict) else getattr(s, "error", None)) else "succeeded",
        }
        for s in steps_raw
    ]
    if "bounded_coding" in wf_name and not out_dict.get("kind"):
        rec["kind"] = "bounded_coding"
    for key in ("state", "generation", "budget", "usage", "telemetry", "summary", "repo_hashes"):
        if key in out_dict:
            rec[key] = out_dict[key]
    return rec
