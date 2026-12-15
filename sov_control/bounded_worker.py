"""Bounded local coding worker with durable checkpoints, budget preservation, and telemetry."""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import time
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .models import atomic_write_json, validate_identifier

LOCAL_CLIENT = "local"
LOCAL_MODEL = "qwen4-35b-a3b"
EXPECTED_LANE_KEY = "local/aule-llama/qwen4-35b-a3b"
DEFAULT_AGENT_URL = "http://127.0.0.1:18790"
DEFAULT_MAX_TURNS = 20
DEFAULT_MAX_TOOLS = 80
DEFAULT_MAX_SECONDS = 1800

ModelCaller = Callable[[str, str, int], dict[str, Any]]


@dataclass(frozen=True)
class BoundedJobSpec:
    """Validated specification for a single bounded local coding job."""

    job_id: str
    program: str
    repo_path: str
    task_spec: str
    target_test_file: str
    protected_files: tuple[str, ...]
    checkpoint_dir: str
    telemetry_path: str
    max_turns: int = DEFAULT_MAX_TURNS
    max_tools: int = DEFAULT_MAX_TOOLS
    max_seconds: int = DEFAULT_MAX_SECONDS
    agent_url: str = DEFAULT_AGENT_URL
    agent_token_file: str = "/etc/sovworks/agent_token_neon"

    def to_dict(self) -> dict[str, Any]:
        return {
            "job_id": self.job_id,
            "program": self.program,
            "repo_path": self.repo_path,
            "task_spec": self.task_spec,
            "target_test_file": self.target_test_file,
            "protected_files": list(self.protected_files),
            "checkpoint_dir": self.checkpoint_dir,
            "telemetry_path": self.telemetry_path,
            "max_turns": self.max_turns,
            "max_tools": self.max_tools,
            "max_seconds": self.max_seconds,
            "agent_url": self.agent_url,
            "agent_token_file": self.agent_token_file,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> BoundedJobSpec:
        jid = validate_identifier(str(raw.get("job_id") or ""), "job_id")
        max_turns = int(raw.get("max_turns", DEFAULT_MAX_TURNS))
        max_tools = int(raw.get("max_tools", DEFAULT_MAX_TOOLS))
        max_seconds = int(raw.get("max_seconds", DEFAULT_MAX_SECONDS))
        if max_turns < 1 or max_tools < 1 or max_seconds < 1:
            raise ValueError("bounded_budget_must_be_positive")
        return cls(
            job_id=jid,
            program=str(raw.get("program") or "").strip(),
            repo_path=str(raw.get("repo_path") or "").strip(),
            task_spec=str(raw.get("task_spec") or "").strip(),
            target_test_file=str(raw.get("target_test_file") or "").strip(),
            protected_files=tuple(str(x) for x in (raw.get("protected_files") or ())),
            checkpoint_dir=str(raw.get("checkpoint_dir") or "").strip(),
            telemetry_path=str(raw.get("telemetry_path") or "").strip(),
            max_turns=max_turns,
            max_tools=max_tools,
            max_seconds=max_seconds,
            agent_url=str(raw.get("agent_url") or DEFAULT_AGENT_URL).strip(),
            agent_token_file=str(raw.get("agent_token_file") or "/etc/sovworks/agent_token_neon").strip(),
        )


def _epoch_s() -> int:
    return int(time.time())


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def snapshot_repo_hashes(repo_dir: Path) -> dict[str, str]:
    """Return sorted relative path -> SHA-256 map for all non-git, non-pycache files."""
    root = repo_dir.resolve()
    out: dict[str, str] = {}
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        rel_parts = p.relative_to(root).parts
        if ".git" in rel_parts or "__pycache__" in rel_parts or p.suffix == ".pyc":
            continue
        out[str(p.relative_to(root))] = _sha256_bytes(p.read_bytes())
    return out


def emit_telemetry(
    telemetry_path: Path,
    *,
    job_id: str,
    generation: int,
    heartbeat_at: int,
    progress_at: int,
    deadline_at: int,
    state: str,
) -> dict[str, Any]:
    """Append one synthetic telemetry record matching HQ's evaluator schema."""
    rec = {
        "job_id": str(job_id),
        "generation": int(generation),
        "heartbeat_at": int(heartbeat_at),
        "progress_at": int(progress_at),
        "deadline_at": int(deadline_at),
        "state": str(state),
    }
    telemetry_path.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(rec, sort_keys=True) + "\n"
    fd = os.open(str(telemetry_path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
    try:
        os.write(fd, line.encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)
    return rec


def call_local_qwen_agent(
    prompt: str,
    idem_key: str,
    timeout_s: int = 180,
    *,
    agent_url: str = DEFAULT_AGENT_URL,
    agent_token_file: str = "/etc/sovworks/agent_token_neon",
) -> dict[str, Any]:
    """Invoke local-only Qwen via sov-agent and verify strict local attestation (zero external fallback)."""
    token = Path(agent_token_file).read_text(encoding="utf-8").strip()
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    body = json.dumps(
        {
            "schema_version": 1,
            "idempotency_key": idem_key,
            "select": {"client": LOCAL_CLIENT, "model": LOCAL_MODEL},
            "wait_s": 55,
            "timeout_s": timeout_s,
            "prompt": prompt,
        }
    ).encode("utf-8")
    req = urllib.request.Request(f"{agent_url.rstrip('/')}/v1/calls", data=body, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=70) as resp:
        run = json.loads(resp.read().decode("utf-8"))
    call_id = str(run["id"])
    deadline = time.time() + timeout_s + 20
    while run.get("state") in ("queued", "running"):
        if time.time() > deadline:
            raise TimeoutError(f"sov_agent_call_timeout:{call_id}")
        time.sleep(1.0)
        poll_req = urllib.request.Request(
            f"{agent_url.rstrip('/')}/v1/calls/{call_id}",
            headers={"Authorization": f"Bearer {token}"},
        )
        with urllib.request.urlopen(poll_req, timeout=15) as resp:
            run = json.loads(resp.read().decode("utf-8"))
    att_req = urllib.request.Request(
        f"{agent_url.rstrip('/')}/v1/calls/{call_id}/attestation",
        headers={"Authorization": f"Bearer {token}"},
    )
    with urllib.request.urlopen(att_req, timeout=15) as resp:
        att = json.loads(resp.read().decode("utf-8"))
    if att.get("lane_key") != EXPECTED_LANE_KEY or att.get("family") != "local":
        raise RuntimeError(f"non_local_route_detected:{att.get('lane_key')}:{att.get('family')}")
    if run.get("state") != "done":
        raise RuntimeError(f"sov_agent_call_failed:{call_id}:{run.get('state')}:{run.get('error')}")
    return {
        "call_id": call_id,
        "lane_key": str(att["lane_key"]),
        "family": str(att["family"]),
        "answer": str(run.get("answer") or ""),
        "input_tokens": int(run.get("input_tokens") or 0),
        "output_tokens": int(run.get("output_tokens") or 0),
    }


def extract_json_action(raw: str) -> dict[str, Any]:
    """Extract a single JSON object action from model output."""
    text = re.sub(r"<think>.*?</think>", "", str(raw or ""), flags=re.DOTALL).strip()
    fence = re.search(r"```(?:json)?\s*(\{.*\})\s*```", text, flags=re.DOTALL)
    if fence:
        parsed = json.loads(fence.group(1))
        if isinstance(parsed, dict):
            return parsed
    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end > start:
        parsed = json.loads(text[start : end + 1])
        if isinstance(parsed, dict):
            return parsed
    raise ValueError("no_json_object_found")


class ScopedBoundedTools:
    """Repo-confined tool executor with immutable protected-file enforcement."""

    def __init__(self, repo_dir: Path, *, protected: tuple[str, ...], target_test_file: str) -> None:
        self.repo_dir = repo_dir.resolve()
        self.protected = set(protected)
        self.target_test_file = target_test_file.strip().lstrip("./")
        self.protected_hashes = {
            rel: _sha256_bytes((self.repo_dir / rel).read_bytes())
            for rel in sorted(self.protected)
            if (self.repo_dir / rel).is_file()
        }

    def _safe_path(self, rel: str) -> tuple[str, Path]:
        clean = str(rel or "").strip().lstrip("./")
        if not clean or clean.startswith("/") or ".." in Path(clean).parts or ".git" in Path(clean).parts:
            raise ValueError(f"path_outside_repo:{rel}")
        target = (self.repo_dir / clean).resolve()
        target.relative_to(self.repo_dir)
        return clean, target

    def assert_protected_intact(self) -> None:
        for rel, expected in self.protected_hashes.items():
            p = self.repo_dir / rel
            if not p.is_file() or _sha256_bytes(p.read_bytes()) != expected:
                raise RuntimeError(f"protected_file_tampered:{rel}")

    def run_unittest(self, argv: list[str] | None = None) -> dict[str, Any]:
        cmd = argv or ["python3", "-B", "-m", "unittest", "discover", "-s", "tests", "-v"]
        if not isinstance(cmd, list) or not cmd or not all(isinstance(x, str) for x in cmd):
            return {"ok": False, "error": "invalid_argv"}
        if cmd[0] not in ("python3", "python"):
            return {"ok": False, "error": f"disallowed_command:{cmd[0]}"}
        stripped = [a for a in cmd[1:] if a != "-B"]
        if len(stripped) < 2 or stripped[:2] != ["-m", "unittest"]:
            return {"ok": False, "error": "only_python_unittest_allowed"}
        run_argv = [sys.executable, "-B", *stripped]
        env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE": "1", "LANG": "C.UTF-8"}
        proc = subprocess.run(run_argv, cwd=str(self.repo_dir), env=env, capture_output=True, text=True, timeout=20, check=False)
        m = re.search(r"Ran (\d+) tests?", proc.stderr + "\n" + proc.stdout)
        return {
            "ok": proc.returncode == 0,
            "returncode": proc.returncode,
            "tests_ran": int(m.group(1)) if m else 0,
            "stdout": proc.stdout[-3000:],
            "stderr": proc.stderr[-3000:],
        }

    def execute_read_only(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        if name == "list_files":
            return {"ok": True, "files": sorted(snapshot_repo_hashes(self.repo_dir).keys())}
        if name == "read_file":
            rel, target = self._safe_path(str(args.get("path") or ""))
            if not target.is_file():
                return {"ok": False, "error": f"not_found:{rel}"}
            return {"ok": True, "path": rel, "content": target.read_text(encoding="utf-8")}
        if name == "run_tests":
            raw_argv = args.get("argv")
            return self.run_unittest(raw_argv if isinstance(raw_argv, list) else None)
        if name == "finish":
            return self._verify_finish(str(args.get("summary") or ""))
        return {"ok": False, "error": f"unknown_tool:{name}"}

    def execute_write(self, args: dict[str, Any]) -> dict[str, Any]:
        rel, target = self._safe_path(str(args.get("path") or ""))
        if rel in self.protected:
            return {"ok": False, "error": f"protected_file_immutable:{rel}"}
        if rel != self.target_test_file:
            return {"ok": False, "error": f"only_target_test_file_writable:{self.target_test_file}"}
        content = args.get("content")
        if not isinstance(content, str):
            return {"ok": False, "error": "content_must_be_string"}
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_suffix(target.suffix + ".tmp")
        tmp.write_text(content, encoding="utf-8")
        os.replace(tmp, target)
        return {"ok": True, "path": rel, "bytes": len(content.encode("utf-8")), "sha256": _sha256_bytes(content.encode("utf-8"))}

    def _verify_finish(self, summary: str) -> dict[str, Any]:
        self.assert_protected_intact()
        target = self.repo_dir / self.target_test_file
        if not target.is_file():
            return {"ok": False, "finished": False, "error": f"missing_target_test_file:{self.target_test_file}"}
        res = self.run_unittest()
        if not res["ok"]:
            return {"ok": False, "finished": False, "error": "tests_failing", "test_result": res}
        if int(res.get("tests_ran", 0)) < 6:
            return {"ok": False, "finished": False, "error": f"insufficient_regression_tests:{res.get('tests_ran', 0)}", "test_result": res}
        return {"ok": True, "finished": True, "summary": summary, "test_result": res}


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


def _checkpoint_path(spec: BoundedJobSpec) -> Path:
    return Path(spec.checkpoint_dir) / f"{spec.job_id}.json"


def _load_or_init_checkpoint(spec: BoundedJobSpec, repo_dir: Path) -> dict[str, Any]:
    cp_path = _checkpoint_path(spec)
    if cp_path.is_file():
        return json.loads(cp_path.read_text(encoding="utf-8"))
    now = _epoch_s()
    state = {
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
        "usage": {
            "turns_used": 0,
            "tools_used": 0,
            "input_tokens": 0,
            "output_tokens": 0,
            "calls": [],
        },
        "effect_in_flight": None,
        "safe_checkpoint": {
            "turn": 0,
            "files_sha256": snapshot_repo_hashes(repo_dir),
        },
        "history": [],
        "telemetry": None,
        "result": None,
    }
    atomic_write_json(cp_path, state, mode=0o600)
    return state


def _persist_state(
    spec: BoundedJobSpec,
    state: dict[str, Any],
    *,
    progress: bool = False,
) -> dict[str, Any]:
    now = _epoch_s()
    prev_progress = int((state.get("telemetry") or {}).get("progress_at") or state["budget"]["started_at"])
    prog_at = now if progress else prev_progress
    tel = emit_telemetry(
        Path(spec.telemetry_path),
        job_id=spec.job_id,
        generation=int(state["generation"]),
        heartbeat_at=now,
        progress_at=prog_at,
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
    error: str = "",
    summary: str = "",
    test_result: dict[str, Any] | None = None,
    repo_dir: Path,
) -> dict[str, Any]:
    state["state"] = final_state
    tel = _persist_state(spec, state, progress=True)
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
            "call_count": len(state["usage"]["calls"]),
            "families": sorted({str(c.get("family") or "") for c in state["usage"]["calls"]}),
            "lane_keys": sorted({str(c.get("lane_key") or "") for c in state["usage"]["calls"]}),
        },
        "telemetry": tel,
        "summary": summary,
        "test_result": test_result,
        "repo_hashes": snapshot_repo_hashes(repo_dir),
        "error": error,
        "results": [test_result] if test_result else [],
        "meta": {
            "target_test_file": spec.target_test_file,
            "generation": int(state["generation"]),
            "state": final_state,
        },
    }
    state["result"] = result
    atomic_write_json(_checkpoint_path(spec), state, mode=0o600)
    return result


def run_bounded_coding_job(
    spec: BoundedJobSpec,
    *,
    model_caller: ModelCaller | None = None,
) -> dict[str, Any]:
    """Execute or safely recover one bounded local coding job with immutable budget and effect journal."""
    repo_dir = Path(spec.repo_path).resolve()
    if not repo_dir.is_dir():
        raise FileNotFoundError(f"repo_path_missing:{repo_dir}")

    state = _load_or_init_checkpoint(spec, repo_dir)

    # 1. Replay without duplicate effects if already terminal
    if state.get("state") in ("succeeded", "failed", "uncertain_stopped") and isinstance(state.get("result"), dict):
        return dict(state["result"])

    # 2. Increment worker generation (immutable budget & deadline preserved!)
    state["generation"] = int(state.get("generation", 0)) + 1

    # 3. Fail-closed check for uncertain effects on recovery
    in_flight = state.get("effect_in_flight")
    if in_flight is not None:
        err = f"uncertain_effect_in_flight:{in_flight.get('tool')}:{in_flight.get('path', '')}"
        return _finalize(spec, state, status="failed", final_state="uncertain_stopped", error=err, repo_dir=repo_dir)

    expected_hashes = (state.get("safe_checkpoint") or {}).get("files_sha256")
    current_hashes = snapshot_repo_hashes(repo_dir)
    if isinstance(expected_hashes, dict) and current_hashes != expected_hashes:
        return _finalize(
            spec,
            state,
            status="failed",
            final_state="uncertain_stopped",
            error="uncertain_workspace_drift_since_safe_checkpoint",
            repo_dir=repo_dir,
        )

    state["state"] = "running"
    _persist_state(spec, state, progress=False)

    tools = ScopedBoundedTools(repo_dir, protected=spec.protected_files, target_test_file=spec.target_test_file)
    caller: ModelCaller = model_caller or (
        lambda prompt, idem, timeout_s: call_local_qwen_agent(
            prompt, idem, timeout_s, agent_url=spec.agent_url, agent_token_file=spec.agent_token_file
        )
    )

    # Optional test-only interruption hook at a safe checkpoint (off unless env var is set)
    pause_turn_raw = os.environ.get("SOV_SG_H2_PAUSE_AFTER_TURN", "").strip()
    pause_turn = int(pause_turn_raw) if pause_turn_raw.isdigit() else 0
    pause_marker = os.environ.get("SOV_SG_H2_PAUSE_MARKER", "").strip()
    pause_gen_raw = os.environ.get("SOV_SG_H2_PAUSE_ONLY_GEN", "1").strip()
    pause_gen = int(pause_gen_raw) if pause_gen_raw.isdigit() else 1

    while True:
        now = _epoch_s()
        deadline_at = int(state["budget"]["deadline_at"])
        if now >= deadline_at:
            return _finalize(spec, state, status="failed", final_state="failed", error="budget_deadline_exceeded", repo_dir=repo_dir)
        if int(state["usage"]["turns_used"]) >= int(state["budget"]["max_turns"]):
            return _finalize(spec, state, status="failed", final_state="failed", error="budget_max_turns_exceeded", repo_dir=repo_dir)
        if int(state["usage"]["tools_used"]) >= int(state["budget"]["max_tools"]):
            return _finalize(spec, state, status="failed", final_state="failed", error="budget_max_tools_exceeded", repo_dir=repo_dir)

        turn_num = int(state["usage"]["turns_used"]) + 1
        prompt = _build_turn_prompt(spec, state)
        idem_key = f"{spec.job_id}:turn:{turn_num}"
        remaining_s = max(10, min(180, deadline_at - _epoch_s()))

        # Heartbeat before model call
        _persist_state(spec, state, progress=False)
        call_res = caller(prompt, idem_key, remaining_s)
        if str(call_res.get("family") or "") != "local":
            return _finalize(
                spec,
                state,
                status="failed",
                final_state="failed",
                error=f"non_local_model_rejected:{call_res.get('family')}",
                repo_dir=repo_dir,
            )

        state["usage"]["turns_used"] = turn_num
        state["usage"]["input_tokens"] += int(call_res.get("input_tokens") or 0)
        state["usage"]["output_tokens"] += int(call_res.get("output_tokens") or 0)
        state["usage"]["calls"].append(
            {
                "turn": turn_num,
                "generation": int(state["generation"]),
                "call_id": str(call_res.get("call_id") or ""),
                "lane_key": str(call_res.get("lane_key") or ""),
                "family": str(call_res.get("family") or ""),
            }
        )

        try:
            action = extract_json_action(str(call_res.get("answer") or ""))
            tool_name = str(action.get("tool") or "").strip()
            raw_args = action.get("args")
            tool_args: dict[str, Any] = raw_args if isinstance(raw_args, dict) else {}
        except Exception as exc:  # noqa: BLE001
            state["history"].append({"turn": turn_num, "error": f"invalid_json_action:{exc}"})
            state["safe_checkpoint"] = {"turn": turn_num, "files_sha256": snapshot_repo_hashes(repo_dir)}
            _persist_state(spec, state, progress=True)
            continue

        if int(state["usage"]["tools_used"]) + 1 > int(state["budget"]["max_tools"]):
            return _finalize(spec, state, status="failed", final_state="failed", error="budget_max_tools_exceeded", repo_dir=repo_dir)

        state["usage"]["tools_used"] = int(state["usage"]["tools_used"]) + 1

        if tool_name == "write_file":
            # Write-ahead effect journal BEFORE mutating disk
            state["effect_in_flight"] = {
                "turn": turn_num,
                "generation": int(state["generation"]),
                "tool": "write_file",
                "path": str(tool_args.get("path") or ""),
                "started_at": _epoch_s(),
            }
            atomic_write_json(_checkpoint_path(spec), state, mode=0o600)
            tool_res = tools.execute_write(tool_args)
            # Clear effect_in_flight atomically with new safe_checkpoint hashes
            state["effect_in_flight"] = None
            state["safe_checkpoint"] = {"turn": turn_num, "files_sha256": snapshot_repo_hashes(repo_dir)}
        else:
            tool_res = tools.execute_read_only(tool_name, tool_args)
            state["safe_checkpoint"] = {"turn": turn_num, "files_sha256": snapshot_repo_hashes(repo_dir)}

        state["history"].append(
            {
                "turn": turn_num,
                "generation": int(state["generation"]),
                "tool": tool_name,
                "args": {k: (f"<{len(v)} chars>" if k == "content" and isinstance(v, str) else v) for k, v in tool_args.items()},
                "result": tool_res,
            }
        )
        _persist_state(spec, state, progress=True)

        if tool_name == "finish" and tool_res.get("finished"):
            return _finalize(
                spec,
                state,
                status="succeeded",
                final_state="succeeded",
                summary=str(tool_res.get("summary") or ""),
                test_result=tool_res.get("test_result") if isinstance(tool_res.get("test_result"), dict) else None,
                repo_dir=repo_dir,
            )

        # Safe-checkpoint pause hook for OS-level SIGKILL interruption testing
        if pause_turn > 0 and turn_num == pause_turn and int(state["generation"]) == pause_gen:
            if pause_marker:
                Path(pause_marker).write_text(
                    json.dumps({"pid": os.getpid(), "turn": turn_num, "generation": int(state["generation"])}),
                    encoding="utf-8",
                )
            time.sleep(30.0)
