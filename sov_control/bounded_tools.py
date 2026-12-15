"""Repo-confined tools, telemetry emission, and local-only Qwen client for bounded coding jobs."""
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

from .models import validate_identifier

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

    def canonical_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"))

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


def sha256_bytes(data: bytes) -> str:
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
        out[str(p.relative_to(root))] = sha256_bytes(p.read_bytes())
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
    """Append one synthetic telemetry record matching the 6-field UTC epoch schema."""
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


def _agent_json_request(
    url: str,
    token: str,
    payload: dict[str, Any] | None = None,
    *,
    timeout: float = 15.0,
) -> dict[str, Any]:
    headers = {"Authorization": f"Bearer {token}"}
    data = None
    method = "GET"
    if payload is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(payload).encode("utf-8")
        method = "POST"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=max(0.5, float(timeout))) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _remaining_timeout(deadline: float, cap: float, err_msg: str) -> float:
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError(err_msg)
    return min(cap, left)


def call_local_qwen_agent(
    prompt: str,
    idem_key: str,
    timeout_s: int = 180,
    *,
    agent_url: str = DEFAULT_AGENT_URL,
    agent_token_file: str = "/etc/sovworks/agent_token_neon",
) -> dict[str, Any]:
    """Invoke local-only Qwen via sov-agent capped strictly to timeout_s."""
    if int(timeout_s) <= 0:
        raise TimeoutError("budget_deadline_exceeded")
    deadline = time.monotonic() + float(timeout_s)
    token = Path(agent_token_file).read_text(encoding="utf-8").strip()
    base = agent_url.rstrip("/")
    wait_s = max(1, min(55, int(timeout_s)))
    payload = {
        "schema_version": 1,
        "idempotency_key": idem_key,
        "select": {"client": LOCAL_CLIENT, "model": LOCAL_MODEL},
        "wait_s": wait_s,
        "timeout_s": int(timeout_s),
        "prompt": prompt,
    }
    post_t = _remaining_timeout(deadline, float(wait_s) + 15.0, "sov_agent_post_timeout")
    run = _agent_json_request(f"{base}/v1/calls", token, payload, timeout=post_t)
    call_id = str(run["id"])
    while run.get("state") in ("queued", "running"):
        sleep_s = _remaining_timeout(deadline, 1.0, f"sov_agent_call_timeout:{call_id}")
        time.sleep(sleep_s)
        poll_t = _remaining_timeout(deadline, 15.0, f"sov_agent_call_timeout:{call_id}")
        run = _agent_json_request(f"{base}/v1/calls/{call_id}", token, timeout=poll_t)
    att_t = _remaining_timeout(deadline, 15.0, f"sov_agent_attestation_timeout:{call_id}")
    att = _agent_json_request(f"{base}/v1/calls/{call_id}/attestation", token, timeout=att_t)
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
    candidate = fence.group(1) if fence else None
    if candidate is None:
        start, end = text.find("{"), text.rfind("}")
        candidate = text[start : end + 1] if start != -1 and end > start else None
    if candidate is not None:
        parsed = json.loads(candidate)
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
            rel: sha256_bytes((self.repo_dir / rel).read_bytes())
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
            if not p.is_file() or sha256_bytes(p.read_bytes()) != expected:
                raise RuntimeError(f"protected_file_tampered:{rel}")

    def run_unittest(self, argv: list[str] | None = None, *, timeout_s: float = 20.0) -> dict[str, Any]:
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
        capped = max(0.5, min(20.0, float(timeout_s)))
        try:
            proc = subprocess.run(run_argv, cwd=str(self.repo_dir), env=env, capture_output=True, text=True, timeout=capped, check=False)
        except subprocess.TimeoutExpired:
            return {"ok": False, "returncode": -1, "tests_ran": 0, "error": "unittest_timeout"}
        m = re.search(r"Ran (\d+) tests?", proc.stderr + "\n" + proc.stdout)
        return {
            "ok": proc.returncode == 0,
            "returncode": proc.returncode,
            "tests_ran": int(m.group(1)) if m else 0,
            "stdout": proc.stdout[-3000:],
            "stderr": proc.stderr[-3000:],
        }

    def execute_read_only(self, name: str, args: dict[str, Any], *, timeout_s: float = 20.0) -> dict[str, Any]:
        if name == "list_files":
            return {"ok": True, "files": sorted(snapshot_repo_hashes(self.repo_dir).keys())}
        if name == "read_file":
            rel, target = self._safe_path(str(args.get("path") or ""))
            if not target.is_file():
                return {"ok": False, "error": f"not_found:{rel}"}
            return {"ok": True, "path": rel, "content": target.read_text(encoding="utf-8")}
        if name == "run_tests":
            raw_argv = args.get("argv")
            return self.run_unittest(raw_argv if isinstance(raw_argv, list) else None, timeout_s=timeout_s)
        if name == "finish":
            return self._verify_finish(str(args.get("summary") or ""), timeout_s=timeout_s)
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
        return {"ok": True, "path": rel, "bytes": len(content.encode("utf-8")), "sha256": sha256_bytes(content.encode("utf-8"))}

    def _verify_finish(self, summary: str, *, timeout_s: float = 20.0) -> dict[str, Any]:
        self.assert_protected_intact()
        target = self.repo_dir / self.target_test_file
        if not target.is_file():
            return {"ok": False, "finished": False, "error": f"missing_target_test_file:{self.target_test_file}"}
        res = self.run_unittest(timeout_s=timeout_s)
        self.assert_protected_intact()
        if not res["ok"]:
            return {"ok": False, "finished": False, "error": "tests_failing", "test_result": res}
        if int(res.get("tests_ran", 0)) < 6:
            return {"ok": False, "finished": False, "error": f"insufficient_regression_tests:{res.get('tests_ran', 0)}", "test_result": res}
        return {"ok": True, "finished": True, "summary": summary, "test_result": res}
