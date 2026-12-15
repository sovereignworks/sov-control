"""Isolated SG-H2 tests for SOV-Control DBOS queue bounded local worker integration."""
from __future__ import annotations

import importlib.util
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any

from sov_control.bounded_worker import (
    BoundedJobSpec,
    run_bounded_coding_job,
    snapshot_repo_hashes,
)
from sov_control.models import atomic_write_json

_HAS_DBOS = (
    importlib.util.find_spec("dbos") is not None
    and importlib.util.find_spec("sov_workflow.runtime") is not None
)

_SYNTH_MODULE = '''"""Synthetic sliding-window rate limiter module for SG-H2."""
from __future__ import annotations

from collections import deque


class RateWindowLimiter:
    """Sliding-window quota limiter keyed by caller ID."""

    def __init__(self, limit: int, window_s: float) -> None:
        if limit <= 0:
            raise ValueError("limit_must_be_positive")
        if window_s <= 0:
            raise ValueError("window_must_be_positive")
        self.limit = int(limit)
        self.window_s = float(window_s)
        self._events: dict[str, deque[float]] = {}

    def _evict(self, key: str, now_s: float) -> deque[float]:
        q = self._events.setdefault(key, deque())
        cutoff = now_s - self.window_s
        while q and q[0] <= cutoff:
            q.popleft()
        return q

    def allow(self, key: str, now_s: float, cost: int = 1) -> bool:
        if not isinstance(key, str) or not key:
            raise ValueError("key_must_be_nonempty")
        if cost <= 0:
            raise ValueError("cost_must_be_positive")
        q = self._evict(key, float(now_s))
        if len(q) + cost > self.limit:
            return False
        for _ in range(cost):
            q.append(float(now_s))
        return True

    def remaining(self, key: str, now_s: float) -> int:
        if key not in self._events:
            return self.limit
        q = self._evict(key, float(now_s))
        return max(0, self.limit - len(q))

    def reset(self, key: str) -> None:
        self._events.pop(key, None)

    def prune_expired(self, now_s: float) -> int:
        removed = 0
        for key in list(self._events):
            q = self._evict(key, float(now_s))
            if not q:
                del self._events[key]
                removed += 1
        return removed
'''

_SMOKE_TEST = '''import unittest
from rate_window import RateWindowLimiter


class TestRateWindowSmoke(unittest.TestCase):
    def test_basic_allow(self) -> None:
        lim = RateWindowLimiter(limit=2, window_s=10.0)
        self.assertTrue(lim.allow("a", 0.0))
        self.assertEqual(lim.remaining("a", 0.0), 1)
'''

_REGRESSION_SUITE = '''import unittest
from rate_window import RateWindowLimiter


class TestRateWindowRegressions(unittest.TestCase):
    def test_rejects_invalid_config(self) -> None:
        with self.assertRaises(ValueError):
            RateWindowLimiter(limit=0, window_s=1.0)
        with self.assertRaises(ValueError):
            RateWindowLimiter(limit=1, window_s=0.0)

    def test_enforces_burst_limit_and_boundary_expiry(self) -> None:
        lim = RateWindowLimiter(limit=2, window_s=5.0)
        self.assertTrue(lim.allow("u1", 10.0))
        self.assertTrue(lim.allow("u1", 12.0))
        self.assertFalse(lim.allow("u1", 14.9))
        self.assertTrue(lim.allow("u1", 15.0))

    def test_cost_and_validation(self) -> None:
        lim = RateWindowLimiter(limit=3, window_s=10.0)
        self.assertTrue(lim.allow("u1", 0.0, cost=2))
        self.assertFalse(lim.allow("u1", 1.0, cost=2))
        self.assertTrue(lim.allow("u1", 1.0, cost=1))
        with self.assertRaises(ValueError):
            lim.allow("", 1.0)
        with self.assertRaises(ValueError):
            lim.allow("u1", 1.0, cost=0)

    def test_key_isolation_and_reset(self) -> None:
        lim = RateWindowLimiter(limit=1, window_s=10.0)
        self.assertTrue(lim.allow("a", 0.0))
        self.assertFalse(lim.allow("a", 1.0))
        self.assertTrue(lim.allow("b", 1.0))
        lim.reset("a")
        self.assertEqual(lim.remaining("a", 2.0), 1)

    def test_prune_expired(self) -> None:
        lim = RateWindowLimiter(limit=2, window_s=5.0)
        lim.allow("a", 0.0)
        lim.allow("b", 4.0)
        self.assertEqual(lim.prune_expired(5.0), 1)
        self.assertEqual(lim.remaining("b", 5.0), 1)
'''


def _create_synth_repo(repo_dir: Path) -> None:
    repo_dir.mkdir(parents=True, exist_ok=True)
    (repo_dir / "tests").mkdir(exist_ok=True)
    (repo_dir / "rate_window.py").write_text(_SYNTH_MODULE, encoding="utf-8")
    (repo_dir / "tests" / "test_smoke.py").write_text(_SMOKE_TEST, encoding="utf-8")


def _make_spec(root: Path, job_id: str) -> BoundedJobSpec:
    repo = root / "repo"
    _create_synth_repo(repo)
    return BoundedJobSpec(
        job_id=job_id,
        program="SGH2",
        repo_path=str(repo),
        task_spec="Write regression tests for rate_window.py in tests/test_rate_window_regressions.py.",
        target_test_file="tests/test_rate_window_regressions.py",
        protected_files=("rate_window.py", "tests/test_smoke.py"),
        checkpoint_dir=str(root / "checkpoints"),
        telemetry_path=str(root / "telemetry.jsonl"),
        max_turns=20,
        max_tools=80,
        max_seconds=1800,
    )


def _deterministic_caller_factory(calls_log: list[str]) -> Any:
    actions = [
        {"tool": "read_file", "args": {"path": "rate_window.py"}},
        {"tool": "write_file", "args": {"path": "tests/test_rate_window_regressions.py", "content": _REGRESSION_SUITE}},
        {"tool": "run_tests", "args": {"argv": ["python3", "-B", "-m", "unittest", "discover", "-s", "tests", "-v"]}},
        {"tool": "finish", "args": {"summary": "Added 5 regression tests covering rate_window edge cases."}},
    ]

    def _call(prompt: str, idem_key: str, timeout_s: int) -> dict[str, Any]:
        del prompt, timeout_s
        calls_log.append(idem_key)
        turn = int(idem_key.rsplit(":", 1)[-1])
        act = actions[min(turn - 1, len(actions) - 1)]
        return {
            "call_id": f"fake-{turn}",
            "lane_key": "local/aule-llama/qwen4-35b-a3b",
            "family": "local",
            "answer": json.dumps(act),
            "input_tokens": 100,
            "output_tokens": 50,
        }

    return _call


class TestBoundedWorkerUnit(unittest.TestCase):
    def test_telemetry_schema_and_replay_idempotency(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            spec = _make_spec(root, "sg_h2_unit_replay")
            calls: list[str] = []
            caller = _deterministic_caller_factory(calls)

            res1 = run_bounded_coding_job(spec, model_caller=caller)
            self.assertEqual(res1["status"], "succeeded")
            self.assertEqual(res1["state"], "succeeded")
            self.assertEqual(res1["generation"], 1)
            self.assertEqual(res1["usage"]["turns_used"], 4)
            self.assertEqual(len(calls), 4)
            hashes_after_1 = snapshot_repo_hashes(Path(spec.repo_path))

            # Replay must return identical result with zero extra model calls or mutations
            res2 = run_bounded_coding_job(spec, model_caller=caller)
            self.assertEqual(res2, res1)
            self.assertEqual(len(calls), 4)
            self.assertEqual(snapshot_repo_hashes(Path(spec.repo_path)), hashes_after_1)

            # Validate every telemetry record matches exact required schema
            lines = [json.loads(x) for x in Path(spec.telemetry_path).read_text(encoding="utf-8").splitlines() if x.strip()]
            self.assertGreaterEqual(len(lines), 4)
            deadlines = set()
            for rec in lines:
                self.assertEqual(
                    set(rec.keys()),
                    {"job_id", "generation", "heartbeat_at", "progress_at", "deadline_at", "state"},
                )
                self.assertEqual(rec["job_id"], "sg_h2_unit_replay")
                self.assertIsInstance(rec["heartbeat_at"], int)
                self.assertIsInstance(rec["progress_at"], int)
                self.assertIsInstance(rec["deadline_at"], int)
                deadlines.add(rec["deadline_at"])
            self.assertEqual(len(deadlines), 1)
            self.assertEqual(lines[-1]["state"], "succeeded")

    def test_stops_on_uncertain_effect_in_flight(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            spec = _make_spec(root, "sg_h2_uncertain_effect")
            cp = Path(spec.checkpoint_dir) / f"{spec.job_id}.json"
            now = int(time.time())
            atomic_write_json(
                cp,
                {
                    "job_id": spec.job_id,
                    "program": spec.program,
                    "generation": 1,
                    "state": "running",
                    "budget": {"max_turns": 20, "max_tools": 80, "max_seconds": 1800, "started_at": now, "deadline_at": now + 1800},
                    "usage": {"turns_used": 1, "tools_used": 1, "input_tokens": 50, "output_tokens": 20, "calls": []},
                    "effect_in_flight": {"turn": 2, "generation": 1, "tool": "write_file", "path": spec.target_test_file, "started_at": now},
                    "safe_checkpoint": {"turn": 1, "files_sha256": snapshot_repo_hashes(Path(spec.repo_path))},
                    "history": [],
                    "telemetry": None,
                    "result": None,
                },
                mode=0o600,
            )
            calls: list[str] = []
            res = run_bounded_coding_job(spec, model_caller=_deterministic_caller_factory(calls))
            self.assertEqual(res["status"], "failed")
            self.assertEqual(res["state"], "uncertain_stopped")
            self.assertIn("uncertain_effect_in_flight", res["error"])
            self.assertEqual(len(calls), 0)
            self.assertEqual(res["generation"], 2)
            self.assertEqual(res["budget"]["deadline_at"], now + 1800)

    def test_stops_on_uncertain_workspace_drift(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            spec = _make_spec(root, "sg_h2_uncertain_drift")
            cp = Path(spec.checkpoint_dir) / f"{spec.job_id}.json"
            now = int(time.time())
            atomic_write_json(
                cp,
                {
                    "job_id": spec.job_id,
                    "program": spec.program,
                    "generation": 1,
                    "state": "running",
                    "budget": {"max_turns": 20, "max_tools": 80, "max_seconds": 1800, "started_at": now, "deadline_at": now + 1800},
                    "usage": {"turns_used": 1, "tools_used": 1, "input_tokens": 50, "output_tokens": 20, "calls": []},
                    "effect_in_flight": None,
                    "safe_checkpoint": {"turn": 1, "files_sha256": snapshot_repo_hashes(Path(spec.repo_path))},
                    "history": [],
                    "telemetry": None,
                    "result": None,
                },
                mode=0o600,
            )
            # External unexpected disk drift before recovery
            (Path(spec.repo_path) / spec.target_test_file).write_text("# unexpected partial write\n", encoding="utf-8")
            calls: list[str] = []
            res = run_bounded_coding_job(spec, model_caller=_deterministic_caller_factory(calls))
            self.assertEqual(res["status"], "failed")
            self.assertEqual(res["state"], "uncertain_stopped")
            self.assertEqual(res["error"], "uncertain_workspace_drift_since_safe_checkpoint")
            self.assertEqual(len(calls), 0)

    def test_rejects_non_local_model_family(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            spec = _make_spec(root, "sg_h2_non_local")

            def _bad_caller(prompt: str, idem_key: str, timeout_s: int) -> dict[str, Any]:
                del prompt, idem_key, timeout_s
                return {"call_id": "x", "lane_key": "openai/gpt", "family": "openai", "answer": "{}"}

            res = run_bounded_coding_job(spec, model_caller=_bad_caller)
            self.assertEqual(res["status"], "failed")
            self.assertIn("non_local_model_rejected", res["error"])


@unittest.skipUnless(_HAS_DBOS, "dbos and sov_workflow.runtime required for detached Control queue integration test")
class TestDetachedControlQueueRecovery(unittest.TestCase):
    def test_detached_client_exit_sigkill_recovery_unchanged_budget_replay_and_fresh_read(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            spec = _make_spec(root, "sg_h2_dbos_e2e")
            db_path = root / "control_dbos.sqlite"
            spec_file = root / "spec.json"
            spec_file.write_text(json.dumps(spec.to_dict()), encoding="utf-8")
            marker = root / "paused_turn1.json"
            client_out = root / "client_evidence.json"
            reader_out = root / "fresh_read.json"
            replay_out = root / "replay_check.json"

            driver_py = root / "driver.py"
            driver_py.write_text(
                f"""import json, os, pathlib, sys, time
from sov_control.bounded_worker import BoundedJobSpec
from sov_control.clients import BundleGallery, ContractInspector
from sov_control.state_machine import ControlPlane
from sov_control.workflow_backend import DBOSControlBackend

REGRESSION = {json.dumps(_REGRESSION_SUITE)}
ACTIONS = [
    {{"tool": "read_file", "args": {{"path": "rate_window.py"}}}},
    {{"tool": "write_file", "args": {{"path": "tests/test_rate_window_regressions.py", "content": REGRESSION}}}},
    {{"tool": "run_tests", "args": {{"argv": ["python3", "-B", "-m", "unittest", "discover", "-s", "tests", "-v"]}}}},
    {{"tool": "finish", "args": {{"summary": "Detached DBOS Control queue recovery passed."}}}},
]

def _caller(prompt, idem_key, timeout_s):
    del prompt, timeout_s
    turn = int(idem_key.rsplit(":", 1)[-1])
    act = ACTIONS[min(turn - 1, len(ACTIONS) - 1)]
    return {{"call_id": f"det-{{turn}}", "lane_key": "local/aule-llama/qwen4-35b-a3b", "family": "local", "answer": json.dumps(act), "input_tokens": 80, "output_tokens": 40}}

class _DummyAgile:
    def rpc(self, op, **kw):
        return []

def _make_be(root_dir, db_file, worker_mode):
    r = pathlib.Path(root_dir)
    for d in ("oracles", "bundles", "state"):
        (r / d).mkdir(exist_ok=True)
    ctrl = ControlPlane(
        state_dir=r / "state", agile=_DummyAgile(), agile_human=_DummyAgile(),
        contracts=ContractInspector(r / "oracles"), gallery=BundleGallery(r / "bundles", "http://127.0.0.1"),
    )
    be = DBOSControlBackend(
        dsn=f"sqlite:///{{db_file}}",
        control=ctrl,
        stage_runner=lambda s, p: {{"ok": True}},
        agent_token_file="/dev/null",
        agile_token_file="/dev/null",
        app_version="sg-h2-test-v1",
        worker_mode=worker_mode,
        executor_id="local" if worker_mode else None,
    )
    if worker_mode:
        be.attach_bounded_coding_caller(_caller)
    return be

mode = sys.argv[1]
root_dir, db_file, spec_path, out_path = sys.argv[2:6]
spec = BoundedJobSpec.from_dict(json.loads(pathlib.Path(spec_path).read_text()))

if mode == "submit":
    be = _make_be(root_dir, db_file, worker_mode=False)
    enq = be.enqueue_bounded_coding(spec)
    be.shutdown()
    pathlib.Path(out_path).write_text(json.dumps({{
        "pid": os.getpid(),
        "sid": os.getsid(0),
        "tty_fd0": os.readlink("/proc/self/fd/0"),
        "tty_fd1": os.readlink("/proc/self/fd/1"),
        "tty_fd2": os.readlink("/proc/self/fd/2"),
        "enqueued": enq,
    }}))
elif mode == "worker":
    be = _make_be(root_dir, db_file, worker_mode=True)
    deadline = time.time() + 45.0
    while time.time() < deadline:
        job = be.get_job(spec.job_id)
        if job and job.get("status") in ("succeeded", "failed"):
            pathlib.Path(out_path).write_text(json.dumps({{"pid": os.getpid(), "job": job}}))
            break
        time.sleep(0.2)
    be.shutdown()
elif mode == "replay":
    be = _make_be(root_dir, db_file, worker_mode=False)
    res = be.enqueue_bounded_coding(spec)
    be.shutdown()
    pathlib.Path(out_path).write_text(json.dumps(res))
elif mode == "read":
    be = _make_be(root_dir, db_file, worker_mode=False)
    job = be.get_job(spec.job_id)
    be.shutdown()
    pathlib.Path(out_path).write_text(json.dumps({{"pid": os.getpid(), "job": job}}))
""",
                encoding="utf-8",
            )

            env = dict(os.environ)
            env["PYTHONPATH"] = f"{repo_root}:{env.get('PYTHONPATH', '')}".rstrip(":")

            # 1. Detached submitting client enqueues onto CONTROL_QUEUE_NAME and exits dead
            sub_proc = subprocess.Popen(
                [sys.executable, str(driver_py), "submit", str(root), str(db_path), str(spec_file), str(client_out)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
                env=env,
            )
            self.assertEqual(sub_proc.wait(timeout=20), 0)
            sub_info = json.loads(client_out.read_text(encoding="utf-8"))
            self.assertEqual(sub_info["tty_fd0"], "/dev/null")
            self.assertEqual(sub_info["tty_fd1"], "/dev/null")
            self.assertEqual(sub_info["tty_fd2"], "/dev/null")
            self.assertFalse(sub_info["enqueued"]["deduplicated"])

            # 2. Detached Worker 1 executes turn 1, commits safe checkpoint, and receives real SIGKILL
            env_w1 = {
                **env,
                "SOV_SG_H2_PAUSE_AFTER_TURN": "1",
                "SOV_SG_H2_PAUSE_MARKER": str(marker),
                "SOV_SG_H2_PAUSE_ONLY_GEN": "1",
            }
            w1_out = root / "w1_out.json"
            w1 = subprocess.Popen(
                [sys.executable, str(driver_py), "worker", str(root), str(db_path), str(spec_file), str(w1_out)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
                env=env_w1,
            )
            deadline = time.time() + 25.0
            while not marker.is_file() and time.time() < deadline:
                time.sleep(0.1)
            self.assertTrue(marker.is_file(), "Worker 1 did not reach safe checkpoint after turn 1")
            tty_w1 = subprocess.check_output(["ps", "-o", "tty=", "-p", str(w1.pid)], text=True).strip()
            self.assertEqual(tty_w1, "?")
            os.kill(w1.pid, signal.SIGKILL)
            w1.wait(timeout=10)

            cp_mid = json.loads((Path(spec.checkpoint_dir) / f"{spec.job_id}.json").read_text(encoding="utf-8"))
            self.assertEqual(cp_mid["generation"], 1)
            self.assertEqual(cp_mid["usage"]["turns_used"], 1)
            self.assertIsNone(cp_mid["effect_in_flight"])
            saved_deadline = int(cp_mid["budget"]["deadline_at"])

            # 3. Detached Worker 2 recovers same job_id with unchanged budget and finishes
            w2_out = root / "w2_out.json"
            w2 = subprocess.Popen(
                [sys.executable, str(driver_py), "worker", str(root), str(db_path), str(spec_file), str(w2_out)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
                env=env,
            )
            self.assertEqual(w2.wait(timeout=30), 0)
            self.assertTrue(w2_out.is_file())
            w2_job = json.loads(w2_out.read_text(encoding="utf-8"))["job"]
            self.assertEqual(w2_job["status"], "succeeded")
            self.assertEqual(w2_job["generation"], 2)
            self.assertEqual(w2_job["budget"]["deadline_at"], saved_deadline)
            self.assertEqual(w2_job["budget"]["max_turns"], 20)
            self.assertEqual(w2_job["budget"]["max_tools"], 80)
            self.assertEqual(w2_job["usage"]["turns_used"], 4)

            # 4. Replay without duplicate effects
            rep = subprocess.Popen(
                [sys.executable, str(driver_py), "replay", str(root), str(db_path), str(spec_file), str(replay_out)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
                env=env,
            )
            self.assertEqual(rep.wait(timeout=20), 0)
            rep_data = json.loads(replay_out.read_text(encoding="utf-8"))
            self.assertTrue(rep_data["deduplicated"])
            self.assertEqual(rep_data["job"]["usage"]["turns_used"], 4)

            # 5. Fresh-process retrieval by job_id
            rd = subprocess.Popen(
                [sys.executable, str(driver_py), "read", str(root), str(db_path), str(spec_file), str(reader_out)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
                env=env,
            )
            self.assertEqual(rd.wait(timeout=20), 0)
            fresh = json.loads(reader_out.read_text(encoding="utf-8"))
            self.assertEqual(fresh["job"]["job_id"], spec.job_id)
            self.assertEqual(fresh["job"]["status"], "succeeded")
            self.assertEqual(fresh["job"]["generation"], 2)
            self.assertEqual(fresh["job"]["budget"]["deadline_at"], saved_deadline)
