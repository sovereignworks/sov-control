"""Offline tests for same-key changed-payload rejection and multi-client duplicate submission."""
from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any

from sov_control.bounded_worker import BoundedJobSpec, enqueue_bounded_coding_job
from sov_control.models import RailViolation

_HAS_DBOS = (
    importlib.util.find_spec("dbos") is not None
    and importlib.util.find_spec("sov_workflow.runtime") is not None
)

_SYNTH_MOD = (
    "class Adder:\n"
    "    def add(self, a: int, b: int) -> int:\n"
    "        return a + b\n"
)
_SMOKE = (
    "import unittest\n"
    "from adder import Adder\n"
    "class TestSmoke(unittest.TestCase):\n"
    "    def test_add(self): self.assertEqual(Adder().add(1, 2), 3)\n"
)
_REGR = (
    "import unittest\n"
    "from adder import Adder\n"
    "class TestRegr(unittest.TestCase):\n"
    "    def test_1(self): self.assertEqual(Adder().add(0, 0), 0)\n"
    "    def test_2(self): self.assertEqual(Adder().add(-1, 1), 0)\n"
    "    def test_3(self): self.assertEqual(Adder().add(2, 3), 5)\n"
    "    def test_4(self): self.assertEqual(Adder().add(10, -4), 6)\n"
    "    def test_5(self): self.assertEqual(Adder().add(-5, -5), -10)\n"
    "    def test_6(self): self.assertEqual(Adder().add(100, 23), 123)\n"
)


def _spec(root: Path, job_id: str, *, task_spec: str = "task v1", max_turns: int = 20) -> BoundedJobSpec:
    repo = root / "repo"
    (repo / "tests").mkdir(parents=True, exist_ok=True)
    (repo / "adder.py").write_text(_SYNTH_MOD, encoding="utf-8")
    (repo / "tests" / "test_smoke.py").write_text(_SMOKE, encoding="utf-8")
    return BoundedJobSpec(
        job_id=job_id,
        program="SGH2",
        repo_path=str(repo),
        task_spec=task_spec,
        target_test_file="tests/test_adder_regressions.py",
        protected_files=("adder.py", "tests/test_smoke.py"),
        checkpoint_dir=str(root / "checkpoints"),
        telemetry_path=str(root / "telemetry.jsonl"),
        max_turns=max_turns,
        max_tools=80,
        max_seconds=1800,
    )


class _FakeWF:
    def __init__(self, spec_dict: dict[str, Any], status: str = "ENQUEUED", name: str = "sov_control_bounded_coding_workflow") -> None:
        self.name = name
        self.status = status
        self.input = {"args": (spec_dict,), "kwargs": {}}


class _FakeDBOS:
    def __init__(self) -> None:
        self.rows: dict[str, _FakeWF] = {}

    def list_workflows(self, *, workflow_ids: list[str], load_input: bool = False, load_output: bool = False) -> list[_FakeWF]:
        del load_input, load_output
        return [self.rows[wid] for wid in workflow_ids if wid in self.rows]


class _FakeRuntime:
    def __init__(self, dbos: _FakeDBOS) -> None:
        self.dbos = dbos
        self.enqueued = 0

    def enqueue_partitioned(self, queue_name: str, fn: Any, spec_dict: dict[str, Any], *, partition_key: str, workflow_id: str) -> None:
        del queue_name, fn, partition_key
        if workflow_id in self.dbos.rows:
            raise RuntimeError("duplicate_workflow_id")
        self.enqueued += 1
        self.dbos.rows[workflow_id] = _FakeWF(spec_dict)


class _FakeControl:
    def __init__(self, audit_path: Path) -> None:
        self.audit_path = audit_path


class _FakeBackend:
    def __init__(self, root: Path) -> None:
        self._dbos = _FakeDBOS()
        self._wf_rt = _FakeRuntime(self._dbos)
        self._workflows = {"bounded_coding": object()}
        self._enqueue_lock = threading.Lock()
        self.control = _FakeControl(root / "audit.jsonl")

    def get_job(self, job_id: str) -> dict[str, Any] | None:
        wf = self._dbos.rows.get(job_id)
        return {"job_id": job_id, "status": wf.status} if wf else None


class TestDedupAndConflictUnit(unittest.TestCase):
    def test_same_key_identical_payload_dedups_and_changed_payload_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            be = _FakeBackend(root)
            s1 = _spec(root, "sg_h2_unit_key", task_spec="original task")
            r1 = enqueue_bounded_coding_job(be, s1, "control_jobs")
            self.assertFalse(r1["deduplicated"])
            self.assertEqual(be._wf_rt.enqueued, 1)

            # Same key + identical payload -> deduplicated cleanly
            r2 = enqueue_bounded_coding_job(be, s1, "control_jobs")
            self.assertTrue(r2["deduplicated"])
            self.assertEqual(be._wf_rt.enqueued, 1)

            # Same key + changed task_spec -> fails closed
            s_diff_task = _spec(root, "sg_h2_unit_key", task_spec="tampered task")
            with self.assertRaises(RailViolation) as ctx1:
                enqueue_bounded_coding_job(be, s_diff_task, "control_jobs")
            self.assertEqual(ctx1.exception.code, "job_id_payload_mismatch")

            # Same key + changed budget -> fails closed
            s_diff_budget = _spec(root, "sg_h2_unit_key", task_spec="original task", max_turns=10)
            with self.assertRaises(RailViolation) as ctx2:
                enqueue_bounded_coding_job(be, s_diff_budget, "control_jobs")
            self.assertEqual(ctx2.exception.code, "job_id_payload_mismatch")
            self.assertEqual(be._wf_rt.enqueued, 1)


@unittest.skipUnless(_HAS_DBOS, "dbos and sov_workflow.runtime required for multi-client DBOS tests")
class TestMultiClientDedupAndConflictDBOS(unittest.TestCase):
    def test_duplicate_across_clients_and_same_key_changed_payload_offline(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            db_path = root / "control_dbos.sqlite"
            spec_a = _spec(root, "sg_h2_multiclient_1", task_spec="add regressions v1")
            spec_changed = _spec(root, "sg_h2_multiclient_1", task_spec="add regressions v2_CHANGED")
            (root / "spec_a.json").write_text(json.dumps(spec_a.to_dict()), encoding="utf-8")
            (root / "spec_b.json").write_text(json.dumps(spec_changed.to_dict()), encoding="utf-8")

            driver = root / "mc_driver.py"
            driver.write_text(
                f"""import json, os, pathlib, sys, time
from sov_control.bounded_worker import BoundedJobSpec
from sov_control.clients import BundleGallery, ContractInspector
from sov_control.models import RailViolation
from sov_control.state_machine import ControlPlane
from sov_control.workflow_backend import DBOSControlBackend

REGR = {json.dumps(_REGR)}
ACTIONS = [
    {{"tool": "write_file", "args": {{"path": "tests/test_adder_regressions.py", "content": REGR}}}},
    {{"tool": "run_tests", "args": {{"argv": ["python3", "-B", "-m", "unittest", "discover", "-s", "tests", "-v"]}}}},
    {{"tool": "finish", "args": {{"summary": "ok"}}}},
]
def _caller(prompt, idem, timeout_s):
    del prompt, timeout_s
    t = int(idem.rsplit(":", 1)[-1])
    return {{"call_id": f"c{{t}}", "lane_key": "local/aule-llama/qwen4-35b-a3b", "family": "local", "answer": json.dumps(ACTIONS[min(t - 1, 2)]), "input_tokens": 10, "output_tokens": 10}}
class _A:
    def rpc(self, op, **kw): return []
def _be(r, db, wm):
    p = pathlib.Path(r)
    for d in ("oracles", "bundles", "state"): (p / d).mkdir(exist_ok=True)
    ctrl = ControlPlane(state_dir=p / "state", agile=_A(), agile_human=_A(), contracts=ContractInspector(p / "oracles"), gallery=BundleGallery(p / "bundles", "http://127.0.0.1"))
    be = DBOSControlBackend(dsn=f"sqlite:///{{db}}", control=ctrl, stage_runner=lambda s, pr: {{"ok": True}}, agent_token_file="/dev/null", agile_token_file="/dev/null", app_version="sg-h2-mc-v1", worker_mode=wm, executor_id="local" if wm else None)
    if wm: be.attach_bounded_coding_caller(_caller)
    return be

mode, rdir, dbf, spath, opath = sys.argv[1:6]
spec = BoundedJobSpec.from_dict(json.loads(pathlib.Path(spath).read_text()))
if mode == "submit":
    be = _be(rdir, dbf, False)
    try:
        res = {{"ok": True, "enqueued": be.enqueue_bounded_coding(spec)}}
    except RailViolation as exc:
        res = {{"ok": False, "code": exc.code, "message": str(exc)}}
    be.shutdown()
    pathlib.Path(opath).write_text(json.dumps(res))
elif mode == "worker":
    be = _be(rdir, dbf, True)
    dl = time.time() + 30.0
    while time.time() < dl:
        job = be.get_job(spec.job_id)
        if job and job.get("status") in ("succeeded", "failed"):
            pathlib.Path(opath).write_text(json.dumps({{"job": job}}))
            break
        time.sleep(0.2)
    be.shutdown()
""",
                encoding="utf-8",
            )
            env = {**os.environ, "PYTHONPATH": f"{repo_root}:{os.environ.get('PYTHONPATH', '')}".rstrip(":")}

            def _run(mode: str, sp: Path, out: Path) -> subprocess.Popen[bytes]:
                return subprocess.Popen(
                    [sys.executable, str(driver), mode, str(root), str(db_path), str(sp), str(out)],
                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    start_new_session=True, env=env,
                )

            # 1. Client A submits original payload -> ENQUEUED
            out_a = root / "out_a.json"
            self.assertEqual(_run("submit", root / "spec_a.json", out_a).wait(timeout=20), 0)
            res_a = json.loads(out_a.read_text(encoding="utf-8"))
            self.assertTrue(res_a["ok"])
            self.assertFalse(res_a["enqueued"]["deduplicated"])

            # 2. Separate Client B submits duplicate identical payload -> deduplicated=True
            out_b = root / "out_b.json"
            self.assertEqual(_run("submit", root / "spec_a.json", out_b).wait(timeout=20), 0)
            res_b = json.loads(out_b.read_text(encoding="utf-8"))
            self.assertTrue(res_b["ok"])
            self.assertTrue(res_b["enqueued"]["deduplicated"])

            # 3. Separate Client C submits same job_id with CHANGED payload -> fails closed!
            out_c = root / "out_c.json"
            self.assertEqual(_run("submit", root / "spec_b.json", out_c).wait(timeout=20), 0)
            res_c = json.loads(out_c.read_text(encoding="utf-8"))
            self.assertFalse(res_c["ok"])
            self.assertEqual(res_c["code"], "job_id_payload_mismatch")

            # 4. Detached worker executes the single queued job strictly ONCE
            out_w = root / "out_w.json"
            self.assertEqual(_run("worker", root / "spec_a.json", out_w).wait(timeout=30), 0)
            job = json.loads(out_w.read_text(encoding="utf-8"))["job"]
            self.assertEqual(job["status"], "succeeded")
            self.assertEqual(job["usage"]["turns_used"], 3)

            # 5. Post-completion Client D with changed payload STILL fails closed
            out_d = root / "out_d.json"
            self.assertEqual(_run("submit", root / "spec_b.json", out_d).wait(timeout=20), 0)
            res_d = json.loads(out_d.read_text(encoding="utf-8"))
            self.assertFalse(res_d["ok"])
            self.assertEqual(res_d["code"], "job_id_payload_mismatch")
