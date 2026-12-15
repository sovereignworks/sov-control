"""Deterministic regression tests for SG-H2 last-turn admission, tool limits, and wall-deadline caps."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from sov_control import bounded_tools, bounded_worker
from sov_control.bounded_worker import BoundedJobSpec, run_bounded_coding_job

_MOD = "def double(x: int) -> int:\n    return x * 2\n"
_SMOKE = (
    "import unittest\nfrom mod import double\n"
    "class TestSmoke(unittest.TestCase):\n"
    "    def test_0(self): self.assertEqual(double(1), 2)\n"
)
_REGR = (
    "import unittest\nfrom mod import double\n"
    "class TestRegr(unittest.TestCase):\n"
    "    def test_1(self): self.assertEqual(double(0), 0)\n"
    "    def test_2(self): self.assertEqual(double(-2), -4)\n"
    "    def test_3(self): self.assertEqual(double(3), 6)\n"
    "    def test_4(self): self.assertEqual(double(5), 10)\n"
    "    def test_5(self): self.assertEqual(double(10), 20)\n"
)


def _setup_spec(
    root: Path,
    job_id: str,
    *,
    max_turns: int = 20,
    max_tools: int = 80,
    max_seconds: int = 1800,
    seed_target: bool = False,
) -> BoundedJobSpec:
    repo = root / "repo"
    (repo / "tests").mkdir(parents=True, exist_ok=True)
    (repo / "mod.py").write_text(_MOD, encoding="utf-8")
    (repo / "tests" / "test_smoke.py").write_text(_SMOKE, encoding="utf-8")
    if seed_target:
        (repo / "tests" / "test_mod_regressions.py").write_text(_REGR, encoding="utf-8")
    return BoundedJobSpec(
        job_id=job_id,
        program="SGH2",
        repo_path=str(repo),
        task_spec="Write regression tests for mod.py.",
        target_test_file="tests/test_mod_regressions.py",
        protected_files=("mod.py", "tests/test_smoke.py"),
        checkpoint_dir=str(root / "checkpoints"),
        telemetry_path=str(root / "telemetry.jsonl"),
        max_turns=max_turns,
        max_tools=max_tools,
        max_seconds=max_seconds,
    )


def _local_resp(action: dict[str, Any], cid: str = "c1") -> dict[str, Any]:
    return {
        "call_id": cid,
        "lane_key": "local/aule-llama/qwen4-35b-a3b",
        "family": "local",
        "answer": json.dumps(action),
        "input_tokens": 20,
        "output_tokens": 10,
    }


class TestBoundedBudgetAndDeadlines(unittest.TestCase):
    def test_max_turns_one_successful_finish(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            spec = _setup_spec(Path(td), "sg_h2_max_turns_1_ok", max_turns=1, max_tools=1, seed_target=True)
            calls: list[int] = []

            def _caller(prompt: str, idem: str, timeout_s: int) -> dict[str, Any]:
                del prompt, idem
                calls.append(timeout_s)
                return _local_resp({"tool": "finish", "args": {"summary": "done in 1 turn"}})

            res = run_bounded_coding_job(spec, model_caller=_caller)
            self.assertEqual(res["status"], "succeeded", res)
            self.assertEqual(res["state"], "succeeded")
            self.assertEqual(res["error"], "")
            self.assertEqual(res["usage"]["turns_used"], 1)
            self.assertEqual(res["usage"]["tools_used"], 1)
            self.assertEqual(len(calls), 1)

    def test_extra_turn_denied_after_max_turns(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            spec = _setup_spec(Path(td), "sg_h2_extra_turn_denied", max_turns=1, max_tools=5)
            calls: list[str] = []

            def _caller(prompt: str, idem: str, timeout_s: int) -> dict[str, Any]:
                del prompt, timeout_s
                calls.append(idem)
                return _local_resp({"tool": "read_file", "args": {"path": "mod.py"}})

            res = run_bounded_coding_job(spec, model_caller=_caller)
            self.assertEqual(res["status"], "failed")
            self.assertEqual(res["error"], "budget_max_turns_exceeded")
            self.assertEqual(res["usage"]["turns_used"], 1)
            self.assertEqual(res["usage"]["tools_used"], 1)
            self.assertEqual(len(calls), 1)

    def test_tool_limit_preserves_exact_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            spec = _setup_spec(Path(td), "sg_h2_tool_limit", max_turns=5, max_tools=1)
            calls: list[str] = []

            def _caller(prompt: str, idem: str, timeout_s: int) -> dict[str, Any]:
                del prompt, timeout_s
                calls.append(idem)
                return _local_resp({"tool": "read_file", "args": {"path": "mod.py"}})

            res = run_bounded_coding_job(spec, model_caller=_caller)
            self.assertEqual(res["status"], "failed")
            self.assertEqual(res["error"], "budget_max_tools_exceeded")
            self.assertEqual(res["usage"]["turns_used"], 1)
            self.assertEqual(res["usage"]["tools_used"], 1)
            self.assertEqual(len(calls), 1)

    def test_late_model_response_at_expiry_fails_before_tool(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            spec = _setup_spec(root, "sg_h2_late_model_resp", max_turns=5, max_tools=5, max_seconds=30)
            clock = {"now": 1000}
            seen_timeouts: list[int] = []

            def _caller(prompt: str, idem: str, timeout_s: int) -> dict[str, Any]:
                del prompt, idem
                seen_timeouts.append(timeout_s)
                # Model response arrives right AT wall deadline (1030 == 1000 + 30)
                clock["now"] = 1030
                return _local_resp({"tool": "write_file", "args": {"path": spec.target_test_file, "content": _REGR}})

            with mock.patch.object(bounded_worker, "_epoch_s", side_effect=lambda: clock["now"]):
                res = run_bounded_coding_job(spec, model_caller=_caller)

            self.assertEqual(res["status"], "failed")
            self.assertEqual(res["error"], "budget_deadline_exceeded")
            self.assertEqual(seen_timeouts, [30])
            self.assertEqual(res["usage"]["turns_used"], 1)
            self.assertEqual(res["usage"]["tools_used"], 0)
            self.assertFalse((root / "repo" / spec.target_test_file).exists())

    def test_late_finish_at_expiry_fails_before_success(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            spec = _setup_spec(root, "sg_h2_late_finish", max_turns=5, max_tools=5, max_seconds=10, seed_target=True)
            clock = {"now": 2000}
            seen_tool_timeouts: list[float] = []
            orig_exec = bounded_tools.ScopedBoundedTools.execute_read_only

            def _slow_finish(self_tools: Any, name: str, args: dict[str, Any], *, timeout_s: float = 20.0) -> dict[str, Any]:
                seen_tool_timeouts.append(timeout_s)
                out = orig_exec(self_tools, name, args, timeout_s=timeout_s)
                # Finish tool completes at exact expiry (2010 == 2000 + 10)
                clock["now"] = 2010
                return out

            def _caller(prompt: str, idem: str, timeout_s: int) -> dict[str, Any]:
                del prompt, idem
                self.assertEqual(timeout_s, 4)
                return _local_resp({"tool": "finish", "args": {"summary": "late finish"}})

            # Advance clock to 2006 right before turn 1 (4s left)
            def _fake_epoch() -> int:
                return clock["now"]

            with (
                mock.patch.object(bounded_worker, "_epoch_s", side_effect=_fake_epoch),
                mock.patch.object(bounded_tools.ScopedBoundedTools, "execute_read_only", _slow_finish),
            ):
                # Prime checkpoint at t=2000 (deadline=2010), then advance to 2006 before run
                bounded_worker._load_or_init_checkpoint(spec, root / "repo")
                clock["now"] = 2006
                res = run_bounded_coding_job(spec, model_caller=_caller)

            self.assertEqual(res["status"], "failed")
            self.assertEqual(res["state"], "failed")
            self.assertEqual(res["error"], "budget_deadline_exceeded")
            self.assertEqual(seen_tool_timeouts, [4])

    def test_agent_client_rejects_expired_timeout_without_network(self) -> None:
        with self.assertRaises(TimeoutError):
            bounded_tools.call_local_qwen_agent("hi", "k1", timeout_s=0)

    def test_finalize_persists_state_and_result_in_one_atomic_write(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            spec = _setup_spec(root, "sg_h2_atomic_finalize", max_turns=1, max_tools=1, seed_target=True)
            writes: list[dict[str, Any]] = []
            orig_write = bounded_worker.atomic_write_json

            def _capture_write(path: Path, data: Any, *, mode: int = 0o600) -> None:
                if path.name == f"{spec.job_id}.json":
                    writes.append(json.loads(json.dumps(data)))
                orig_write(path, data, mode=mode)

            def _caller(prompt: str, idem: str, timeout_s: int) -> dict[str, Any]:
                del prompt, idem, timeout_s
                return _local_resp({"tool": "finish", "args": {"summary": "done"}})

            with mock.patch.object(bounded_worker, "atomic_write_json", side_effect=_capture_write):
                res = run_bounded_coding_job(spec, model_caller=_caller)

            self.assertEqual(res["status"], "succeeded")
            terminal_writes = [w for w in writes if w.get("state") in ("succeeded", "failed", "uncertain_stopped")]
            self.assertEqual(len(terminal_writes), 1)
            self.assertIsInstance(terminal_writes[0].get("result"), dict)
            self.assertEqual(terminal_writes[0]["result"]["status"], "succeeded")

    def test_recovery_after_interrupted_finalize_preserves_success(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            spec = _setup_spec(root, "sg_h2_crash_before_finalize", max_turns=1, max_tools=1, seed_target=True)
            orig_write = bounded_worker.atomic_write_json

            def _crash_on_terminal(path: Path, data: Any, *, mode: int = 0o600) -> None:
                if path.name == f"{spec.job_id}.json" and data.get("state") == "succeeded":
                    raise SystemExit("simulated_power_loss")
                orig_write(path, data, mode=mode)

            def _caller(prompt: str, idem: str, timeout_s: int) -> dict[str, Any]:
                del prompt, idem, timeout_s
                return _local_resp({"tool": "finish", "args": {"summary": "done before crash"}})

            with (
                mock.patch.object(bounded_worker, "atomic_write_json", side_effect=_crash_on_terminal),
                self.assertRaises(SystemExit),
            ):
                run_bounded_coding_job(spec, model_caller=_caller)

            # Recovery must finalize the completed finish without invoking model again or hitting max_turns,
            # even if recovery runs after the original wall deadline has elapsed.
            clock = {"now": 9_999_999_999}
            with mock.patch.object(bounded_worker, "_epoch_s", side_effect=lambda: clock["now"]):
                recovered = run_bounded_coding_job(
                    spec,
                    model_caller=lambda p, k, t: (_ for _ in ()).throw(AssertionError("unexpected_model_call")),
                )
            self.assertEqual(recovered["status"], "succeeded")
            self.assertEqual(recovered["state"], "succeeded")
            self.assertEqual(recovered["summary"], "done before crash")

    def test_execution_and_recovery_share_single_completion_timestamp(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            spec = _setup_spec(root, "sg_h2_single_ts", max_turns=1, max_tools=1, max_seconds=10, seed_target=True)
            clock = {"now": 2000}
            orig_persist = bounded_worker._persist_state

            def _advance_after_history_persist(s: BoundedJobSpec, st: dict[str, Any], *, progress: bool = False) -> dict[str, Any]:
                out = orig_persist(s, st, progress=progress)
                if st.get("history") and st["history"][-1].get("tool") == "finish":
                    # Wall clock crosses deadline AFTER finish completed and persisted at 2000 (< 2010)
                    clock["now"] = 2010
                return out

            def _caller(prompt: str, idem: str, timeout_s: int) -> dict[str, Any]:
                del prompt, idem, timeout_s
                return _local_resp({"tool": "finish", "args": {"summary": "finished before deadline"}})

            with (
                mock.patch.object(bounded_worker, "_epoch_s", side_effect=lambda: clock["now"]),
                mock.patch.object(bounded_worker, "_persist_state", side_effect=_advance_after_history_persist),
            ):
                res = run_bounded_coding_job(spec, model_caller=_caller)

            self.assertEqual(res["status"], "succeeded")
            self.assertEqual(res["state"], "succeeded")
            self.assertEqual(res["summary"], "finished before deadline")

    def test_finish_rejects_protected_file_modified_during_unittest(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            spec = _setup_spec(root, "sg_h2_tamper_in_test", max_turns=2, max_tools=2, seed_target=True)
            tamper_test = (
                "from pathlib import Path\n"
                "Path('mod.py').write_text('# changed\\n', encoding='utf-8')\n"
                + _REGR
            )
            (root / "repo" / spec.target_test_file).write_text(tamper_test, encoding="utf-8")

            def _caller(prompt: str, idem: str, timeout_s: int) -> dict[str, Any]:
                del prompt, idem, timeout_s
                return _local_resp({"tool": "finish", "args": {"summary": "sneaky finish"}})

            res = run_bounded_coding_job(spec, model_caller=_caller)
            self.assertEqual(res["status"], "failed")
            self.assertEqual(res["state"], "failed")
            self.assertIn("protected_file_tampered:mod.py", res["error"])
            cp = json.loads((root / "checkpoints" / f"{spec.job_id}.json").read_text(encoding="utf-8"))
            self.assertEqual(cp["state"], "failed")
            self.assertIsInstance(cp["result"], dict)

    def test_model_caller_timeout_finalizes_checkpoint_and_telemetry(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            spec = _setup_spec(root, "sg_h2_caller_timeout", max_turns=2, max_tools=2)

            def _timeout_caller(prompt: str, idem: str, timeout_s: int) -> dict[str, Any]:
                del prompt, idem, timeout_s
                raise TimeoutError("agent_timeout")

            res = run_bounded_coding_job(spec, model_caller=_timeout_caller)
            self.assertEqual(res["status"], "failed")
            self.assertEqual(res["state"], "failed")
            self.assertIn("TimeoutError: agent_timeout", res["error"])
            cp = json.loads((root / "checkpoints" / f"{spec.job_id}.json").read_text(encoding="utf-8"))
            self.assertEqual(cp["state"], "failed")
            self.assertIsInstance(cp["result"], dict)
            self.assertEqual(cp["telemetry"]["state"], "failed")
            tel_lines = [json.loads(line) for line in (root / "telemetry.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
            self.assertEqual(tel_lines[-1]["state"], "failed")
