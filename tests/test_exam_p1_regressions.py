"""Regression tests for sov-exam P1 findings in sov-control (PRE_SPRINT idempotency & JobManager liveness)."""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any

from sov_control.jobs import JobManager
from sov_control.models import PHASE_PRE_SPRINT, PHASE_RUNNING, RailViolation, atomic_write_json, proc_start_ticks
from tests.test_rails_and_mcp import build_test_env


class TestExamP1Regressions(unittest.TestCase):
    def test_pre_sprint_confirm_is_idempotent_when_agile_already_started_sprint(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            agile, control, _jobs, started_hooks, _cu, _gu, odir, bdir, *_ = build_test_env(self, td)
            agile.visions.append({"id": "v1"})
            agile.mvps.append({"id": "m1"})
            agile.sprints.append({"id": "sp-idem", "program_code": "IDEM", "status": "planned"})
            agile.stories["sp-idem"] = [{"id": "s1", "title": "Story 1", "body": "AC", "status": "backlog"}]
            cpath = odir / "idem__sp-idem.json"
            atomic_write_json(
                cpath,
                {"version": 1, "program": "IDEM", "sprint_id": "sp-idem", "oracles": [{"id": "O1", "status": "active"}], "amendments": [], "evaluations": []},
            )
            (bdir / "idem__sp-idem-pre.html").write_text("<h1>Pre</h1>", encoding="utf-8")
            control.sync_program_state(
                scope="human",
                program="IDEM",
                repo_slug="demo",
                uat_url="http://127.0.0.1:9",
                sprint_id="sp-idem",
                oracle_contract_path=str(cpath),
                pre_sprint_html="idem__sp-idem-pre.html",
            )
            req = control.request_sprint_approval(program="IDEM", sprint_id="sp-idem")

            # Simulate crash AFTER Agile committed start_sprint ("active") but BEFORE Control persisted PHASE_RUNNING.
            agile.sprints[0]["status"] = "active"
            self.assertEqual(control.get_program_state("IDEM")["phase"], PHASE_PRE_SPRINT)

            res = control.confirm_approval(
                scope="human",
                principal="mark",
                approval_id=req["approval_id"],
                decision="approve",
                reviewer="mark",
                note="retry after crash",
            )
            self.assertTrue(res["ok"])
            self.assertEqual(res["phase"], PHASE_RUNNING)
            self.assertEqual(control.get_program_state("IDEM")["phase"], PHASE_RUNNING)
            self.assertEqual(agile.started_sprints, [])
            self.assertEqual(agile.approvals, [])
            self.assertEqual(started_hooks, [("idem", "sp-idem")])

            # Negative check: closed/paused sprint must still be rejected.
            agile.sprints.append({"id": "sp-closed", "program_code": "IDEM2", "status": "planned"})
            agile.stories["sp-closed"] = [{"id": "s2", "title": "Story 2", "body": "AC", "status": "backlog"}]
            cpath2 = odir / "idem2__sp-closed.json"
            atomic_write_json(
                cpath2,
                {"version": 1, "program": "IDEM2", "sprint_id": "sp-closed", "oracles": [{"id": "O1", "status": "active"}], "amendments": [], "evaluations": []},
            )
            (bdir / "idem2__sp-closed-pre.html").write_text("<h1>Pre2</h1>", encoding="utf-8")
            control.sync_program_state(
                scope="human",
                program="IDEM2",
                repo_slug="demo",
                uat_url="http://127.0.0.1:9",
                sprint_id="sp-closed",
                oracle_contract_path=str(cpath2),
                pre_sprint_html="idem2__sp-closed-pre.html",
            )
            req2 = control.request_sprint_approval(program="IDEM2", sprint_id="sp-closed")
            agile.sprints[1]["status"] = "closed"
            with self.assertRaises(RailViolation) as ctx:
                control.confirm_approval(
                    scope="human",
                    principal="mark",
                    approval_id=req2["approval_id"],
                    decision="approve",
                    reviewer="mark",
                    note="should fail",
                )
            self.assertEqual(ctx.exception.code, "invalid_sprint_status")

    def test_job_manager_preserves_live_owner_and_blocks_duplicate_slot(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            agile, control, _jobs, *_ = build_test_env(self, td)
            state_dir = Path(td) / "state"
            control.register_program(program="LIVE", repo_slug="demo", uat_url="http://127.0.0.1:9")
            agile.visions.append({"id": "v1"})
            agile.mvps.append({"id": "m1"})
            control.lock_vision(program="LIVE", note="locked")

            # Spawn a real short-lived worker process to simulate an active peer JobManager process.
            peer = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(15)"])
            try:
                ticks = proc_start_ticks(peer.pid)
                self.assertIsInstance(ticks, int)
                live_job = state_dir / "jobs" / "job_livepeer01.json"
                atomic_write_json(
                    live_job,
                    {
                        "job_id": "job_livepeer01",
                        "program": "LIVE",
                        "kind": "chungus",
                        "status": "running",
                        "owner_pid": peer.pid,
                        "owner_start_ticks": ticks,
                    },
                )
                # Starting a second JobManager must NOT clobber the live worker's job and must block duplicate launch.
                second_mgr = JobManager(state_dir=state_dir, control=control)
                self.assertEqual(second_mgr.get_job("job_livepeer01")["status"], "running")
                with self.assertRaises(RailViolation) as ctx:
                    second_mgr.start_chungus(program="LIVE")
                self.assertEqual(ctx.exception.code, "job_already_running")

                # A stale PID-mismatch record (simulating PID reuse) IS cleanly reconciled to interrupted_by_restart.
                reused_job = state_dir / "jobs" / "job_reusedpid1.json"
                atomic_write_json(
                    reused_job,
                    {
                        "job_id": "job_reusedpid1",
                        "program": "LIVE",
                        "kind": "chungus",
                        "status": "running",
                        "owner_pid": os.getpid(),
                        "owner_start_ticks": -1,
                    },
                )
                third_mgr = JobManager(state_dir=state_dir, control=control)
                self.assertEqual(third_mgr.get_job("job_reusedpid1")["status"], "interrupted_by_restart")
                self.assertEqual(third_mgr.get_job("job_livepeer01")["status"], "running")
            finally:
                peer.terminate()
                peer.wait(timeout=5)

            # Once peer exits, a new JobManager reconciles the dead owner's job and allows new work.
            gate = threading.Event()

            def _runner(stage: str, params: dict[str, Any]) -> dict[str, Any]:
                gate.set()
                return {"ok": False, "stage": stage, "error": "stop"}

            after_exit = JobManager(state_dir=state_dir, control=control, stage_runner=_runner)
            self.assertEqual(after_exit.get_job("job_livepeer01")["status"], "interrupted_by_restart")
            launched = after_exit.start_chungus(program="LIVE")
            self.assertTrue(launched["ok"])
            self.assertTrue(gate.wait(timeout=5.0))
            rec = after_exit.get_job(launched["job_id"])
            for _ in range(40):
                rec = after_exit.get_job(launched["job_id"])
                if rec["status"] != "running":
                    break
                import time
                time.sleep(0.05)
            self.assertEqual(rec["status"], "failed")
            self.assertEqual(rec["owner_pid"], os.getpid())
            self.assertIsInstance(rec["owner_start_ticks"], int)

    def test_initial_loop_trigger_failure_persists_state_and_allows_immediate_retry(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            agile, control, _jobs, _started_hooks, _cu, _gu, odir, bdir, *_ = build_test_env(self, td)
            agile.visions.append({"id": "v1"})
            agile.mvps.append({"id": "m1"})
            agile.sprints.append({"id": "sp-retry", "program_code": "RETRY", "status": "planned"})
            agile.stories["sp-retry"] = [{"id": "st-r1", "title": "RETRY-01: Test retry", "body": "AC", "status": "backlog"}]
            cpath = odir / "retry__sp-retry.json"
            atomic_write_json(
                cpath,
                {"version": 1, "program": "RETRY", "sprint_id": "sp-retry", "oracles": [{"id": "O1", "status": "active"}], "amendments": [], "evaluations": []},
            )
            (bdir / "retry__sp-retry-pre.html").write_text("<h1>Pre</h1>", encoding="utf-8")
            control.sync_program_state(
                scope="human",
                program="RETRY",
                repo_slug="demo",
                uat_url="http://127.0.0.1:9",
                sprint_id="sp-retry",
                oracle_contract_path=str(cpath),
                pre_sprint_html="retry__sp-retry-pre.html",
            )
            req = control.request_sprint_approval(program="RETRY", sprint_id="sp-retry")
            self.assertTrue(req["ok"])

            calls = {"count": 0}

            def _flaky_hook(_loop_inst: str, _sid: str, _cpath: Path) -> None:
                calls["count"] += 1
                if calls["count"] == 1:
                    raise TimeoutError()

            control.sprint_start_hook = _flaky_hook

            # First confirm: Agile sprint starts, but launcher hook fails (even with empty exception message).
            first = control.confirm_approval(
                scope="human",
                principal="mark",
                approval_id=req["approval_id"],
                decision="approve",
                reviewer="mark",
                note="initial start",
            )
            self.assertTrue(first["ok"])
            self.assertFalse(first["loop_launched"])
            self.assertEqual(first["loop_trigger_warning"], "TimeoutError")
            self.assertEqual(agile.started_sprints, ["sp-retry"])

            # Program state must persist the failed launch status & warning for operator visibility and retry.
            state = control.get_program_state("RETRY")
            self.assertEqual(state["loop_launch_status"], "failed")
            self.assertEqual(state["last_loop_trigger_warning"], "TimeoutError")

            # Retrying via resume_paused_sprint must succeed immediately without re-starting or resuming in Agile.
            retried = control.resume_paused_sprint(
                scope="human",
                principal="mark",
                program="RETRY",
                reason="retry launcher",
            )
            self.assertTrue(retried["ok"])
            self.assertTrue(retried["retrying_trigger"])
            self.assertTrue(retried["loop_launched"])
            self.assertEqual(retried["loop_trigger_warning"], "")
            self.assertEqual(calls["count"], 2)
            self.assertEqual(agile.started_sprints, ["sp-retry"])
            self.assertEqual(agile.sprints[0]["status"], "active")

            state_after = control.get_program_state("RETRY")
            self.assertEqual(state_after["loop_launch_status"], "launched")
            self.assertEqual(state_after["last_loop_trigger_warning"], "")

    def test_failed_launch_and_audit_release_disk_reservation(self) -> None:
        from unittest.mock import patch

        from sov_control.models import PHASE_CHUNGUS

        with tempfile.TemporaryDirectory() as td:
            agile, control, jobs, _started, _cu, _gu, _odir, _bdir, *_ = build_test_env(self, td)
            agile.visions.append({"id": "v1"})
            agile.mvps.append({"id": "m1"})
            agile.sprints.append({"id": "sp-launch", "program_code": "LNCH", "status": "planned"})
            control.register_program(program="LNCH", repo_slug="demo", uat_url="http://127.0.0.1:9")
            control.lock_vision(program="LNCH", note="locked")
            self.assertEqual(control.get_program_state("LNCH")["phase"], PHASE_CHUNGUS)

            # 1. Audit append failure must mark the on-disk job failed and allow immediate retry.
            with patch("sov_control.jobs.append_audit_jsonl", side_effect=OSError("disk full")), self.assertRaises(OSError):
                jobs.start_chungus(program="LNCH", stages=["backlog", "breakdown", "audit"])
            recs = [jobs.get_job(p.stem) for p in jobs.jobs_dir.glob("job_*.json")]
            self.assertEqual(len(recs), 1)
            self.assertEqual(recs[0]["status"], "failed")
            self.assertIn("audit_failed:OSError", recs[0]["error"])

            # 2. Thread.start failure must also mark the on-disk job failed and allow immediate retry.
            with patch.object(threading.Thread, "start", side_effect=RuntimeError("no threads")), self.assertRaises(RuntimeError):
                jobs.start_chungus(program="LNCH", stages=["backlog", "breakdown", "audit"])
            recs2 = [jobs.get_job(p.stem) for p in jobs.jobs_dir.glob("job_*.json")]
            self.assertEqual(len(recs2), 2)
            self.assertTrue(all(r["status"] == "failed" for r in recs2))
            self.assertTrue(any("launch_failed:RuntimeError" in r["error"] for r in recs2))

            # 3. Retry succeeds cleanly without restarting the control process.
            agile.stories["sp-launch"] = [{"id": "s1", "title": "Story 1", "body": "AC", "status": "backlog"}]
            ok = jobs.start_chungus(program="LNCH", stages=["backlog", "breakdown", "audit"])
            self.assertTrue(ok["ok"])
            for _ in range(50):
                if jobs.get_job(ok["job_id"])["status"] != "running":
                    break
                threading.Event().wait(0.05)


if __name__ == "__main__":
    unittest.main()
