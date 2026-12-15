"""Offline event-replay & real DBOS queue tests for routine PR event dispatch (no deploy, no bulk scan)."""
from __future__ import annotations

import hashlib
import importlib
import json
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any

from sov_control.bounded_tools import BoundedJobSpec
from sov_control.clients import BundleGallery, ContractInspector
from sov_control.jobs import JobManager
from sov_control.mcp_server import handle_mcp_payload
from sov_control.routine_pr_events import (
    RoutinePRBinding,
    RoutinePREvent,
    RoutinePREventController,
)
from sov_control.state_machine import ControlPlane
from sov_control.workflow_backend import DBOSControlBackend

SHA1 = "1" * 40
SHA2 = "2" * 40
MERGE_SHA = "c" * 40


class _DummyAgile:
    def rpc(self, op: str, **args: Any) -> Any:
        del op, args
        return []


def _make_binding(bid: str = "bind_ctrl_16", *, head_sha: str = SHA1) -> RoutinePRBinding:
    return RoutinePRBinding(
        binding_id=bid,
        design_approval_ref="design-approved-20261215-sgh2",
        repo="sovereignworks/sov-control",
        pr_number=16,
        base_ref="main",
        head_sha=head_sha,
        required_ci_checks=("test",),
        author_family="google",
        engineering_owner="neon",
    )


class TestRoutinePREventReplay(unittest.TestCase):
    def test_handoff_repair_routing_head_change_and_automatic_merge_readback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            reconcile_calls: list[tuple[str, int, str]] = []
            routed_repairs: list[dict[str, Any]] = []
            phase = {"step": "ci_pending"}

            def _reconciler(binding: dict[str, Any]) -> dict[str, Any]:
                reconcile_calls.append((binding["repo"], binding["pr_number"], binding["head_sha"]))
                st = phase["step"]
                if st == "ci_pending":
                    return {"ok": True, "action": "waiting", "reason": "waiting_for_ci:test", "head_sha": binding["head_sha"], "merged": False, "deploy_skipped": True}
                if st == "changes_requested":
                    return {"ok": False, "action": "changes_requested_routed", "reason": "changes_requested", "head_sha": binding["head_sha"], "merged": False, "deploy_skipped": True}
                return {"ok": True, "action": "merged", "reason": "routine_pr_merged", "head_sha": binding["head_sha"], "merged": True, "merge_sha": MERGE_SHA, "deploy_skipped": True}

            ctrl = RoutinePREventController(
                state_dir=root / "state",
                audit_path=root / "audit.jsonl",
                reconciler=_reconciler,
                repair_router=routed_repairs.append,
            )

            # 1. Normal assigned PR handoff -> waits for CI
            r_handoff = ctrl.register_assigned_pr_handoff(_make_binding(), event_id="ev_handoff_1")
            self.assertTrue(r_handoff["dispatched"])
            self.assertEqual(r_handoff["reconcile"]["action"], "waiting")
            self.assertTrue(r_handoff["deploy_skipped"])

            # 2. Duplicate event replay -> strictly ignored
            r_dup = ctrl.ingest_pr_event(RoutinePREvent("ev_handoff_1", "pr_handoff", "sovereignworks/sov-control", 16, SHA1, "main"))
            self.assertFalse(r_dup["dispatched"])
            self.assertEqual(r_dup["reason"], "duplicate_event")
            self.assertEqual(len(reconcile_calls), 1)

            # 3. Check completes -> cross-family review requests changes -> routed once to engineer
            phase["step"] = "changes_requested"
            r_cr = ctrl.ingest_pr_event(RoutinePREvent("ev_chk_1", "check_completed", "sovereignworks/sov-control", 16, SHA1, "main"))
            self.assertTrue(r_cr["dispatched"])
            self.assertEqual(r_cr["reconcile"]["action"], "changes_requested_routed")
            self.assertEqual(len(routed_repairs), 1)
            self.assertEqual(routed_repairs[0]["engineering_owner"], "neon")
            self.assertEqual(routed_repairs[0]["design_approval_ref"], "design-approved-20261215-sgh2")

            # Another check event on same SHA does not duplicate repair routing
            ctrl.ingest_pr_event(RoutinePREvent("ev_chk_2", "check_completed", "sovereignworks/sov-control", 16, SHA1, "main"))
            self.assertEqual(len(routed_repairs), 1)

            # 4. Engineer pushes repair (changed head SHA2) -> re-evaluated and auto-merged (no deploy)
            phase["step"] = "merge_ready"
            r_rep = ctrl.ingest_pr_event(RoutinePREvent("ev_rep_1", "repair_pushed", "sovereignworks/sov-control", 16, SHA2, "main"))
            self.assertTrue(r_rep["dispatched"])
            self.assertTrue(r_rep["revision_changed"])
            self.assertEqual(r_rep["reconcile"]["action"], "merged")
            self.assertTrue(r_rep["reconcile"]["merged"])
            self.assertTrue(r_rep["reconcile"]["deploy_skipped"])

            # 5. Authoritative target readback reflects merged state and exact SHA2
            status = ctrl.get_target_status("bind_ctrl_16")
            self.assertEqual(status["head_sha"], SHA2)
            self.assertTrue(status["merged"])
            self.assertEqual(status["merge_sha"], MERGE_SHA)
            self.assertTrue(status["deploy_skipped"])
            self.assertEqual(status["design_approval_ref"], "design-approved-20261215-sgh2")
            self.assertEqual(len(status["routed_repairs"]), 1)

    def test_revoked_scope_draft_hold_changed_base_and_unbound_pr_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            calls: list[str] = []
            ctrl = RoutinePREventController(
                state_dir=root / "state",
                audit_path=root / "audit.jsonl",
                reconciler=lambda b: (calls.append(b["head_sha"]), {"ok": True, "action": "waiting", "merged": False, "deploy_skipped": True})[1],
            )
            ctrl.register_assigned_pr_handoff(_make_binding("bind_guard"), event_id="ev_init")
            self.assertEqual(len(calls), 1)

            # Unbound PR ignored (zero bulk scan)
            r_unbound = ctrl.ingest_pr_event(RoutinePREvent("ev_other", "check_completed", "sovereignworks/sov-control", 999, SHA1, "main"))
            self.assertFalse(r_unbound["dispatched"])
            self.assertEqual(r_unbound["reason"], "unbound_pr")

            # Draft PR held
            r_draft = ctrl.ingest_pr_event(RoutinePREvent("ev_draft", "pr_updated", "sovereignworks/sov-control", 16, SHA1, "main", draft=True))
            self.assertFalse(r_draft["dispatched"])
            self.assertEqual(r_draft["reason"], "pr_is_draft")

            # Hold label held
            r_hold = ctrl.ingest_pr_event(RoutinePREvent("ev_hold", "pr_updated", "sovereignworks/sov-control", 16, SHA1, "main", hold_labels=("production-rollout",)))
            self.assertFalse(r_hold["dispatched"])
            self.assertIn("hold_label_present", r_hold["reason"])

            # Changed base branch rejected
            r_base = ctrl.ingest_pr_event(RoutinePREvent("ev_base", "pr_updated", "sovereignworks/sov-control", 16, SHA1, "release-v2"))
            self.assertFalse(r_base["dispatched"])
            self.assertIn("base_ref_mismatch", r_base["reason"])

            # Revoked scope fails closed on all subsequent events
            ctrl.revoke_binding("bind_guard", reason="mark_paused_scope")
            r_rev = ctrl.ingest_pr_event(RoutinePREvent("ev_after_revoke", "check_completed", "sovereignworks/sov-control", 16, SHA1, "main"))
            self.assertFalse(r_rev["dispatched"])
            self.assertEqual(r_rev["reason"], "scope_revoked")
            self.assertEqual(len(calls), 1)
            st = ctrl.get_target_status("bind_guard")
            self.assertFalse(st["active"])
            self.assertEqual(st["revoked_reason"], "mark_paused_scope")

    def test_enqueue_failure_rolls_back_event_id_and_allows_retry(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            attempts = {"n": 0}

            def _flaky_enqueue(bid: str, eid: str, sha: str) -> str:
                del bid, eid, sha
                attempts["n"] += 1
                if attempts["n"] == 1:
                    raise RuntimeError("dbos_transient_error")
                return "rpr_wf_retry_ok"

            ctrl = RoutinePREventController(
                state_dir=root / "state",
                audit_path=root / "audit.jsonl",
                reconciler=lambda b: {"ok": True, "action": "waiting", "merged": False, "deploy_skipped": True},
                enqueue_fn=_flaky_enqueue,
            )
            with self.assertRaises(RuntimeError):
                ctrl.register_assigned_pr_handoff(_make_binding("bind_retry"), event_id="ev_flaky")
            retried = ctrl.ingest_pr_event(RoutinePREvent("ev_flaky", "pr_handoff", "sovereignworks/sov-control", 16, SHA1, "main"))
            self.assertTrue(retried["dispatched"])
            self.assertEqual(retried["workflow_id"], "rpr_wf_retry_ok")

    def test_stale_check_event_cannot_roll_back_newer_head_revision(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            queued: list[tuple[str, str, str]] = []
            reconciled_shas: list[str] = []
            ctrl = RoutinePREventController(
                state_dir=root / "state",
                audit_path=root / "audit.jsonl",
                reconciler=lambda b: (reconciled_shas.append(b["head_sha"]), {"ok": True, "action": "merged", "merged": True, "merge_sha": MERGE_SHA, "deploy_skipped": True})[1],
                enqueue_fn=lambda bid, eid, sha: (queued.append((bid, eid, sha)), f"wf_{eid}")[1],
            )
            ctrl.register_assigned_pr_handoff(_make_binding("bind_mono"), event_id="ev_a")
            ctrl.ingest_pr_event(RoutinePREvent("ev_b", "repair_pushed", "sovereignworks/sov-control", 16, SHA2, "main"))
            # Delayed check_completed for older SHA1 must NOT revert binding back to SHA1
            r_stale = ctrl.ingest_pr_event(RoutinePREvent("ev_stale_a", "check_completed", "sovereignworks/sov-control", 16, SHA1, "main"))
            self.assertFalse(r_stale["dispatched"])
            self.assertEqual(r_stale["reason"], "stale_head_sha")
            self.assertEqual(ctrl.get_target_status("bind_mono")["head_sha"], SHA2)
            res_b = ctrl.process_queued_event("bind_mono", "ev_b", SHA2)
            self.assertEqual(res_b["action"], "merged")
            self.assertEqual(reconciled_shas, [SHA2])

    def test_draft_hold_invalidates_already_queued_reconciliation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            calls: list[str] = []
            ctrl = RoutinePREventController(
                state_dir=root / "state",
                audit_path=root / "audit.jsonl",
                reconciler=lambda b: (calls.append(b["head_sha"]), {"ok": True, "action": "merged", "merged": True, "deploy_skipped": True})[1],
                enqueue_fn=lambda bid, eid, sha: f"wf_{eid}",
            )
            ctrl.register_assigned_pr_handoff(_make_binding("bind_holdq"), event_id="ev_h1")
            r_draft = ctrl.ingest_pr_event(RoutinePREvent("ev_d1", "pr_updated", "sovereignworks/sov-control", 16, SHA1, "main", draft=True))
            self.assertEqual(r_draft["reason"], "pr_is_draft")
            res = ctrl.process_queued_event("bind_holdq", "ev_h1", SHA1)
            self.assertEqual(res["action"], "held")
            self.assertEqual(res["reason"], "pr_is_draft")
            self.assertEqual(calls, [])

    def test_post_reconcile_recheck_discards_stale_result_after_revocation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            routed: list[dict[str, Any]] = []
            ctrl_box: dict[str, RoutinePREventController] = {}

            def _revoking_reconciler(b: dict[str, Any]) -> dict[str, Any]:
                ctrl_box["c"].revoke_binding(b["binding_id"], reason="revoked_mid_reconcile")
                return {"ok": False, "action": "changes_requested_routed", "reason": "changes_requested", "merged": False, "deploy_skipped": True}

            ctrl = RoutinePREventController(
                state_dir=root / "state",
                audit_path=root / "audit.jsonl",
                reconciler=_revoking_reconciler,
                repair_router=routed.append,
                enqueue_fn=lambda bid, eid, sha: f"wf_{eid}",
            )
            ctrl_box["c"] = ctrl
            ctrl.register_assigned_pr_handoff(_make_binding("bind_race"), event_id="ev_r1")
            res = ctrl.process_queued_event("bind_race", "ev_r1", SHA1)
            self.assertEqual(res["action"], "superseded")
            self.assertEqual(res["reason"], "scope_revoked")
            self.assertEqual(routed, [])
            self.assertIsNone(ctrl.get_target_status("bind_race")["last_reconcile"])

    def test_dispatch_pending_repair_skips_when_revoked_held_superseded_unconfigured_or_concurrent(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            routed: list[dict[str, Any]] = []
            def rec_fn(_b: dict[str, Any]) -> dict[str, Any]:
                return {"ok": False, "action": "changes_requested_routed", "reason": "changes_requested", "merged": False, "deploy_skipped": True}
            # Unconfigured router (None) must NOT mark repairs routed
            ctrl_none = RoutinePREventController(state_dir=root / "s_none", audit_path=root / "a0.jsonl", reconciler=rec_fn, enqueue_fn=lambda b, e, s: f"wf_{e}")
            ctrl_none.register_assigned_pr_handoff(_make_binding("bind_none"), event_id="ev_n1")
            p_none = ctrl_none.process_queued_event("bind_none", "ev_n1", SHA1, invoke_router=False)["_pending_repair"]
            self.assertFalse(ctrl_none.dispatch_pending_repair(p_none))
            self.assertEqual(ctrl_none.get_target_status("bind_none")["routed_repairs"], {})

            ctrl = RoutinePREventController(state_dir=root / "state", audit_path=root / "audit.jsonl", reconciler=rec_fn, repair_router=routed.append, enqueue_fn=lambda b, e, s: f"wf_{e}")
            # Revoked before dispatch -> skipped
            ctrl.register_assigned_pr_handoff(_make_binding("bind_rev_pre"), event_id="ev_rp1")
            p_rev = ctrl.process_queued_event("bind_rev_pre", "ev_rp1", SHA1, invoke_router=False)["_pending_repair"]
            ctrl.revoke_binding("bind_rev_pre", reason="revoked_before_dispatch")
            self.assertFalse(ctrl.dispatch_pending_repair(p_rev))
            # Held (draft) before dispatch -> skipped
            ctrl.register_assigned_pr_handoff(_make_binding("bind_hold_pre"), event_id="ev_hp1")
            p_hold = ctrl.process_queued_event("bind_hold_pre", "ev_hp1", SHA1, invoke_router=False)["_pending_repair"]
            ctrl.ingest_pr_event(RoutinePREvent("ev_hp_draft", "pr_updated", "sovereignworks/sov-control", 16, SHA1, "main", draft=True))
            self.assertFalse(ctrl.dispatch_pending_repair(p_hold))
            # Head changed before dispatch -> skipped
            ctrl.register_assigned_pr_handoff(_make_binding("bind_head_pre"), event_id="ev_hd1")
            p_head = ctrl.process_queued_event("bind_head_pre", "ev_hd1", SHA1, invoke_router=False)["_pending_repair"]
            ctrl.ingest_pr_event(RoutinePREvent("ev_hd2", "repair_pushed", "sovereignworks/sov-control", 16, SHA2, "main"))
            self.assertFalse(ctrl.dispatch_pending_repair(p_head))
            self.assertEqual(routed, [])

            # Concurrent dispatch + replay -> serialized under lock, invoked once with deterministic idempotency_key
            ctrl.register_assigned_pr_handoff(_make_binding("bind_idem"), event_id="ev_id1")
            p_idem = ctrl.process_queued_event("bind_idem", "ev_id1", SHA1, invoke_router=False)["_pending_repair"]
            results: list[bool] = []
            threads = [threading.Thread(target=lambda: results.append(ctrl.dispatch_pending_repair(p_idem))) for _ in range(3)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            self.assertEqual(results.count(True), 1)
            self.assertFalse(ctrl.dispatch_pending_repair(p_idem))
            self.assertEqual(len(routed), 1)
            self.assertEqual(routed[0]["idempotency_key"], f"bind_idem:{SHA1}:changes_requested")


class TestRoutinePRDBOSQueueDispatch(unittest.TestCase):
    def test_event_dispatches_over_existing_control_jobs_dbos_queue(self) -> None:
        try:
            importlib.import_module("dbos")
            importlib.import_module("sov_workflow.runtime")
        except ImportError:
            self.skipTest("dbos/sov_workflow unavailable")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "oracles").mkdir()
            (root / "bundles").mkdir()
            (root / "ctrl").mkdir()
            agile = _DummyAgile()
            control = ControlPlane(
                state_dir=root / "ctrl",
                agile=agile,  # type: ignore[arg-type]
                agile_human=agile,  # type: ignore[arg-type]
                contracts=ContractInspector(root / "oracles"),
                gallery=BundleGallery(root / "bundles", "http://127.0.0.1"),
            )
            backend = DBOSControlBackend(
                dsn=f"sqlite:///{root / 'control_rpr.sqlite'}",
                schema="wf_rpr_test",
                control=control,
                stage_runner=lambda s, p: {"ok": True},
                agent_token_file="",
                agile_token_file="",
                app_version="test-rpr-v1",
            )
            try:
                # Production DBOSControlBackend automatically attaches RoutinePREventController without manual test wiring
                backend.routine_pr_controller.reconciler = lambda b: {
                    "ok": True, "action": "merged", "reason": "routine_pr_merged",
                    "head_sha": b["head_sha"], "merged": True, "merge_sha": MERGE_SHA, "deploy_skipped": True,
                }
                jobs = JobManager(state_dir=root / "ctrl", control=control, agent_token_file="", agile_token_file="", workflow_backend=backend)
                st_code, resp = handle_mcp_payload(
                    control, jobs,
                    {
                        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                        "params": {
                            "name": "dispatch_routine_pr",
                            "arguments": {
                                "op": "handoff", "binding_id": "bind_dbos_1",
                                "design_approval_ref": "design-approved-20261215-sgh2",
                                "repo": "sovereignworks/sov-control", "pr_number": 16,
                                "base_ref": "main", "head_sha": SHA1,
                                "required_ci_checks": ["test"], "author_family": "google",
                                "engineering_owner": "neon", "event_id": "ev_dbos_handoff",
                            },
                        },
                    },
                    scope="cockpit", principal="neon",
                )
                self.assertEqual(st_code, 200, resp)
                dispatched = backend.routine_pr_controller.get_target_status("bind_dbos_1")
                self.assertEqual(dispatched["head_sha"], SHA1)
                deadline = time.monotonic() + 20.0
                status: dict[str, Any] = dispatched
                while time.monotonic() < deadline:
                    _, st_resp = handle_mcp_payload(
                        control, jobs,
                        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "dispatch_routine_pr", "arguments": {"op": "status", "binding_id": "bind_dbos_1"}}},
                        scope="cockpit", principal="neon",
                    )
                    import json as _json
                    status = _json.loads(st_resp["result"]["content"][0]["text"])
                    if status["merged"]:
                        break
                    time.sleep(0.2)
                self.assertTrue(status["merged"], status)
                self.assertEqual(status["merge_sha"], MERGE_SHA)
                self.assertTrue(status["deploy_skipped"])
            finally:
                backend.shutdown()

    def test_workflow_level_repair_router_enqueues_real_bounded_coding_on_dbos_queue(self) -> None:
        try:
            importlib.import_module("dbos")
            importlib.import_module("sov_workflow.runtime")
        except ImportError:
            self.skipTest("dbos/sov_workflow unavailable")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "oracles").mkdir()
            (root / "bundles").mkdir()
            (root / "ctrl").mkdir()
            repo_dir = root / "repo"
            (repo_dir / "tests").mkdir(parents=True)
            (repo_dir / "mod.py").write_text("def double(x: int) -> int:\n    return x * 2\n", encoding="utf-8")
            (repo_dir / "tests" / "test_mod.py").write_text(
                "import unittest\nfrom mod import double\nclass T(unittest.TestCase):\n"
                + "".join(f"    def test_{i}(self): self.assertEqual(double({i}), {i*2})\n" for i in range(6)),
                encoding="utf-8",
            )
            agile = _DummyAgile()
            control = ControlPlane(
                state_dir=root / "ctrl",
                agile=agile,  # type: ignore[arg-type]
                agile_human=agile,  # type: ignore[arg-type]
                contracts=ContractInspector(root / "oracles"),
                gallery=BundleGallery(root / "bundles", "http://127.0.0.1"),
            )
            backend = DBOSControlBackend(
                dsn=f"sqlite:///{root / 'control_rpr_repair.sqlite'}",
                schema="wf_rpr_repair_test",
                control=control,
                stage_runner=lambda s, p: {"ok": True},
                agent_token_file="",
                agile_token_file="",
                app_version="test-rpr-repair-v1",
            )
            try:
                backend.attach_bounded_coding_caller(
                    lambda p, k, t: {
                        "call_id": "c_rep", "lane_key": "local/aule-llama/qwen4-35b-a3b", "family": "local",
                        "answer": json.dumps({"tool": "finish", "args": {"summary": "repaired"}}),
                        "input_tokens": 10, "output_tokens": 10,
                    },
                )
                enqueued: list[dict[str, Any]] = []

                def _dbos_repair_router(payload: dict[str, Any]) -> None:
                    self.assertEqual(payload["idempotency_key"], f"{payload['binding_id']}:{payload['head_sha']}:{payload['reason']}")
                    key_hash = hashlib.sha256(str(payload["idempotency_key"]).encode()).hexdigest()[:16]
                    spec = BoundedJobSpec(
                        job_id=f"rep_{key_hash}",
                        program="RPR",
                        repo_path=str(repo_dir),
                        task_spec="Verify regression tests",
                        target_test_file="tests/test_mod.py",
                        protected_files=("mod.py",),
                        checkpoint_dir=str(root / "cp"),
                        telemetry_path=str(root / "tel.jsonl"),
                        max_turns=2, max_tools=2, max_seconds=60,
                    )
                    enqueued.append(backend.enqueue_bounded_coding(spec))

                backend.routine_pr_controller.reconciler = lambda b: {
                    "ok": False, "action": "changes_requested_routed", "reason": "changes_requested",
                    "head_sha": b["head_sha"], "merged": False, "deploy_skipped": True,
                }
                backend.routine_pr_controller.repair_router = _dbos_repair_router
                jobs = JobManager(state_dir=root / "ctrl", control=control, agent_token_file="", agile_token_file="", workflow_backend=backend)
                st_code, resp = handle_mcp_payload(
                    control, jobs,
                    {
                        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                        "params": {
                            "name": "dispatch_routine_pr",
                            "arguments": {
                                "op": "handoff", "binding_id": "bind_dbos_rep",
                                "design_approval_ref": "design-approved-dbos-repair",
                                "repo": "sovereignworks/sov-control", "pr_number": 17,
                                "base_ref": "main", "head_sha": SHA1,
                                "required_ci_checks": ["test"], "author_family": "google",
                                "engineering_owner": "neon", "event_id": "ev_dbos_rep_1",
                            },
                        },
                    },
                    scope="cockpit", principal="neon",
                )
                self.assertEqual(st_code, 200, resp)
                deadline = time.monotonic() + 20.0
                rkey = f"{SHA1}:changes_requested"
                job_res: dict[str, Any] | None = None
                st: dict[str, Any] = {}
                while time.monotonic() < deadline:
                    st = backend.routine_pr_controller.get_target_status("bind_dbos_rep")
                    if enqueued:
                        job_res = backend.get_job(str(enqueued[0]["job_id"]))
                        if job_res and job_res["status"] in ("succeeded", "failed") and rkey in st["routed_repairs"]:
                            break
                    time.sleep(0.2)
                self.assertEqual(len(enqueued), 1)
                self.assertFalse(enqueued[0]["deduplicated"])
                self.assertIsNotNone(job_res)
                assert job_res is not None
                self.assertEqual(job_res["status"], "succeeded", job_res)
                self.assertIn(rkey, st["routed_repairs"])
                # Crash-replay idempotency: same key deduplicates; distinct repair reason enqueues a separate job
                _dbos_repair_router({"binding_id": "bind_dbos_rep", "head_sha": SHA1, "reason": "changes_requested", "idempotency_key": f"bind_dbos_rep:{rkey}"})
                self.assertTrue(enqueued[1]["deduplicated"])
                self.assertEqual(enqueued[1]["job_id"], enqueued[0]["job_id"])
                _dbos_repair_router({"binding_id": "bind_dbos_rep", "head_sha": SHA1, "reason": "ci_failed", "idempotency_key": f"bind_dbos_rep:{SHA1}:ci_failed"})
                self.assertFalse(enqueued[2]["deduplicated"])
                self.assertNotEqual(enqueued[2]["job_id"], enqueued[0]["job_id"])
                while time.monotonic() < deadline:
                    j2 = backend.get_job(str(enqueued[2]["job_id"]))
                    if j2 and j2["status"] in ("succeeded", "failed"):
                        self.assertEqual(j2["status"], "succeeded", j2)
                        break
                    time.sleep(0.2)
            finally:
                backend.shutdown()


if __name__ == "__main__":
    unittest.main()
