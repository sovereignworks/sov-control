"""Offline event-replay & real DBOS queue tests for routine PR event dispatch (no deploy, no bulk scan)."""
from __future__ import annotations

import importlib
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any

from sov_control.clients import BundleGallery, ContractInspector
from sov_control.routine_pr_events import (
    RoutinePRBinding,
    RoutinePREvent,
    RoutinePREventController,
    attach_routine_pr_controller,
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
                ctrl = RoutinePREventController(
                    state_dir=root / "ctrl",
                    audit_path=control.audit_path,
                    reconciler=lambda b: {"ok": True, "action": "merged", "reason": "routine_pr_merged", "head_sha": b["head_sha"], "merged": True, "merge_sha": MERGE_SHA, "deploy_skipped": True},
                )
                attach_routine_pr_controller(backend, ctrl)
                dispatched = ctrl.register_assigned_pr_handoff(_make_binding("bind_dbos_1"), event_id="ev_dbos_handoff")
                self.assertTrue(dispatched["dispatched"])
                self.assertTrue(dispatched["queued"])
                wf_id = str(dispatched["workflow_id"])
                deadline = time.monotonic() + 20.0
                job: dict[str, Any] | None = None
                while time.monotonic() < deadline:
                    job = backend.get_job(wf_id)
                    if job and job["status"] in ("succeeded", "failed"):
                        break
                    time.sleep(0.2)
                self.assertIsNotNone(job)
                assert job is not None
                self.assertEqual(job["status"], "succeeded", job)
                self.assertEqual(job["kind"], "routine_pr")
                status = ctrl.get_target_status("bind_dbos_1")
                self.assertTrue(status["merged"])
                self.assertEqual(status["merge_sha"], MERGE_SHA)
                self.assertTrue(status["deploy_skipped"])
            finally:
                backend.shutdown()


if __name__ == "__main__":
    unittest.main()
