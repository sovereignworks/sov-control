"""Offline negative & edge-case tests for routine PR default Agile router, handoff retry, and hold persistence."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from typing import Any

from sov_control.models import RailViolation
from sov_control.routine_pr_events import (
    RoutinePRBinding,
    RoutinePREvent,
    RoutinePREventController,
    default_agile_repair_router,
)

SHA1 = "1" * 40
SHA2 = "2" * 40


class _FlakyAgile:
    def __init__(self, *, crash_after_post_once: bool = False, bad_list: Any = None, bad_post: Any = None) -> None:
        self.handoffs: list[dict[str, Any]] = []
        self.post_calls = 0
        self.crash_after_post_once = crash_after_post_once
        self.bad_list = bad_list
        self.bad_post = bad_post

    def rpc(self, op: str, **args: Any) -> Any:
        if op == "list_handoffs":
            if self.bad_list is not None:
                return self.bad_list
            return [h for h in self.handoffs if h["recipient"] == args.get("recipient") and h["ref_id"] == args.get("ref_id")][: int(args.get("limit", 50))]
        if op == "post_handoff":
            self.post_calls += 1
            if self.bad_post is not None:
                return self.bad_post
            rec = {"id": f"ho_{self.post_calls}", **args}
            self.handoffs.append(rec)
            if self.crash_after_post_once:
                self.crash_after_post_once = False
                raise TimeoutError("uncertain_post_outcome")
            return rec
        return []


def _handoff_args(bid: str = "bind_r1", *, pr: int = 16, sha: str = SHA1, eid: str = "ev_h1") -> dict[str, Any]:
    return {
        "op": "handoff", "binding_id": bid, "design_approval_ref": "design-approved-20261215-sgh2",
        "repo": "sovereignworks/sov-control", "pr_number": pr, "base_ref": "main", "head_sha": sha,
        "required_ci_checks": ["test"], "author_family": "google", "engineering_owner": "neon", "event_id": eid,
    }


class TestRoutinePRHardening(unittest.TestCase):
    def test_default_agile_router_prevents_duplicate_post_after_uncertain_outcome(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            agile = _FlakyAgile(crash_after_post_once=True)
            ctrl = RoutinePREventController(
                state_dir=root / "state", audit_path=root / "audit.jsonl",
                reconciler=lambda b: {"ok": False, "action": "changes_requested_routed", "reason": "changes_requested", "head_sha": b["head_sha"], "merged": False, "deploy_skipped": True},
                repair_router=default_agile_repair_router(agile),
                enqueue_fn=lambda b, e, s: f"wf_{e}",
            )
            ctrl.dispatch_rpc(_handoff_args("bind_ag"))
            pending = ctrl.process_queued_event("bind_ag", "ev_h1", SHA1, invoke_router=False)["_pending_repair"]
            rkey = f"{SHA1}:changes_requested"
            with self.assertRaises(TimeoutError):
                ctrl.dispatch_pending_repair(pending)
            # Server received handoff, local state has NOT marked routed (no false success)
            self.assertEqual(agile.post_calls, 1)
            st_mid = ctrl.get_target_status("bind_ag")
            self.assertEqual(st_mid["routed_repairs"], {})
            self.assertIn(rkey, st_mid["pending_repairs"])
            # Recovery queries list_handoffs first -> deduplicates without second post_handoff
            self.assertTrue(ctrl.dispatch_pending_repair(pending))
            self.assertEqual(agile.post_calls, 1)
            st_done = ctrl.get_target_status("bind_ag")
            self.assertEqual(st_done["pending_repairs"], {})
            entry = st_done["routed_repairs"][rkey]
            self.assertEqual(entry["delivery_kind"], "pending_engineering_handoff")
            self.assertTrue(entry["deduplicated"])
            self.assertEqual(entry["handoff_id"], "ho_1")
            self.assertIn("no worker started, no approval granted", agile.handoffs[0]["body"])
            self.assertFalse(agile.handoffs[0]["needs_human_approval"])

            # Fail-closed on malformed list_handoffs (non-list or empty-record list) or non-string post_handoff id
            for bad_list in ({"unexpected": True}, [{}], [{"id": 123}]):
                with self.assertRaises(RailViolation) as ctx1:
                    default_agile_repair_router(_FlakyAgile(bad_list=bad_list))(pending)
                self.assertEqual(ctx1.exception.code, "agile_handoff_check_failed")
            for bad_post in ({"ok": True}, {"id": 123}, {"id": "   "}):
                with self.assertRaises(RailViolation) as ctx2:
                    default_agile_repair_router(_FlakyAgile(bad_post=bad_post))(pending)
                self.assertEqual(ctx2.exception.code, "agile_handoff_post_failed")

    def test_handoff_retry_guards_against_mismatched_revoked_or_completed_requests(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            attempts = {"n": 0}

            def _flaky(bid: str, eid: str, sha: str) -> str:
                del bid, eid, sha
                attempts["n"] += 1
                if attempts["n"] == 1:
                    raise RuntimeError("enqueue_failed_once")
                return f"wf_{attempts['n']}"

            ctrl = RoutinePREventController(
                state_dir=root / "state", audit_path=root / "audit.jsonl",
                reconciler=lambda b: {"ok": True, "action": "waiting", "merged": False, "deploy_skipped": True},
                enqueue_fn=_flaky,
            )
            # First attempt fails enqueue; mismatched SHA or event_id cannot hijack retry
            with self.assertRaises(RuntimeError):
                ctrl.dispatch_rpc(_handoff_args("bind_safe", pr=16, sha=SHA1, eid="ev_s1"))
            with self.assertRaises(RailViolation) as ctx_sha:
                ctrl.dispatch_rpc(_handoff_args("bind_safe", pr=16, sha=SHA2, eid="ev_s1"))
            self.assertEqual(ctx_sha.exception.code, "routine_pr_binding_exists")
            with self.assertRaises(RailViolation) as ctx_eid:
                ctrl.dispatch_rpc(_handoff_args("bind_safe", pr=16, sha=SHA1, eid="ev_other"))
            self.assertEqual(ctx_eid.exception.code, "routine_pr_binding_exists")
            # Exact same handoff retries cleanly, then a duplicate handoff after success fails closed (no duplicate work)
            ok = ctrl.dispatch_rpc(_handoff_args("bind_safe", pr=16, sha=SHA1, eid="ev_s1"))
            self.assertTrue(ok["dispatched"])
            self.assertEqual(attempts["n"], 2)
            with self.assertRaises(RailViolation) as ctx_dup:
                ctrl.dispatch_rpc(_handoff_args("bind_safe", pr=16, sha=SHA1, eid="ev_s1"))
            self.assertEqual(ctx_dup.exception.code, "routine_pr_binding_exists")
            self.assertEqual(attempts["n"], 2)

            # Different binding ID cannot overwrite an active unmerged binding for the same PR
            with self.assertRaises(RailViolation) as ctx_pr:
                ctrl.dispatch_rpc(_handoff_args("bind_hijack", pr=16, sha=SHA1, eid="ev_hj"))
            self.assertEqual(ctx_pr.exception.code, "routine_pr_binding_exists")
            # Revoking an unqueued binding blocks retry without deleting files
            attempts["n"] = 0
            with self.assertRaises(RuntimeError):
                ctrl.dispatch_rpc(_handoff_args("bind_rev_retry", pr=17, sha=SHA1, eid="ev_r1"))
            ctrl.revoke_binding("bind_rev_retry", reason="cancelled")
            with self.assertRaises(RailViolation) as ctx_rev:
                ctrl.dispatch_rpc(_handoff_args("bind_rev_retry", pr=17, sha=SHA1, eid="ev_r1"))
            self.assertEqual(ctx_rev.exception.code, "routine_pr_binding_exists")
            self.assertTrue((root / "state" / "routine_pr_bindings" / "bind_safe.json").is_file())

    def test_draft_and_label_holds_survive_partial_events_until_authoritative_pr_update(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            calls: list[str] = []
            ctrl = RoutinePREventController(
                state_dir=root / "state", audit_path=root / "audit.jsonl",
                reconciler=lambda b: (calls.append(b["head_sha"]), {"ok": True, "action": "merged", "merged": True, "deploy_skipped": True})[1],
                enqueue_fn=lambda b, e, s: f"wf_{e}",
            )
            ctrl.register_assigned_pr_handoff(
                RoutinePRBinding("bind_hold_keep", "design-ref", "sovereignworks/sov-control", 21, "main", SHA1, ("test",)),
                event_id="ev_hk0",
            )
            r_draft = ctrl.dispatch_rpc({
                "op": "event", "event_id": "ev_hk_draft", "event_kind": "pr_updated",
                "repo": "sovereignworks/sov-control", "pr_number": 21, "head_sha": SHA1, "base_ref": "main",
                "draft": True, "hold_labels": [],
            })
            self.assertFalse(r_draft["dispatched"])
            self.assertEqual(r_draft["reason"], "pr_is_draft")

            # Partial events (check_completed, approval_recorded, repair_pushed, and pr_updated missing draft/hold_labels) MUST preserve hold
            for ev_args in (
                {"op": "event", "event_id": "ev_hk_chk", "event_kind": "check_completed", "repo": "sovereignworks/sov-control", "pr_number": 21, "head_sha": SHA1, "base_ref": "main"},
                {"op": "event", "event_id": "ev_hk_app", "event_kind": "approval_recorded", "repo": "sovereignworks/sov-control", "pr_number": 21, "head_sha": SHA1, "base_ref": "main"},
                {"op": "event", "event_id": "ev_hk_push", "event_kind": "repair_pushed", "repo": "sovereignworks/sov-control", "pr_number": 21, "head_sha": SHA2, "base_ref": "main"},
                {"op": "event", "event_id": "ev_hk_partial", "event_kind": "pr_updated", "repo": "sovereignworks/sov-control", "pr_number": 21, "head_sha": SHA1, "base_ref": "main"},
            ):
                res = ctrl.dispatch_rpc(ev_args)
                self.assertFalse(res["dispatched"], ev_args)
                self.assertEqual(res["reason"], "pr_is_draft", ev_args)
            # Direct RoutinePREvent("pr_updated") with omitted draft/hold_labels MUST also preserve hold (fail closed)
            r_direct_partial = ctrl.ingest_pr_event(RoutinePREvent("ev_hk_dir_part", "pr_updated", "sovereignworks/sov-control", 21, SHA1, "main"))
            self.assertFalse(r_direct_partial["dispatched"])
            self.assertEqual(r_direct_partial["reason"], "pr_is_draft")
            self.assertEqual(ctrl.get_target_status("bind_hold_keep")["hold_reason"], "pr_is_draft")
            # Already-queued initial handoff STILL stays held
            queued_res = ctrl.process_queued_event("bind_hold_keep", "ev_hk0", SHA1)
            self.assertEqual(queued_res["action"], "held")
            self.assertEqual(queued_res["reason"], "pr_is_draft")
            self.assertEqual(calls, [])

            # Authoritative fresh pr_updated with explicit draft=False & hold_labels=[] clears hold and dispatches
            r_clear = ctrl.dispatch_rpc({
                "op": "event", "event_id": "ev_hk_ready", "event_kind": "pr_updated",
                "repo": "sovereignworks/sov-control", "pr_number": 21, "head_sha": SHA2, "base_ref": "main",
                "draft": False, "hold_labels": [],
            })
            self.assertTrue(r_clear["dispatched"], r_clear)
            self.assertEqual(ctrl.get_target_status("bind_hold_keep")["hold_reason"], "")
            res_ok = ctrl.process_queued_event("bind_hold_keep", "ev_hk_ready", SHA2)
            self.assertEqual(res_ok["action"], "merged")
            self.assertEqual(calls, [SHA2])


            # Label-only hold survives check_completed and non-bool/None draft/hold_labels RPC payloads until explicit clear
            ctrl.register_assigned_pr_handoff(
                RoutinePRBinding("bind_lbl_hold", "design-ref", "sovereignworks/sov-control", 22, "main", SHA1, ("test",)),
                event_id="ev_lh0",
            )
            r_lbl = ctrl.dispatch_rpc({
                "op": "event", "event_id": "ev_lh_set", "event_kind": "pr_updated",
                "repo": "sovereignworks/sov-control", "pr_number": 22, "head_sha": SHA1, "base_ref": "main",
                "draft": False, "hold_labels": ["hold"],
            })
            self.assertEqual(r_lbl["reason"], "hold_label_present:hold")
            for bad_ev in (
                {"op": "event", "event_id": "ev_lh_chk", "event_kind": "check_completed", "repo": "sovereignworks/sov-control", "pr_number": 22, "head_sha": SHA1, "base_ref": "main"},
                {"op": "event", "event_id": "ev_lh_none", "event_kind": "pr_updated", "repo": "sovereignworks/sov-control", "pr_number": 22, "head_sha": SHA1, "base_ref": "main", "draft": None, "hold_labels": None},
            ):
                r_kept = ctrl.dispatch_rpc(bad_ev)
                self.assertFalse(r_kept["dispatched"])
                self.assertEqual(r_kept["reason"], "hold_label_present:hold")
            r_lbl_clear = ctrl.dispatch_rpc({
                "op": "event", "event_id": "ev_lh_clr", "event_kind": "pr_updated",
                "repo": "sovereignworks/sov-control", "pr_number": 22, "head_sha": SHA1, "base_ref": "main",
                "draft": False, "hold_labels": [],
            })
            self.assertTrue(r_lbl_clear["dispatched"])
            self.assertEqual(ctrl.get_target_status("bind_lbl_hold")["hold_reason"], "")


if __name__ == "__main__":
    unittest.main()
