"""Tests for opt-in --allow-cockpit-confirm (chat-delegated approvals) and resume_paused_sprint."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from sov_control.clients import BundleGallery, ContractInspector
from sov_control.jobs import JobManager
from sov_control.mcp_server import handle_mcp_payload
from sov_control.models import PHASE_PRE_SPRINT, PHASE_RUNNING, AuthError, RailViolation
from sov_control.state_machine import ControlPlane


class _FakeAgile:
    def __init__(self, sprint_status: str = "planned") -> None:
        self.sprint_status = sprint_status
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def rpc(self, op: str, **kwargs: Any) -> Any:
        self.calls.append((op, kwargs))
        if op == "list_visions":
            return [{"id": "vis-1", "version": 1}]
        if op == "list_mvps":
            return [{"id": "mvp-1", "title": "MVP 1"}]
        if op == "list_sprints":
            return [{"id": "sp-2", "status": self.sprint_status}]
        if op == "list_sprint_stories":
            return [{"id": "st-1", "title": "CODEX-02c Login", "status": "ready", "body": "ok", "current_version": 1}]
        if op == "lint_story":
            return {"ok": True, "findings": []}
        if op == "start_sprint":
            self.sprint_status = "active"
            return {"ok": True, "status": "active"}
        if op == "resume_sprint":
            self.sprint_status = "active"
            return {"ok": True, "status": "active"}
        return {"ok": True}


class TestCockpitConfirmAndResume(unittest.TestCase):
    def _setup_env(self, td: str, *, allow_cockpit_confirm: bool) -> tuple[ControlPlane, JobManager, _FakeAgile, list[tuple[str, str, Path]]]:
        root = Path(td)
        oracles, bundles, state = root / "oracles", root / "bundles", root / "state"
        oracles.mkdir()
        bundles.mkdir()
        state.mkdir()
        cpath = oracles / "codex-sp2.json"
        cpath.write_text(json.dumps({
            "version": 1, "program": "CODEX", "sprint_id": "sp-2",
            "oracles": [{"id": "ORC-01", "status": "active", "kind": "http", "check": {"path": "/healthz"}}],
            "amendments": [], "evaluations": [],
        }), encoding="utf-8")
        (bundles / "codex-sp2-pre.html").write_text("<html>preview</html>", encoding="utf-8")
        agile = _FakeAgile("planned")
        triggers: list[tuple[str, str, Path]] = []
        ctrl = ControlPlane(
            state_dir=state, agile=agile, agile_human=agile,
            contracts=ContractInspector(oracles), gallery=BundleGallery(bundles, "http://sov-factory:18786"),
            sprint_start_hook=lambda inst, sid, cp: triggers.append((inst, sid, cp)),
            allow_cockpit_confirm=allow_cockpit_confirm,
        )
        ctrl.sync_program_state(
            scope="human", program="CODEX", repo_slug="the-infinite-codex",
            uat_url="http://sov-apps:8091", sprint_id="sp-2",
            oracle_contract_path=str(cpath), pre_sprint_html="codex-sp2-pre.html",
        )
        jobs = JobManager(state_dir=state, control=ctrl)
        return ctrl, jobs, agile, triggers

    def test_default_strict_mode_blocks_cockpit_confirm_and_resume(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ctrl, jobs, _, _ = self._setup_env(td, allow_cockpit_confirm=False)
            st, resp = handle_mcp_payload(ctrl, jobs, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, scope="cockpit", principal="neon")
            self.assertEqual(st, 200)
            names = {t["name"] for t in resp["result"]["tools"]}  # type: ignore[index]
            self.assertNotIn("confirm_approval", names)
            self.assertNotIn("resume_paused_sprint", names)
            self.assertNotIn("sync_program_state", names)

            req = ctrl.request_sprint_approval(program="CODEX", sprint_id="sp-2")
            st2, _ = handle_mcp_payload(
                ctrl, jobs,
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "confirm_approval", "arguments": {"approval_id": req["approval_id"], "decision": "approve", "reviewer": "mark", "note": "go"}}},
                scope="cockpit", principal="neon",
            )
            self.assertEqual(st2, 403)
            st3, _ = handle_mcp_payload(
                ctrl, jobs,
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "resume_paused_sprint", "arguments": {"program": "CODEX", "reason": "fix"}}},
                scope="cockpit", principal="neon",
            )
            self.assertEqual(st3, 403)
            # Pin state-machine layer directly too (not just MCP dispatch).
            with self.assertRaises(AuthError):
                ctrl.confirm_approval(scope="cockpit", principal="neon", approval_id=req["approval_id"], decision="approve", reviewer="mark", note="go")
            with self.assertRaises(AuthError):
                ctrl.resume_paused_sprint(scope="cockpit", principal="neon", program="CODEX", reason="fix")
            with self.assertRaises(AuthError):
                ctrl.build_after_action(scope="cockpit", program="CODEX", finalize=True)

            # Direct human confirmation records confirmation_mode='human_direct' and unprefixed quote.
            ok_h = ctrl.confirm_approval(scope="human", principal="mark-cli", approval_id=req["approval_id"], decision="approve", reviewer="mark", note="LGTM")
            self.assertTrue(ok_h["ok"])
            audit = [json.loads(ln) for ln in (Path(td) / "state" / "audit.jsonl").read_text().splitlines() if ln.strip()]
            self.assertTrue(any(e.get("event") == "confirm_approval" and e.get("confirmation_mode") == "human_direct" for e in audit))

    def test_opt_in_cockpit_confirm_and_resume_preserve_all_rails_and_sha_pins(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ctrl, jobs, agile, triggers = self._setup_env(td, allow_cockpit_confirm=True)
            st, resp = handle_mcp_payload(ctrl, jobs, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, scope="cockpit", principal="neon")
            self.assertEqual(st, 200)
            names = {t["name"] for t in resp["result"]["tools"]}  # type: ignore[index]
            self.assertIn("confirm_approval", names)
            self.assertIn("resume_paused_sprint", names)
            self.assertNotIn("sync_program_state", names)

            # Unknown scopes fail closed with empty tools/list and 403 even with allow_cockpit_confirm=True.
            for bad_scope in ("agent", "", "Cockpit"):
                st_u, resp_u = handle_mcp_payload(ctrl, jobs, {"jsonrpc": "2.0", "id": 10, "method": "tools/list"}, scope=bad_scope, principal="x")
                self.assertEqual(st_u, 200)
                self.assertEqual(resp_u["result"]["tools"], [])  # type: ignore[index]
                st_c, _ = handle_mcp_payload(ctrl, jobs, {"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "list_programs", "arguments": {}}}, scope=bad_scope, principal="x")
                self.assertEqual(st_c, 403)

            # sync_program_state and finalize=True stay strictly human-only even with allow_cockpit_confirm=True.
            st_sync, _ = handle_mcp_payload(
                ctrl, jobs,
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "sync_program_state", "arguments": {}}},
                scope="cockpit", principal="neon",
            )
            self.assertEqual(st_sync, 403)
            with self.assertRaises(AuthError):
                ctrl.build_after_action(scope="cockpit", program="CODEX", finalize=True)

            # resume_paused_sprint rejects wrong phase (PRE_SPRINT_REVIEW) and empty reason.
            with self.assertRaises(RailViolation) as ctx_ph:
                ctrl.resume_paused_sprint(scope="cockpit", principal="neon", program="CODEX", reason="too early")
            self.assertEqual(ctx_ph.exception.code, "invalid_phase_transition")
            with self.assertRaises(RailViolation) as ctx_empty:
                ctrl.resume_paused_sprint(scope="cockpit", principal="neon", program="CODEX", reason="   ")
            self.assertEqual(ctx_empty.exception.code, "missing_reason")

            # Tampered HTML still fails SHA-256 verification even when cockpit confirms.
            req = ctrl.request_sprint_approval(program="CODEX", sprint_id="sp-2")
            (Path(td) / "bundles" / "codex-sp2-pre.html").write_text("<html>tampered</html>", encoding="utf-8")
            with self.assertRaises(RailViolation) as ctx:
                ctrl.confirm_approval(scope="cockpit", principal="neon", approval_id=req["approval_id"], decision="approve", reviewer="mark", note="go for it")
            self.assertEqual(ctx.exception.code, "pre_sprint_html_tampered")
            self.assertEqual(ctrl.get_program_state("CODEX")["phase"], PHASE_PRE_SPRINT)

            # Fresh request + untampered confirm succeeds via cockpit MCP with downstream delegation marker.
            req2 = ctrl.request_sprint_approval(program="CODEX", sprint_id="sp-2")
            st_ok, ok_resp = handle_mcp_payload(
                ctrl, jobs,
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "confirm_approval", "arguments": {"approval_id": req2["approval_id"], "decision": "approve", "reviewer": "mark", "note": "go for it"}}},
                scope="cockpit", principal="neon",
            )
            self.assertEqual(st_ok, 200)
            payload = json.loads(ok_resp["result"]["content"][0]["text"])  # type: ignore[index]
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["phase"], PHASE_RUNNING)
            self.assertEqual(len(triggers), 1)
            sign_calls = [kw for op, kw in agile.calls if op == "sign_approval"]
            self.assertTrue(sign_calls[-1]["verbatim_quote"].startswith("[cockpit_delegated:neon] "))

            # resume_paused_sprint rejects an active sprint when no prior trigger warning exists.
            with self.assertRaises(RailViolation) as ctx2:
                ctrl.resume_paused_sprint(scope="cockpit", principal="neon", program="CODEX", reason="fixed")
            self.assertEqual(ctx2.exception.code, "invalid_sprint_status")

            # Hook failure on resume is recorded in audit and allows idempotent re-trigger retry while active.
            agile.sprint_status = "paused"
            fail_once = {"fail": True}

            def flaky_hook(inst: str, sid: str, cp: Path) -> None:
                if fail_once["fail"]:
                    fail_once["fail"] = False
                    raise RuntimeError("transient_systemd_err")
                triggers.append((inst, sid, cp))

            ctrl.sprint_start_hook = flaky_hook
            r_fail = ctrl.resume_paused_sprint(scope="cockpit", principal="neon", program="CODEX", reason="Fixed venv")
            self.assertIn("transient_systemd_err", r_fail["loop_trigger_warning"])
            self.assertEqual(agile.sprint_status, "active")

            # Idempotent retry succeeds without calling resume_sprint a second time.
            resume_count_before = sum(1 for op, _ in agile.calls if op == "resume_sprint")
            st_retry, retry_resp = handle_mcp_payload(
                ctrl, jobs,
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "resume_paused_sprint", "arguments": {"program": "CODEX", "reason": "Retry loop trigger"}}},
                scope="cockpit", principal="neon",
            )
            self.assertEqual(st_retry, 200)
            retry_payload = json.loads(retry_resp["result"]["content"][0]["text"])  # type: ignore[index]
            self.assertTrue(retry_payload["retrying_trigger"])
            self.assertEqual(retry_payload["loop_trigger_warning"], "")
            self.assertEqual(sum(1 for op, _ in agile.calls if op == "resume_sprint"), resume_count_before)
            self.assertEqual(len(triggers), 2)

            # Cockpit oracle_resolution confirm works end-to-end when pending amendment exists.
            cpath = Path(td) / "oracles" / "codex-sp2.json"
            cdata = json.loads(cpath.read_text(encoding="utf-8"))
            cdata["amendments"].append({
                "amendment_id": "AMD-001", "oracle_id": "ORC-01", "action": "amend", "direction": "tightened",
                "reason": "better", "evidence": "live", "needs_human_review": True, "after": {"detail": "tight"},
            })
            cpath.write_text(json.dumps(cdata), encoding="utf-8")
            o_req = ctrl.request_oracle_resolution(program="CODEX", amendment_id="AMD-001", proposed_decision="approve", rationale="Mark approved in chat")
            o_res = ctrl.confirm_approval(scope="cockpit", principal="neon", approval_id=o_req["approval_id"], decision="approve", reviewer="mark", note="looks good")
            self.assertTrue(o_res["ok"])

            audit_lines = [json.loads(ln) for ln in (Path(td) / "state" / "audit.jsonl").read_text().splitlines() if ln.strip()]
            self.assertTrue(any(e.get("event") == "confirm_approval" and e.get("confirmation_mode") == "cockpit_delegated" for e in audit_lines))
            self.assertTrue(any(e.get("event") == "resume_paused_sprint" and e.get("loop_trigger_warning") == "transient_systemd_err" for e in audit_lines))


if __name__ == "__main__":
    unittest.main()
