"""End-to-end tests for sov-control 7-phase rails, role-separated human trust gates, MCP, and HTML5 Gallery."""
from __future__ import annotations

import json
import os
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from sov_control.clients import BundleGallery, ContractInspector
from sov_control.jobs import JobManager
from sov_control.mcp_server import make_control_server, make_gallery_server
from sov_control.models import (
    PHASE_AFTER_ACTION,
    PHASE_CHUNGUS,
    PHASE_PRE_SPRINT,
    PHASE_REEVAL_DONE,
    PHASE_RUNNING,
    PHASE_VISION,
    AuthError,
    RailViolation,
    atomic_write_json,
)
from sov_control.state_machine import ControlPlane


class FakeAgile:
    """In-memory stub of sov-agile RPC for deterministic end-to-end rail tests."""

    def __init__(self) -> None:
        self.visions: list[dict[str, Any]] = []
        self.mvps: list[dict[str, Any]] = []
        self.sprints: list[dict[str, Any]] = []
        self.stories: dict[str, list[dict[str, Any]]] = {}
        self.lint_ok: dict[str, bool] = {}
        self.approvals: list[dict[str, Any]] = []
        self.started_sprints: list[str] = []

    def rpc(self, op: str, **args: Any) -> Any:
        if op == "list_visions":
            return list(self.visions)
        if op == "list_mvps":
            return list(self.mvps)
        if op == "list_sprints":
            return list(self.sprints)
        if op == "list_sprint_stories":
            return list(self.stories.get(str(args["sprint_id"]), []))
        if op == "lint_story":
            sid = str(args["story_id"])
            return {"ok": self.lint_ok.get(sid, True), "issues": [] if self.lint_ok.get(sid, True) else ["missing_ac"]}
        if op == "sign_approval":
            self.approvals.append(args)
            return {"ok": True}
        if op == "start_sprint":
            spid = str(args["sprint_id"])
            self.started_sprints.append(spid)
            for s in self.sprints:
                if s["id"] == spid:
                    s["status"] = "active"
            return {"ok": True}
        raise AssertionError(f"unexpected agile op: {op}")


def _http(method: str, url: str, *, token: str | None = None, payload: Any = None, form: dict[str, str] | None = None) -> tuple[int, str]:
    headers: dict[str, str] = {}
    data: bytes | None = None
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if payload is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(payload).encode("utf-8")
    elif form is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
        data = urllib.parse.urlencode(form).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10.0) as resp:
            return resp.status, resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", errors="replace")


def _mcp_call(url: str, token: str, tool: str, args: dict[str, Any] | None = None) -> tuple[int, dict[str, Any]]:
    st, raw = _http("POST", f"{url}/mcp", token=token, payload={
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": tool, "arguments": args or {}},
    })
    return st, json.loads(raw)


class TestSovControlRailsAndMCP(unittest.TestCase):
    def _build_env(self, td: str):
        root = Path(td)
        state_dir = root / "state"
        oracles_dir = root / "oracles"
        bundles_dir = root / "bundles"
        oracles_dir.mkdir()
        bundles_dir.mkdir()

        agile = FakeAgile()
        started_hooks: list[tuple[str, str]] = []

        def init_hook(seed: dict[str, Any], contract_out: Path, html_out: Path) -> dict[str, Any]:
            atomic_write_json(contract_out, {
                "version": 1, "program": seed["program"], "sprint_id": seed["sprint_id"],
                "oracles": seed["oracles"], "amendments": [], "evaluations": [],
            })
            html_out.write_text(f"<!doctype html><h1>Pre-Sprint {seed['sprint_id']}</h1>", encoding="utf-8")
            return {"ok": True}

        def aa_hook(contract_path: Path, _uat: str, _auth: Path | None, html_out: Path, _ev: Path | None) -> dict[str, Any]:
            html_out.write_text(f"<!doctype html><h1>After-Action {contract_path.name}</h1>", encoding="utf-8")
            return {"evaluate": {"ok": True}, "after_action": {"ok": True}}

        def stage_runner(stage: str, params: dict[str, Any]) -> dict[str, Any]:
            if stage == "audit":
                agile.sprints.append({"id": "sp1", "status": "planned"})
                agile.stories["sp1"] = [{"id": "st1", "title": "Story 1", "status": "backlog"}]
            elif stage == "sprint-review":
                agile.sprints.append({"id": "sp2", "status": "planned"})
                agile.stories["sp2"] = [{"id": "st2", "title": "Story 2", "status": "backlog"}]
            return {"ok": True, "stage": stage, "program": params["program"]}

        contracts = ContractInspector(oracles_dir)
        gallery = BundleGallery(bundles_dir, "http://127.0.0.1:0")
        control = ControlPlane(
            state_dir=state_dir, agile=agile, contracts=contracts, gallery=gallery,  # type: ignore[arg-type]
            init_oracle_hook=init_hook, after_action_hook=aa_hook,
            sprint_start_hook=lambda p, s, _c: started_hooks.append((p, s)),
        )
        jobs = JobManager(state_dir=state_dir, control=control, stage_runner=stage_runner)
        tokens = {
            "cockpit-tok-123": {"principal": "neon", "scope": "cockpit"},
            "human-tok-999": {"principal": "mark", "scope": "human"},
        }
        ctrl_srv = make_control_server("127.0.0.1", 0, control=control, jobs=jobs, tokens=tokens)
        gal_srv = make_gallery_server("127.0.0.1", 0, control=control, gallery=gallery, tokens=tokens)
        gallery.gallery_base_url = f"http://127.0.0.1:{gal_srv.server_address[1]}"
        threading.Thread(target=ctrl_srv.serve_forever, daemon=True).start()
        threading.Thread(target=gal_srv.serve_forever, daemon=True).start()
        self.addCleanup(ctrl_srv.server_close)
        self.addCleanup(ctrl_srv.shutdown)
        self.addCleanup(gal_srv.server_close)
        self.addCleanup(gal_srv.shutdown)
        ctrl_url = f"http://127.0.0.1:{ctrl_srv.server_address[1]}"
        gal_url = f"http://127.0.0.1:{gal_srv.server_address[1]}"
        return agile, control, jobs, started_hooks, ctrl_url, gal_url, oracles_dir, bundles_dir

    def test_full_7_phase_lifecycle_and_role_separated_human_gates(self):
        with tempfile.TemporaryDirectory() as td:
            agile, control, _jobs, started_hooks, ctrl_url, gal_url, _odir, _bdir = self._build_env(td)

            # 0. Unauthenticated MCP fails closed (401)
            st_unauth, _ = _http("POST", f"{ctrl_url}/mcp", payload={"jsonrpc": "2.0", "id": 1, "method": "ping"})
            self.assertEqual(st_unauth, 401)

            # Cockpit tools/list MUST NOT expose confirm_approval; human tools/list MUST.
            _, c_list = _http("POST", f"{ctrl_url}/mcp", token="cockpit-tok-123", payload={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
            c_names = {t["name"] for t in json.loads(c_list)["result"]["tools"]}
            self.assertNotIn("confirm_approval", c_names)
            _, h_list = _http("POST", f"{ctrl_url}/mcp", token="human-tok-999", payload={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
            h_names = {t["name"] for t in json.loads(h_list)["result"]["tools"]}
            self.assertIn("confirm_approval", h_names)

            # 1. INIT -> VISION_NEGOTIATION
            st, r = _mcp_call(ctrl_url, "cockpit-tok-123", "register_program", {"program": "DEMO", "repo_slug": "demo", "uat_url": "http://127.0.0.1:9"})
            self.assertEqual(st, 200)
            self.assertEqual(json.loads(r["result"]["content"][0]["text"])["phase"], PHASE_VISION)

            # Rail: lock_vision MUST fail until Vision + MVP exist in sov-agile
            _, r_err = _mcp_call(ctrl_url, "cockpit-tok-123", "lock_vision", {"program": "DEMO", "note": "locked"})
            self.assertTrue(r_err["result"]["isError"])
            self.assertEqual(json.loads(r_err["result"]["content"][0]["text"])["code"], "vision_or_mvp_missing")

            # 2. VISION -> CHUNGUS_READY
            agile.visions.append({"id": "v1"})
            agile.mvps.append({"id": "m1"})
            _, r_lv = _mcp_call(ctrl_url, "cockpit-tok-123", "lock_vision", {"program": "DEMO", "note": "Vision & MVP agreed"})
            self.assertEqual(json.loads(r_lv["result"]["content"][0]["text"])["phase"], PHASE_CHUNGUS)

            # 3. CHUNGUS_READY -> PRE_SPRINT_REVIEW (async job)
            _, r_ch = _mcp_call(ctrl_url, "cockpit-tok-123", "run_chungus", {"program": "DEMO"})
            job_id = json.loads(r_ch["result"]["content"][0]["text"])["job_id"]
            for _ in range(40):
                _, r_j = _mcp_call(ctrl_url, "cockpit-tok-123", "get_job", {"job_id": job_id})
                jd = json.loads(r_j["result"]["content"][0]["text"])
                if jd["status"] != "running":
                    self.assertEqual(jd["status"], "succeeded", jd)
                    break
                time.sleep(0.05)
            self.assertEqual(control.get_program_state("DEMO")["phase"], PHASE_PRE_SPRINT)

            # Rail: request_sprint_approval MUST fail before Pre-Sprint HTML5 Explainer exists
            _, r_nopre = _mcp_call(ctrl_url, "cockpit-tok-123", "request_sprint_approval", {"program": "DEMO", "sprint_id": "sp1"})
            self.assertTrue(r_nopre["result"]["isError"])
            self.assertEqual(json.loads(r_nopre["result"]["content"][0]["text"])["code"], "missing_pre_sprint_html")

            # 4. Generate Pre-Sprint Explainer -> request_sprint_approval
            seed = {"title": "Sprint 1", "oracles": [{"id": "ORC-01", "name": "Health", "kind": "http", "status": "active", "check": {"method": "GET", "path": "/healthz", "expect_status": 200}}]}
            _, r_pre = _mcp_call(ctrl_url, "cockpit-tok-123", "generate_pre_sprint_preview", {"program": "DEMO", "sprint_id": "sp1", "seed": seed})
            pre_state = json.loads(r_pre["result"]["content"][0]["text"])
            self.assertIn("pre_sprint", pre_state["bundle_urls"])

            # Verify HTML5 Gallery serves both index and the pre-sprint bundle
            st_idx, idx_html = _http("GET", f"{gal_url}/")
            self.assertEqual(st_idx, 200)
            self.assertIn("DEMO", idx_html)
            st_pre, pre_html = _http("GET", pre_state["bundle_urls"]["pre_sprint"])
            self.assertEqual(st_pre, 200)
            self.assertIn("Pre-Sprint sp1", pre_html)

            _, r_req = _mcp_call(ctrl_url, "cockpit-tok-123", "request_sprint_approval", {"program": "DEMO", "sprint_id": "sp1"})
            req_data = json.loads(r_req["result"]["content"][0]["text"])
            apr_id = req_data["approval_id"]

            # CRITICAL RAIL: cockpit token MUST be blocked (403) on BOTH /mcp AND /v1/confirm AND gallery form!
            st_forb, _ = _mcp_call(ctrl_url, "cockpit-tok-123", "confirm_approval", {"approval_id": apr_id, "decision": "approve", "reviewer": "ai", "note": "self"})
            self.assertEqual(st_forb, 403)
            st_forb2, _ = _http("POST", f"{ctrl_url}/v1/confirm", token="cockpit-tok-123", payload={"approval_id": apr_id, "decision": "approve", "reviewer": "ai", "note": "self"})
            self.assertEqual(st_forb2, 403)
            st_forb3, _ = _http("POST", f"{gal_url}/confirm/{apr_id}", form={"human_token": "cockpit-tok-123", "decision": "approve", "reviewer": "ai", "note": "self"})
            self.assertEqual(st_forb3, 403)
            self.assertEqual(control.get_program_state("DEMO")["phase"], PHASE_PRE_SPRINT)

            # Human confirms via out-of-band gallery form with human token -> SPRINT_RUNNING!
            st_ok, ok_html = _http("POST", f"{gal_url}/confirm/{apr_id}", form={"human_token": "human-tok-999", "decision": "approve", "reviewer": "mark", "note": "Looks great"})
            self.assertEqual(st_ok, 200)
            self.assertIn("Success:", ok_html)
            self.assertEqual(control.get_program_state("DEMO")["phase"], PHASE_RUNNING)
            self.assertEqual(agile.started_sprints, ["sp1"])
            self.assertEqual(started_hooks, [("DEMO", "sp1")])

            # 5. Mid-sprint build_after_action (story NOT verified yet) renders HTML5 WITHOUT leaving SPRINT_RUNNING
            _, r_mid = _mcp_call(ctrl_url, "cockpit-tok-123", "build_after_action", {"program": "DEMO"})
            mid_st = json.loads(r_mid["result"]["content"][0]["text"])
            self.assertEqual(mid_st["phase"], PHASE_RUNNING)
            self.assertIn("after_action", mid_st["bundle_urls"])

            # Mark story verified + inject a pending_human_review Living Oracle amendment
            agile.stories["sp1"][0]["status"] = "verified"
            cpath = Path(control.get_program_state("DEMO")["oracle_contract"]["path"])
            cdata = json.loads(cpath.read_text(encoding="utf-8"))
            cdata["amendments"].append({
                "amendment_id": "AMD-001", "oracle_id": "ORC-01", "action": "amend", "direction": "relaxed",
                "status": "pending_human_review", "needs_human_review": True,
                "before": {"detail": "old"}, "after": {"detail": "updated detail"},
                "reason": "observed live diff", "evidence": "curl output",
            })
            atomic_write_json(cpath, cdata)

            # Final build_after_action now transitions SPRINT_RUNNING -> AFTER_ACTION_REVIEW
            _, r_aa = _mcp_call(ctrl_url, "cockpit-tok-123", "build_after_action", {"program": "DEMO"})
            self.assertEqual(json.loads(r_aa["result"]["content"][0]["text"])["phase"], PHASE_AFTER_ACTION)

            # CRITICAL RAIL: submit_sprint_review MUST fail while AMD-001 is unresolved!
            _, r_blk = _mcp_call(ctrl_url, "cockpit-tok-123", "submit_sprint_review", {"program": "DEMO", "human_feedback": "Move login button to top right"})
            self.assertTrue(r_blk["result"]["isError"])
            self.assertEqual(json.loads(r_blk["result"]["content"][0]["text"])["code"], "unresolved_oracle_amendments")

            # Request Oracle resolution + Human confirms via /v1/confirm
            _, r_ores = _mcp_call(ctrl_url, "cockpit-tok-123", "request_oracle_resolution", {
                "program": "DEMO", "amendment_id": "AMD-001", "proposed_decision": "approve", "rationale": "Mark agreed",
            })
            o_apr_id = json.loads(r_ores["result"]["content"][0]["text"])["approval_id"]
            st_c, raw_c = _http("POST", f"{ctrl_url}/v1/confirm", token="human-tok-999", payload={
                "approval_id": o_apr_id, "decision": "approve", "reviewer": "mark", "note": "Confirmed live behavior",
            })
            self.assertEqual(st_c, 200, raw_c)
            self.assertEqual(json.loads(raw_c)["contract_version"], 2)
            self.assertEqual(json.loads(cpath.read_text(encoding="utf-8"))["oracles"][0]["detail"], "updated detail")

            # 6. Now submit_sprint_review succeeds -> BACKLOG_REEVAL_DONE -> loops to PRE_SPRINT_REVIEW for sp2!
            _, r_sr = _mcp_call(ctrl_url, "cockpit-tok-123", "submit_sprint_review", {"program": "DEMO", "human_feedback": "Move login button to top right and add autosave"})
            sr_job = json.loads(r_sr["result"]["content"][0]["text"])["job_id"]
            for _ in range(40):
                _, r_j2 = _mcp_call(ctrl_url, "cockpit-tok-123", "get_job", {"job_id": sr_job})
                jd2 = json.loads(r_j2["result"]["content"][0]["text"])
                if jd2["status"] != "running":
                    self.assertEqual(jd2["status"], "succeeded", jd2)
                    break
                time.sleep(0.05)
            self.assertEqual(control.get_program_state("DEMO")["phase"], PHASE_REEVAL_DONE)

            _, r_pre2 = _mcp_call(ctrl_url, "cockpit-tok-123", "generate_pre_sprint_preview", {"program": "DEMO", "sprint_id": "sp2", "seed": seed})
            self.assertEqual(json.loads(r_pre2["result"]["content"][0]["text"])["phase"], PHASE_PRE_SPRINT)

    def test_tamper_detection_symlink_escape_and_sync_onboarding(self):
        with tempfile.TemporaryDirectory() as td:
            agile, control, _jobs, _hooks, _ctrl_url, gal_url, odir, bdir = self._build_env(td)
            agile.visions.append({"id": "v1"})
            agile.mvps.append({"id": "m1"})
            agile.sprints.append({"id": "sp2", "status": "planned"})
            agile.stories["sp2"] = [{"id": "s2", "title": "Story 2", "status": "backlog"}]
            cpath = odir / "codex-sp2.json"
            atomic_write_json(cpath, {"version": 1, "oracles": [{"id": "ORC-1", "status": "active"}], "amendments": [], "evaluations": []})
            pre_file = bdir / "codex-sp2-pre.html"
            pre_file.write_text("<h1>Original Preview</h1>", encoding="utf-8")

            st = control.sync_program_state(
                program="CODEX", repo_slug="the-infinite-codex", uat_url="http://sov-apps:8091",
                sprint_id="sp2", oracle_contract_path=str(cpath), pre_sprint_html="codex-sp2-pre.html",
            )
            self.assertEqual(st["phase"], PHASE_PRE_SPRINT)

            # Request approval, then tamper with HTML5 file before human confirms -> MUST fail closed!
            req = control.request_sprint_approval(program="CODEX", sprint_id="sp2")
            pre_file.write_text("<h1>TAMPERED Preview</h1>", encoding="utf-8")
            with self.assertRaises(RailViolation) as ctx:
                control.confirm_approval(scope="human", approval_id=req["approval_id"], decision="approve", reviewer="mark", note="ok")
            self.assertEqual(ctx.exception.code, "pre_sprint_html_tampered")

            # Cockpit scope direct call to confirm_approval raises AuthError
            with self.assertRaises(AuthError):
                control.confirm_approval(scope="cockpit", approval_id=req["approval_id"], decision="approve", reviewer="ai", note="no")

            # Gallery rejects path traversal and symlinks
            secret_file = Path(td) / "secret.html"
            secret_file.write_text("SECRET", encoding="utf-8")
            os.symlink(secret_file, bdir / "link.html")
            st_sym, _ = _http("GET", f"{gal_url}/bundles/link.html")
            self.assertEqual(st_sym, 404)
            st_trav, _ = _http("GET", f"{gal_url}/bundles/..%2Fsecret.html")
            self.assertEqual(st_trav, 404)


if __name__ == "__main__":
    unittest.main()
