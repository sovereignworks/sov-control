"""End-to-end tests for sov-control 7-phase rails, role-separated human trust gates, MCP, and read-only Gallery."""
from __future__ import annotations

import json
import tempfile
import threading
import time
import unittest
import urllib.error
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
    atomic_write_json,
)
from sov_control.state_machine import ControlPlane


class FakeAgile:
    """In-memory stub of sov-agile RPC matching exact production signatures."""

    def __init__(self) -> None:
        self.visions: list[dict[str, Any]] = []
        self.mvps: list[dict[str, Any]] = []
        self.sprints: list[dict[str, Any]] = []
        self.stories: dict[str, list[dict[str, Any]]] = {}
        self.lint_ok: dict[str, bool] = {}
        self.approvals: list[dict[str, Any]] = []
        self.started_sprints: list[str] = []
        self.evidence: dict[str, list[dict[str, Any]]] = {}

    def rpc(self, op: str, **args: Any) -> Any:
        if op == "list_visions":
            return list(self.visions)
        if op == "list_mvps":
            return list(self.mvps)
        if op == "list_sprints":
            return [s for s in self.sprints if s.get("program_code", args.get("program_code")) == args.get("program_code")]
        if op == "list_sprint_stories":
            return list(self.stories.get(str(args["sprint_id"]), []))
        if op == "lint_story":
            sid = str(args["story_id"])
            return {"ok": self.lint_ok.get(sid, True), "issues": [] if self.lint_ok.get(sid, True) else ["missing_ac"]}
        if op == "sign_approval":
            assert args["artifact_kind"] == "sprint" and args["outcome"] == "approved" and args["verbatim_quote"]
            self.approvals.append(args)
            return {"ok": True}
        if op == "start_sprint":
            spid = str(args["sprint_id"])
            self.started_sprints.append(spid)
            for s in self.sprints:
                if s["id"] == spid:
                    s["status"] = "active"
            return {"ok": True}
        if op == "record_evidence":
            sid = str(args["story_id"])
            self.evidence.setdefault(sid, []).append(dict(args))
            return {"id": f"ev-{len(self.evidence[sid])}"}
        if op == "story_history":
            return {"evidence": list(self.evidence.get(str(args["story_id"]), [])), "deliveries": [], "reviews": []}
        raise AssertionError(f"unexpected agile op: {op}")


def http_req(method: str, url: str, *, token: str | None = None, payload: Any = None, raw_headers: dict[str, str] | None = None) -> tuple[int, dict[str, str], str]:
    headers = dict(raw_headers or {})
    data: bytes | None = None
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if payload is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10.0) as resp:
            return resp.status, dict(resp.headers.items()), resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers.items()), exc.read().decode("utf-8", errors="replace")


def mcp_call(url: str, token: str, tool: str, args: dict[str, Any] | None = None) -> tuple[int, dict[str, Any]]:
    st, _, raw = http_req("POST", f"{url}/mcp", token=token, payload={
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": tool, "arguments": args or {}},
    })
    return st, json.loads(raw)


def build_test_env(test_case: unittest.TestCase, td: str, *, fail_start_hook: bool = False):
    root = Path(td)
    state_dir, oracles_dir, bundles_dir = root / "state", root / "oracles", root / "bundles"
    auth_dir, evidence_dir = root / "auth", root / "evidence"
    for d in (oracles_dir, bundles_dir, auth_dir, evidence_dir):
        d.mkdir(parents=True)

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
            agile.sprints.append({"id": "sprint-001", "program_code": params["program"], "status": "planned"})
            agile.stories["sprint-001"] = [{"id": "st1", "title": "Story 1", "body": "AC", "status": "backlog"}]
        elif stage == "sprint-review":
            agile.sprints.append({"id": "sprint-002", "program_code": params["program"], "status": "planned"})
            agile.stories["sprint-002"] = [{"id": "st2", "title": "Story 2", "body": "AC", "status": "backlog"}]
        return {"ok": True, "stage": stage, "program": params["program"]}

    def start_hook(loop_inst: str, sid: str, _c: Path) -> None:
        if fail_start_hook:
            raise RuntimeError("systemctl_unavailable")
        started_hooks.append((loop_inst, sid))

    contracts = ContractInspector(oracles_dir, auth_dir=auth_dir, evidence_dir=evidence_dir)
    gallery = BundleGallery(bundles_dir, "http://127.0.0.1:0")
    control = ControlPlane(
        state_dir=state_dir, agile=agile, agile_human=agile, contracts=contracts, gallery=gallery,  # type: ignore[arg-type]
        allowed_uat_hosts=("sov-apps", "127.0.0.1"),
        init_oracle_hook=init_hook, after_action_hook=aa_hook, sprint_start_hook=start_hook,
    )
    jobs = JobManager(state_dir=state_dir, control=control, stage_runner=stage_runner)
    tokens = {
        "cockpit-tok-123": {"principal": "neon", "scope": "cockpit"},
        "human-tok-999": {"principal": "mark", "scope": "human"},
    }
    ctrl_srv = make_control_server("127.0.0.1", 0, control=control, jobs=jobs, tokens=tokens)
    gal_srv = make_gallery_server("127.0.0.1", 0, control=control, gallery=gallery)
    gallery.gallery_base_url = f"http://127.0.0.1:{gal_srv.server_address[1]}"
    threading.Thread(target=ctrl_srv.serve_forever, daemon=True).start()
    threading.Thread(target=gal_srv.serve_forever, daemon=True).start()
    test_case.addCleanup(ctrl_srv.server_close)
    test_case.addCleanup(ctrl_srv.shutdown)
    test_case.addCleanup(gal_srv.server_close)
    test_case.addCleanup(gal_srv.shutdown)
    return agile, control, jobs, started_hooks, f"http://127.0.0.1:{ctrl_srv.server_address[1]}", gallery.gallery_base_url, oracles_dir, bundles_dir, auth_dir, evidence_dir


class TestSovControlLifecycle(unittest.TestCase):
    def test_full_7_phase_lifecycle_and_role_separated_human_gates(self):
        with tempfile.TemporaryDirectory() as td:
            agile, control, _jobs, started_hooks, ctrl_url, gal_url, *_ = build_test_env(self, td)

            # Unauthenticated MCP fails closed (401)
            st_u, _, _ = http_req("POST", f"{ctrl_url}/mcp", payload={"jsonrpc": "2.0", "id": 1, "method": "ping"})
            self.assertEqual(st_u, 401)

            # Cockpit tools/list hides human-only tools (confirm_approval, sync_program_state)
            _, _, c_list = http_req("POST", f"{ctrl_url}/mcp", token="cockpit-tok-123", payload={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
            c_names = {t["name"] for t in json.loads(c_list)["result"]["tools"]}
            self.assertNotIn("confirm_approval", c_names)
            self.assertNotIn("sync_program_state", c_names)

            # 1. INIT -> VISION -> CHUNGUS_READY
            mcp_call(ctrl_url, "cockpit-tok-123", "register_program", {"program": "DEMO", "repo_slug": "demo", "uat_url": "http://127.0.0.1:9"})
            _, r_err = mcp_call(ctrl_url, "cockpit-tok-123", "lock_vision", {"program": "DEMO", "note": "locked"})
            self.assertEqual(json.loads(r_err["result"]["content"][0]["text"])["code"], "vision_or_mvp_missing")
            agile.visions.append({"id": "v1"})
            agile.mvps.append({"id": "m1"})
            _, r_lv = mcp_call(ctrl_url, "cockpit-tok-123", "lock_vision", {"program": "DEMO", "note": "Vision & MVP agreed"})
            self.assertEqual(json.loads(r_lv["result"]["content"][0]["text"])["phase"], PHASE_CHUNGUS)

            # 2. CHUNGUS_READY -> PRE_SPRINT_REVIEW
            _, r_ch = mcp_call(ctrl_url, "cockpit-tok-123", "run_chungus", {"program": "DEMO"})
            job_id = json.loads(r_ch["result"]["content"][0]["text"])["job_id"]
            for _ in range(40):
                _, r_j = mcp_call(ctrl_url, "cockpit-tok-123", "get_job", {"job_id": job_id})
                jd = json.loads(r_j["result"]["content"][0]["text"])
                if jd["status"] != "running":
                    self.assertEqual(jd["status"], "succeeded", jd)
                    break
                time.sleep(0.05)
            self.assertEqual(control.get_program_state("DEMO")["phase"], PHASE_PRE_SPRINT)

            # 3. Generate Pre-Sprint Explainer -> request_sprint_approval
            seed = {"title": "Sprint 1", "oracles": [{"id": "ORC-01", "name": "Health", "kind": "http", "status": "active", "check": {"method": "GET", "path": "/healthz", "expect_status": 200}}]}
            _, r_pre = mcp_call(ctrl_url, "cockpit-tok-123", "generate_pre_sprint_preview", {"program": "DEMO", "sprint_id": "sprint-001", "seed": seed})
            pre_state = json.loads(r_pre["result"]["content"][0]["text"])
            self.assertIn("demo__sprint-001-pre.html", pre_state["bundle_urls"]["pre_sprint"])

            # Gallery serves sandboxed bundle CSP + read-only approval inspection page with pinned hashes
            st_pre, pre_hdrs, pre_html = http_req("GET", pre_state["bundle_urls"]["pre_sprint"])
            self.assertEqual(st_pre, 200)
            self.assertIn("sandbox allow-scripts", pre_hdrs.get("Content-Security-Policy", ""))
            self.assertIn("Pre-Sprint sprint-001", pre_html)

            _, r_req = mcp_call(ctrl_url, "cockpit-tok-123", "request_sprint_approval", {"program": "DEMO", "sprint_id": "sprint-001"})
            req_data = json.loads(r_req["result"]["content"][0]["text"])
            apr_id = req_data["approval_id"]
            st_insp, insp_hdrs, insp_html = http_req("GET", req_data["confirm_url"])
            self.assertEqual(st_insp, 200)
            self.assertIn("frame-ancestors 'none'", insp_hdrs.get("Content-Security-Policy", ""))
            self.assertIn("sudo sov-control-approve", insp_html)
            self.assertIn("Story Set SHA-256", insp_html)

            # Gallery POST is strictly 405 Method Not Allowed; cockpit token gets 403 on /mcp & /v1/confirm
            st_post, _, _ = http_req("POST", req_data["confirm_url"], payload={"decision": "approve"})
            self.assertEqual(st_post, 405)
            st_f1, _ = mcp_call(ctrl_url, "cockpit-tok-123", "confirm_approval", {"approval_id": apr_id, "decision": "approve", "reviewer": "ai", "note": "self"})
            self.assertEqual(st_f1, 403)
            st_f2, _, _ = http_req("POST", f"{ctrl_url}/v1/confirm", token="cockpit-tok-123", payload={"approval_id": apr_id, "decision": "approve", "reviewer": "ai", "note": "self"})
            self.assertEqual(st_f2, 403)

            # Human confirms over localhost /v1/confirm -> SPRINT_RUNNING
            st_ok, _, raw_ok = http_req("POST", f"{ctrl_url}/v1/confirm", token="human-tok-999", payload={"approval_id": apr_id, "decision": "approve", "reviewer": "mark", "note": "Looks great"})
            self.assertEqual(st_ok, 200, raw_ok)
            self.assertEqual(control.get_program_state("DEMO")["phase"], PHASE_RUNNING)
            self.assertEqual(started_hooks, [("demo", "sprint-001")])

            # 4. Mid-sprint build_after_action stays in SPRINT_RUNNING; cockpit finalize=True is 403
            _, r_mid = mcp_call(ctrl_url, "cockpit-tok-123", "build_after_action", {"program": "DEMO"})
            self.assertEqual(json.loads(r_mid["result"]["content"][0]["text"])["phase"], PHASE_RUNNING)
            st_fin, _ = mcp_call(ctrl_url, "cockpit-tok-123", "build_after_action", {"program": "DEMO", "finalize": True})
            self.assertEqual(st_fin, 403)

            # Complete story + inject pending amendment -> AFTER_ACTION_REVIEW
            agile.stories["sprint-001"][0]["status"] = "verified"
            cpath = Path(control.get_program_state("DEMO")["oracle_contract"]["path"])
            cdata = json.loads(cpath.read_text(encoding="utf-8"))
            cdata["amendments"].append({
                "amendment_id": "AMD-001", "oracle_id": "ORC-01", "action": "amend", "direction": "relaxed",
                "status": "pending_human_review", "needs_human_review": True,
                "before": {"detail": "old"}, "after": {"detail": "updated detail"},
                "reason": "observed live diff", "evidence": "curl output",
            })
            atomic_write_json(cpath, cdata)
            _, r_aa = mcp_call(ctrl_url, "cockpit-tok-123", "build_after_action", {"program": "DEMO"})
            self.assertEqual(json.loads(r_aa["result"]["content"][0]["text"])["phase"], PHASE_AFTER_ACTION)

            # Pending Oracle amendment blocks submit_sprint_review until human resolves it
            _, r_blk = mcp_call(ctrl_url, "cockpit-tok-123", "submit_sprint_review", {"program": "DEMO", "human_feedback": "Move login button to top right"})
            self.assertEqual(json.loads(r_blk["result"]["content"][0]["text"])["code"], "unresolved_oracle_amendments")

            _, r_ores = mcp_call(ctrl_url, "cockpit-tok-123", "request_oracle_resolution", {"program": "DEMO", "amendment_id": "AMD-001", "proposed_decision": "approve", "rationale": "Mark agreed"})
            o_apr = json.loads(r_ores["result"]["content"][0]["text"])["approval_id"]
            st_oc, _, raw_oc = http_req("POST", f"{ctrl_url}/v1/confirm", token="human-tok-999", payload={"approval_id": o_apr, "decision": "approve", "reviewer": "mark", "note": "Confirmed"})
            self.assertEqual(st_oc, 200, raw_oc)
            self.assertEqual(json.loads(raw_oc)["contract_version"], 2)

            # 5. Stage 8 sprint-review -> BACKLOG_REEVAL_DONE -> loops to sprint-002 (no collision with sprint-001!)
            _, r_sr = mcp_call(ctrl_url, "cockpit-tok-123", "submit_sprint_review", {"program": "DEMO", "human_feedback": "Move login button and add autosave"})
            sr_job = json.loads(r_sr["result"]["content"][0]["text"])["job_id"]
            for _ in range(40):
                _, r_j2 = mcp_call(ctrl_url, "cockpit-tok-123", "get_job", {"job_id": sr_job})
                jd2 = json.loads(r_j2["result"]["content"][0]["text"])
                if jd2["status"] != "running":
                    self.assertEqual(jd2["status"], "succeeded", jd2)
                    break
                time.sleep(0.05)
            self.assertEqual(control.get_program_state("DEMO")["phase"], PHASE_REEVAL_DONE)

            # Cannot reuse sprint-001 in BACKLOG_REEVAL_DONE; sprint-002 succeeds with distinct filename!
            _, r_reuse = mcp_call(ctrl_url, "cockpit-tok-123", "generate_pre_sprint_preview", {"program": "DEMO", "sprint_id": "sprint-001", "seed": seed})
            self.assertEqual(json.loads(r_reuse["result"]["content"][0]["text"])["code"], "cannot_reuse_completed_sprint")
            _, r_pre2 = mcp_call(ctrl_url, "cockpit-tok-123", "generate_pre_sprint_preview", {"program": "DEMO", "sprint_id": "sprint-002", "seed": seed})
            st2 = json.loads(r_pre2["result"]["content"][0]["text"])
            self.assertEqual(st2["phase"], PHASE_PRE_SPRINT)
            self.assertIn("demo__sprint-002-pre.html", st2["bundle_urls"]["pre_sprint"])
            self.assertEqual(control.get_program_state("DEMO")["phase"], PHASE_PRE_SPRINT)


if __name__ == "__main__":
    unittest.main()
