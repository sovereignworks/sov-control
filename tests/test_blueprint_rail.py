"""Tests for Big Chungus Whole-App Visual Blueprint stage, standalone run_blueprint rail, and Gallery link."""
from __future__ import annotations

import importlib.util
import json
import tempfile
import threading
import time
import unittest
import urllib.request
from pathlib import Path
from typing import Any

from sov_control.clients import BundleGallery, ContractInspector
from sov_control.jobs import JobManager
from sov_control.mcp_server import handle_mcp_payload, make_gallery_server
from sov_control.models import PHASE_PRE_SPRINT
from sov_control.state_machine import ControlPlane
from sov_control.workflow_backend import DBOSControlBackend


class _FakeAgile:
    def rpc(self, op: str, **kwargs: Any) -> Any:
        del kwargs
        if op == "list_visions":
            return [{"id": "vis-1", "version": 1}]
        if op == "list_mvps":
            return [{"id": "mvp-1", "title": "MVP 1"}]
        if op == "list_sprints":
            return [{"id": "sp-4", "status": "planned", "created_at": "2026-12-09T00:00:00Z"}]
        if op == "list_sprint_stories":
            return [{"id": "st-1", "title": "CODEX-05a", "status": "backlog"}]
        return {"ok": True}


def _setup(root: Path) -> tuple[ControlPlane, BundleGallery]:
    oracles, bundles, state = root / "oracles", root / "bundles", root / "state"
    oracles.mkdir()
    bundles.mkdir()
    state.mkdir()
    agile = _FakeAgile()
    gallery = BundleGallery(bundles, "http://127.0.0.1")
    ctrl = ControlPlane(
        state_dir=state, agile=agile, agile_human=agile,
        contracts=ContractInspector(oracles), gallery=gallery,
        allow_cockpit_confirm=True,
    )
    ctrl.register_program(program="CODEX", repo_slug="the-infinite-codex", uat_url="http://sov-apps:8091")
    ctrl.lock_vision(program="CODEX", note="locked")
    return ctrl, gallery


class TestBlueprintRail(unittest.TestCase):
    def test_chungus_with_blueprint_and_standalone_run_blueprint_mcp(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ctrl, gallery = _setup(root)
            calls: list[tuple[str, dict[str, Any]]] = []

            def _runner(stage: str, params: dict[str, Any]) -> dict[str, Any]:
                calls.append((stage, params))
                if stage == "blueprint":
                    Path(params["html_out"]).write_text("<html><body>Whole-App Blueprint</body></html>", encoding="utf-8")
                    ver = sum(1 for st, _ in calls if st == "blueprint")
                    return {"ok": True, "stage": "blueprint", "version": ver, "html_out": params["html_out"]}
                return {"ok": True, "stage": stage}

            jobs = JobManager(state_dir=root / "state", control=ctrl, stage_runner=_runner)
            started = jobs.start_chungus(program="CODEX", stages=["backlog", "breakdown", "audit", "blueprint"])
            deadline = time.monotonic() + 10.0
            rec: dict[str, Any] = {}
            while time.monotonic() < deadline:
                rec = jobs.get_job(started["job_id"])
                if rec["status"] in ("succeeded", "failed"):
                    break
                time.sleep(0.05)
            self.assertEqual(rec.get("status"), "succeeded", rec)
            st = ctrl.get_program_state("CODEX")
            self.assertEqual(st["phase"], PHASE_PRE_SPRINT)
            self.assertEqual(st["blueprint_version"], 1)
            self.assertTrue(st["bundle_urls"]["blueprint"].endswith("/bundles/codex-blueprint.html"))

            # Standalone run_blueprint via MCP evolves v1 -> v2
            code, resp = handle_mcp_payload(
                ctrl,
                jobs,
                {
                    "jsonrpc": "2.0",
                    "id": 7,
                    "method": "tools/call",
                    "params": {
                        "name": "run_blueprint",
                        "arguments": {
                            "program": "CODEX",
                            "human_feedback": "Make it VS Code style with mobile drawer",
                            "select_family": "google",
                            "select_model": "gemini-4-neon-high",
                        },
                    },
                },
                scope="cockpit",
                principal="cockpit",
            )
            self.assertEqual(code, 200)
            assert resp is not None
            payload = json.loads(resp["result"]["content"][0]["text"])
            self.assertTrue(payload["ok"])
            deadline = time.monotonic() + 10.0
            while time.monotonic() < deadline:
                rec2 = jobs.get_job(payload["job_id"])
                if rec2["status"] in ("succeeded", "failed"):
                    break
                time.sleep(0.05)
            self.assertEqual(ctrl.get_program_state("CODEX")["blueprint_version"], 2)

            # Gallery index shows Whole-App Blueprint (v2)
            srv = make_gallery_server("127.0.0.1", 0, control=ctrl, gallery=gallery)
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as r:
                    html_idx = r.read().decode("utf-8")
                    self.assertIn("Whole-App Blueprint (v2)", html_idx)
                    self.assertIn("/bundles/codex-blueprint.html", html_idx)
            finally:
                srv.shutdown()
                srv.server_close()
                t.join(timeout=5)

    @unittest.skipUnless(
        importlib.util.find_spec("dbos") is not None and importlib.util.find_spec("sov_workflow") is not None,
        "dbos + sov_workflow not installed in zero-dep CI",
    )
    def test_real_dbos_blueprint_workflow(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ctrl, _ = _setup(root)
            ctrl.complete_chungus(program="CODEX", sprint_id="sp-4")

            def _runner(stage: str, params: dict[str, Any]) -> dict[str, Any]:
                Path(params["html_out"]).write_text("<html><body>DBOS Blueprint</body></html>", encoding="utf-8")
                return {"ok": True, "stage": stage, "version": 1, "model": params["select_model"]}

            be = DBOSControlBackend(
                dsn=f"sqlite:///{root / 'bp_dbos.sqlite'}",
                schema="wf_bp_test",
                control=ctrl,
                stage_runner=_runner,
                agent_token_file="/nonexistent/agent",
                agile_token_file="/nonexistent/agile",
                app_version="test-bp-v1",
            )
            try:
                jobs = JobManager(state_dir=root / "state", control=ctrl, workflow_backend=be)
                started = jobs.start_blueprint(program="CODEX", human_feedback="VS Code workbench", select_model="gemini-4-neon-high")
                deadline = time.monotonic() + 15.0
                rec: dict[str, Any] = {}
                while time.monotonic() < deadline:
                    rec = jobs.get_job(started["job_id"])
                    if rec["status"] in ("succeeded", "failed"):
                        break
                    time.sleep(0.1)
                self.assertEqual(rec.get("status"), "succeeded", rec)
                self.assertEqual(rec.get("kind"), "blueprint")
                self.assertEqual(ctrl.get_program_state("CODEX")["blueprint_version"], 1)
            finally:
                be.shutdown()


if __name__ == "__main__":
    unittest.main()
