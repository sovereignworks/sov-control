"""Tests for optional DBOS durable workflow backend and read-only Gallery /workflows routes."""
from __future__ import annotations

import importlib.util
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
from sov_control.mcp_server import make_gallery_server
from sov_control.models import PHASE_CHUNGUS, PHASE_PRE_SPRINT, RailViolation
from sov_control.state_machine import ControlPlane
from sov_control.workflow_backend import DBOSControlBackend


class _FakeAgile:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def rpc(self, op: str, **kwargs: Any) -> Any:
        self.calls.append((op, kwargs))
        if op == "list_visions":
            return [{"id": "vis-1", "version": 1}]
        if op == "list_mvps":
            return [{"id": "mvp-1", "title": "MVP 1"}]
        if op == "list_sprints":
            return [{"id": "sp-3", "status": "planned", "created_at": "2026-12-08T00:00:00Z"}]
        if op == "list_sprint_stories":
            return [{"id": "st-1", "title": "CODEX-04a", "status": "verified"}]
        return {"ok": True}


class _FakeWorkflowBackend:
    def __init__(self, *, fail_get: bool = False) -> None:
        self.enqueued: list[tuple[str, dict[str, Any]]] = []
        self.jobs: dict[str, dict[str, Any]] = {}
        self.fail_get = fail_get

    def enqueue_chungus(self, *, program: str, repo_slug: str, stages: list[str]) -> str:
        jid = "job_dbos_chungus_1"
        self.enqueued.append(("chungus", {"program": program, "repo_slug": repo_slug, "stages": stages}))
        self.jobs[jid] = {
            "job_id": jid, "program": program, "kind": "chungus", "status": "succeeded",
            "backend": "dbos", "results": [{"ok": True}], "steps": [{"function_id": 1, "function_name": "sov_control_run_stage", "status": "succeeded"}],
            "error": "",
        }
        return jid

    def enqueue_sprint_review(self, **kwargs: Any) -> str:
        jid = "job_dbos_review_1"
        self.enqueued.append(("sprint_review", kwargs))
        self.jobs[jid] = {
            "job_id": jid, "program": kwargs["program"], "kind": "sprint_review", "status": "running",
            "backend": "dbos", "results": [], "steps": [], "error": "",
        }
        return jid

    def get_job(self, job_id: str) -> dict[str, Any] | None:
        if self.fail_get:
            raise RuntimeError("pg_down")
        return self.jobs.get(job_id)


class _FakeInspector:
    schemas = ("wf_control", "wf_qa")

    def render_index_html(self, *, schema_filter: str = "", gallery_base_url: str = "") -> str:
        if schema_filter == "BAD!":
            raise ValueError("invalid_schema")
        return f"<html><body><h1>Workflows</h1><p>filter={schema_filter} base={gallery_base_url}</p></body></html>"

    def render_detail_html(self, schema: str, workflow_id: str, *, gallery_base_url: str = "") -> str | None:
        if schema == "wf_control" and workflow_id == "job_123":
            return f"<html><body><h1>Detail {workflow_id}</h1><p>{gallery_base_url}</p></body></html>"
        return None


def _make_control(root: Path, *, allow_cockpit_confirm: bool = True) -> tuple[ControlPlane, BundleGallery, _FakeAgile]:
    oracles, bundles, state = root / "oracles", root / "bundles", root / "state"
    oracles.mkdir()
    bundles.mkdir()
    state.mkdir()
    agile = _FakeAgile()
    gallery = BundleGallery(bundles, "http://127.0.0.1")
    ctrl = ControlPlane(
        state_dir=state, agile=agile, agile_human=agile,
        contracts=ContractInspector(oracles), gallery=gallery,
        allow_cockpit_confirm=allow_cockpit_confirm,
    )
    ctrl.register_program(program="CODEX", repo_slug="the-infinite-codex", uat_url="http://sov-apps:8091")
    ctrl.lock_vision(program="CODEX", note="vision locked for test")
    return ctrl, gallery, agile


class TestDBOSBackendAndGallery(unittest.TestCase):
    def test_job_manager_delegates_and_preserves_legacy_file_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ctrl, _, _ = _make_control(root)
            self.assertEqual(ctrl.get_program_state("CODEX")["phase"], PHASE_CHUNGUS)
            jobs_dir = root / "state" / "jobs"
            jobs_dir.mkdir(parents=True, exist_ok=True)
            (jobs_dir / "job_legacy001.json").write_text(
                json.dumps({"job_id": "job_legacy001", "program": "CODEX", "kind": "chungus", "status": "succeeded"}),
                encoding="utf-8",
            )
            fake_be = _FakeWorkflowBackend(fail_get=True)
            jobs = JobManager(state_dir=root / "state", control=ctrl, workflow_backend=fake_be)
            # Legacy file-backed job still readable even if DBOS backend is temporarily down
            legacy = jobs.get_job("job_legacy001")
            self.assertEqual(legacy["status"], "succeeded")

            fake_be.fail_get = False
            started = jobs.start_chungus(program="CODEX", stages=["backlog", "breakdown", "audit"])
            self.assertTrue(started["ok"])
            self.assertEqual(started["backend"], "dbos")
            fetched = jobs.get_job("job_dbos_chungus_1")
            self.assertEqual(fetched["status"], "succeeded")
            self.assertEqual(fetched["backend"], "dbos")

    def test_gallery_workflows_routes_are_read_only_and_csp_protected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ctrl, gallery, _ = _make_control(root)
            srv = make_gallery_server("127.0.0.1", 0, control=ctrl, gallery=gallery, workflow_inspector=_FakeInspector())
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                base = f"http://127.0.0.1:{port}"
                with urllib.request.urlopen(f"{base}/", timeout=5) as resp:
                    idx = resp.read().decode("utf-8")
                    csp = resp.headers.get("Content-Security-Policy", "")
                    self.assertEqual(resp.status, 200)
                    self.assertIn("/workflows", idx)
                    self.assertIn("wf_control", idx)
                    self.assertNotIn("wf_council", idx)
                    self.assertIn("default-src 'none'", csp)
                    self.assertIn("base-uri 'none'", csp)
                    self.assertIn("form-action 'none'", csp)

                with urllib.request.urlopen(f"{base}/workflows?schema=wf_control", timeout=5) as resp:
                    body = resp.read().decode("utf-8")
                    self.assertEqual(resp.status, 200)
                    self.assertIn("filter=wf_control", body)

                with urllib.request.urlopen(f"{base}/workflows/wf_control/job_123", timeout=5) as resp:
                    body = resp.read().decode("utf-8")
                    self.assertEqual(resp.status, 200)
                    self.assertIn("Detail job_123", body)

                with self.assertRaises(urllib.error.HTTPError) as ctx400:
                    urllib.request.urlopen(f"{base}/workflows?schema=BAD!", timeout=5)
                self.assertEqual(ctx400.exception.code, 400)

                with self.assertRaises(urllib.error.HTTPError) as ctx404:
                    urllib.request.urlopen(f"{base}/workflows/wf_control/missing", timeout=5)
                self.assertEqual(ctx404.exception.code, 404)

                with self.assertRaises(urllib.error.HTTPError) as ctx_dbl:
                    urllib.request.urlopen(f"{base}//x/confirm/apr_123", timeout=5)
                self.assertEqual(ctx_dbl.exception.code, 404)

                req = urllib.request.Request(f"{base}/workflows", data=b"{}", method="POST")
                with self.assertRaises(urllib.error.HTTPError) as ctx405:
                    urllib.request.urlopen(req, timeout=5)
                self.assertEqual(ctx405.exception.code, 405)
            finally:
                srv.shutdown()
                srv.server_close()
                t.join(timeout=5)

    @unittest.skipUnless(
        importlib.util.find_spec("dbos") is not None and importlib.util.find_spec("sov_workflow") is not None,
        "dbos + sov_workflow not installed in zero-dep CI",
    )
    def test_real_dbos_chungus_redaction_and_double_enqueue_guard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ctrl, _, _ = _make_control(root)
            stages_called: list[str] = []
            gate = threading.Event()

            def _runner(stage: str, params: dict[str, Any]) -> dict[str, Any]:
                stages_called.append(stage)
                if stage == "backlog":
                    gate.wait(timeout=5.0)
                return {
                    "ok": True,
                    "stage": stage,
                    "program": params["program"],
                    "api_key": "should-never-persist",
                    "dsn_note": "postgresql://u:secretpw@127.0.0.1/db",
                }

            be = DBOSControlBackend(
                dsn=f"sqlite:///{root / 'ctrl_dbos.sqlite'}",
                schema="wf_control_test",
                control=ctrl,
                stage_runner=_runner,
                agent_token_file="/nonexistent/agent",
                agile_token_file="/nonexistent/agile",
                app_version="test-ctrl-v1",
            )
            try:
                jobs = JobManager(state_dir=root / "state", control=ctrl, workflow_backend=be)
                started = jobs.start_chungus(program="CODEX", stages=["backlog", "breakdown", "audit"])
                jid = started["job_id"]
                # Second concurrent enqueue for same program MUST be rejected!
                with self.assertRaises(RailViolation) as dup_ctx:
                    jobs.start_chungus(program="CODEX", stages=["backlog", "breakdown", "audit"])
                self.assertEqual(dup_ctx.exception.code, "job_already_running")

                gate.set()
                deadline = time.monotonic() + 15.0
                rec: dict[str, Any] = {}
                while time.monotonic() < deadline:
                    rec = jobs.get_job(jid)
                    if rec["status"] in ("succeeded", "failed"):
                        break
                    time.sleep(0.1)
                self.assertEqual(rec.get("status"), "succeeded", f"unexpected job rec: {json.dumps(rec)}")
                self.assertEqual(stages_called, ["backlog", "breakdown", "audit"])
                self.assertEqual(ctrl.get_program_state("CODEX")["phase"], PHASE_PRE_SPRINT)
                self.assertEqual(rec["meta"]["stages"], ["backlog", "breakdown", "audit"])
                blob = json.dumps(rec)
                self.assertNotIn("should-never-persist", blob)
                self.assertNotIn("secretpw", blob)
                self.assertGreaterEqual(len(rec.get("steps") or []), 6)
            finally:
                gate.set()
                be.shutdown()


if __name__ == "__main__":
    unittest.main()
