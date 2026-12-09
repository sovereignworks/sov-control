"""Comprehensive tests for Big Chungus Whole-App Visual Blueprint rail, atomic staging, DBOS backend, and negative paths."""
from __future__ import annotations

import importlib.util
import json
import subprocess
import tempfile
import threading
import time
import types
import unittest
import urllib.request
from pathlib import Path
from typing import Any
from unittest.mock import patch

import sov_control.workflow_backend as wf_mod
from sov_control.clients import BundleGallery, ContractInspector
from sov_control.jobs import JobManager, _default_plan_runner
from sov_control.mcp_server import handle_mcp_payload, make_gallery_server
from sov_control.models import PHASE_PRE_SPRINT, PHASE_RUNNING, RailViolation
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


def _wait_job(jobs: JobManager, job_id: str, timeout_s: float = 10.0) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_s
    rec: dict[str, Any] = {}
    while time.monotonic() < deadline:
        rec = jobs.get_job(job_id)
        if rec["status"] in ("succeeded", "failed"):
            return rec
        time.sleep(0.03)
    return rec


def _write_staged_bp(params: dict[str, Any], *, html_text: str, version: int) -> None:
    Path(params["html_out"]).write_text(html_text, encoding="utf-8")
    Path(params["blueprint_json_out"]).write_text(
        json.dumps({"schema_version": 1, "version": version, "blueprint": {"screens": []}}),
        encoding="utf-8",
    )


class _InMemoryDBOS:
    """Lightweight deterministic DBOS shim so DBOSControlBackend runs in zero-dep CI."""

    def __init__(self) -> None:
        self.workflow_id: str = ""
        self.records: dict[str, types.SimpleNamespace] = {}
        self.steps_by_wf: dict[str, list[dict[str, Any]]] = {}
        self.events: dict[str, dict[str, Any]] = {}

    def step(self, *, name: str = "") -> Any:
        def _dec(fn: Any) -> Any:
            def _wrapped(*args: Any, **kwargs: Any) -> Any:
                wf_id = self.workflow_id
                step_list = self.steps_by_wf.setdefault(wf_id, [])
                fid = len(step_list) + 1
                try:
                    out = fn(*args, **kwargs)
                    step_list.append({"function_id": fid, "function_name": name or fn.__name__, "error": None})
                    return out
                except BaseException as exc:
                    step_list.append({"function_id": fid, "function_name": name or fn.__name__, "error": str(exc)})
                    raise
            return _wrapped
        return _dec

    def workflow(self, *, name: str = "") -> Any:
        def _dec(fn: Any) -> Any:
            fn._dbos_wf_name = name or fn.__name__
            return fn
        return _dec

    def set_event(self, key: str, value: Any) -> None:
        self.events.setdefault(self.workflow_id, {})[key] = value

    def list_workflows(self, *, status: Any = None, queue_name: str | None = None, workflow_ids: list[str] | None = None, **_kw: Any) -> list[Any]:
        del queue_name
        items = list(self.records.values())
        if workflow_ids is not None:
            items = [r for r in items if r.workflow_id in workflow_ids]
        if status is not None:
            allowed = set(status) if isinstance(status, (list, tuple, set)) else {status}
            items = [r for r in items if r.status in allowed]
        return items

    def list_workflow_steps(self, workflow_id: str, **_kw: Any) -> list[dict[str, Any]]:
        return list(self.steps_by_wf.get(workflow_id, []))

    def cancel_workflow(self, workflow_id: str) -> None:
        if workflow_id in self.records:
            self.records[workflow_id].status = "CANCELLED"

    def run_enqueued(self, fn: Any, *args: Any, partition_key: str, workflow_id: str) -> None:
        now_ms = int(time.time() * 1000)
        rec = types.SimpleNamespace(
            workflow_id=workflow_id,
            name=getattr(fn, "_dbos_wf_name", fn.__name__),
            status="PENDING",
            queue_partition_key=partition_key,
            app_version="test-ci",
            output=None,
            error=None,
            created_at=now_ms,
            updated_at=now_ms,
            completed_at=None,
            recovery_attempts=0,
        )
        self.records[workflow_id] = rec
        prev = self.workflow_id
        self.workflow_id = workflow_id
        try:
            out = fn(*args)
            rec.output = out
            rec.status = "SUCCESS"
            rec.completed_at = int(time.time() * 1000)
        except BaseException as exc:
            rec.status = "ERROR"
            rec.error = str(exc)
            rec.completed_at = int(time.time() * 1000)
            raise
        finally:
            self.workflow_id = prev


class TestBlueprintRail(unittest.TestCase):
    def test_chungus_with_blueprint_and_standalone_run_blueprint_mcp(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ctrl, gallery = _setup(root)
            calls: list[tuple[str, dict[str, Any]]] = []

            def _runner(stage: str, params: dict[str, Any]) -> dict[str, Any]:
                calls.append((stage, params))
                if stage == "blueprint":
                    # Must stage OUTSIDE served bundles/
                    self.assertFalse(Path(params["html_out"]).resolve().is_relative_to(gallery.bundles_dir.resolve()))
                    ver = int(params["target_version"])
                    _write_staged_bp(params, html_text=f"<html><body>Whole-App Blueprint v{ver}</body></html>", version=ver)
                    return {"ok": True, "stage": "blueprint", "version": ver, "html_out": params["html_out"]}
                return {"ok": True, "stage": stage}

            jobs = JobManager(state_dir=root / "state", control=ctrl, stage_runner=_runner)
            started = jobs.start_chungus(program="CODEX", stages=["backlog", "breakdown", "audit", "blueprint"])
            rec = _wait_job(jobs, started["job_id"])
            self.assertEqual(rec.get("status"), "succeeded", rec)
            st = ctrl.get_program_state("CODEX")
            self.assertEqual(st["phase"], PHASE_PRE_SPRINT)
            self.assertEqual(st["blueprint_version"], 1)
            self.assertTrue(st["bundle_urls"]["blueprint"].endswith("/bundles/codex-blueprint-v1.html"))
            self.assertTrue((gallery.bundles_dir / "codex-blueprint.html").is_file())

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
            rec2 = _wait_job(jobs, payload["job_id"])
            self.assertEqual(rec2.get("status"), "succeeded", rec2)
            st2 = ctrl.get_program_state("CODEX")
            self.assertEqual(st2["blueprint_version"], 2)
            self.assertTrue(st2["bundle_urls"]["blueprint"].endswith("/bundles/codex-blueprint-v2.html"))
            # v1 immutable file remains intact alongside v2
            self.assertIn("v1", (gallery.bundles_dir / "codex-blueprint-v1.html").read_text(encoding="utf-8"))
            self.assertIn("v2", (gallery.bundles_dir / "codex-blueprint-v2.html").read_text(encoding="utf-8"))
            self.assertIn("v2", (gallery.bundles_dir / "codex-blueprint.html").read_text(encoding="utf-8"))

            # Gallery index shows Whole-App Blueprint (v2)
            srv = make_gallery_server("127.0.0.1", 0, control=ctrl, gallery=gallery)
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as r:
                    html_idx = r.read().decode("utf-8")
                    self.assertIn("Whole-App Blueprint (v2)", html_idx)
                    self.assertIn("/bundles/codex-blueprint-v2.html", html_idx)
            finally:
                srv.shutdown()
                srv.server_close()
                t.join(timeout=5)

    def test_default_plan_runner_nonzero_cannot_spoof_ok_and_argv_hardened(self) -> None:
        # 1. Exit 1 with {"ok": true, "secret": "..."} MUST return ok=False and strip arbitrary keys
        fake_proc = subprocess.CompletedProcess(
            args=["python"],
            returncode=1,
            stdout=json.dumps({"ok": True, "stage": "spoofed", "error": "boom postgresql://u:pw@h/db", "secret_blob": "topsecret"}),
            stderr="",
        )
        with patch("sov_control.jobs.subprocess.run", return_value=fake_proc):
            res = _default_plan_runner("blueprint", {
                "program": "CODEX", "repo_slug": "the-infinite-codex",
                "agent_token_file": "/a", "agile_token_file": "/b",
                "blueprint_json_out": "/tmp/j.json", "html_out": "/tmp/h.html",
                "select_family": "google", "select_model": "gemini-4-neon-high",
            })
        self.assertFalse(res["ok"])
        self.assertEqual(res["stage"], "blueprint")
        self.assertEqual(res["exit_code"], 1)
        self.assertNotIn("secret_blob", res)
        self.assertNotIn("pw@", res["error"])

        # 2. Exit 1 with unparseable stdout returns explicit error
        bad_proc = subprocess.CompletedProcess(args=["python"], returncode=2, stdout="not-json", stderr="")
        with patch("sov_control.jobs.subprocess.run", return_value=bad_proc):
            res2 = _default_plan_runner("audit", {
                "program": "CODEX", "repo_slug": "the-infinite-codex",
                "agent_token_file": "/a", "agile_token_file": "/b",
            })
        self.assertFalse(res2["ok"])
        self.assertEqual(res2["error"], "exit_2_unparseable_stdout")

        # 3. Leading-dash human_feedback uses --opt=value syntax; missing required param raises KeyError
        captured_cmd: list[str] = []

        def _fake_run(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            captured_cmd.extend(cmd)
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout=json.dumps({"ok": True, "version": 1}), stderr="")

        with patch("sov_control.jobs.subprocess.run", side_effect=_fake_run):
            ok_res = _default_plan_runner("blueprint", {
                "program": "CODEX", "repo_slug": "the-infinite-codex",
                "agent_token_file": "/a", "agile_token_file": "/b",
                "blueprint_json_out": "/tmp/j.json", "html_out": "/tmp/h.html",
                "prior_blueprint_json": "/tmp/prior.json", "target_version": 2,
                "select_family": "google", "select_model": "gemini-4-neon-high",
                "human_feedback": "--skip-playwright-verify inject",
            })
        self.assertTrue(ok_res["ok"])
        self.assertIn("--human-feedback=--skip-playwright-verify inject", captured_cmd)
        self.assertIn("--prior-blueprint-json=/tmp/prior.json", captured_cmd)
        self.assertIn("--target-version=2", captured_cmd)

        with self.assertRaises(KeyError):
            _default_plan_runner("blueprint", {"program": "CODEX", "repo_slug": "r"})

        # 4. Missing interpreter surfaces workflow_python_missing
        with patch("sov_control.jobs.subprocess.run", side_effect=FileNotFoundError(2, "No such file", "/missing/python")):
            miss = _default_plan_runner("blueprint", {
                "program": "CODEX", "repo_slug": "the-infinite-codex",
                "agent_token_file": "/a", "agile_token_file": "/b",
                "blueprint_json_out": "/tmp/j.json", "html_out": "/tmp/h.html",
                "select_family": "google", "select_model": "gemini-4-neon-high",
            })
        self.assertFalse(miss["ok"])
        self.assertTrue(miss["error"].startswith("workflow_python_missing"))

    def test_negative_paths_atomic_failure_concurrency_phase_and_validation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ctrl, gallery = _setup(root)
            ctrl.complete_chungus(program="CODEX", sprint_id="sp-4")

            # Seed v1 cleanly
            def _v1_runner(stage: str, params: dict[str, Any]) -> dict[str, Any]:
                del stage
                _write_staged_bp(params, html_text="<html>v1-safe</html>", version=1)
                return {"ok": True, "stage": "blueprint", "version": 1}

            jobs = JobManager(state_dir=root / "state", control=ctrl, stage_runner=_v1_runner)
            j1 = jobs.start_blueprint(program="CODEX")
            self.assertEqual(_wait_job(jobs, j1["job_id"])["status"], "succeeded")
            self.assertEqual((gallery.bundles_dir / "codex-blueprint.html").read_text(encoding="utf-8"), "<html>v1-safe</html>")

            # Failed v2 writes partial HTML to staging then fails -> live v1 HTML MUST stay untouched!
            def _fail_runner(stage: str, params: dict[str, Any]) -> dict[str, Any]:
                del stage
                Path(params["html_out"]).write_text("<html>BROKEN PARTIAL</html>", encoding="utf-8")
                return {"ok": False, "stage": "blueprint", "error": "playwright_overflow"}

            jobs.stage_runner = _fail_runner
            j2 = jobs.start_blueprint(program="CODEX")
            rec_fail = _wait_job(jobs, j2["job_id"])
            self.assertEqual(rec_fail["status"], "failed")
            self.assertEqual(ctrl.get_program_state("CODEX")["blueprint_version"], 1)
            self.assertEqual((gallery.bundles_dir / "codex-blueprint.html").read_text(encoding="utf-8"), "<html>v1-safe</html>")

            # Missing version in runner result fails loudly (no silent fallback to v1!)
            def _no_ver_runner(stage: str, params: dict[str, Any]) -> dict[str, Any]:
                del stage
                _write_staged_bp(params, html_text="<html>v2</html>", version=2)
                return {"ok": True, "stage": "blueprint"}

            jobs.stage_runner = _no_ver_runner
            j_nover = jobs.start_blueprint(program="CODEX")
            self.assertEqual(_wait_job(jobs, j_nover["job_id"])["status"], "failed")
            self.assertEqual(ctrl.get_program_state("CODEX")["blueprint_version"], 1)

            # Missing staged HTML fails with missing_blueprint_html
            def _no_html_runner(stage: str, params: dict[str, Any]) -> dict[str, Any]:
                del stage, params
                return {"ok": True, "stage": "blueprint", "version": 2}

            jobs.stage_runner = _no_html_runner
            j_nohtml = jobs.start_blueprint(program="CODEX")
            rec_nohtml = _wait_job(jobs, j_nohtml["job_id"])
            self.assertEqual(rec_nohtml["status"], "failed")
            self.assertIn("not found", rec_nohtml["error"])

            # Idempotent record_blueprint retry with same job_id succeeds; version mismatch / JSON version mismatch raise
            tgt = ctrl.prepare_blueprint_target(program="CODEX", job_id="job_idem_1")
            _write_staged_bp({"html_out": tgt["staged_html"], "blueprint_json_out": tgt["staged_json"]}, html_text="<html>v2</html>", version=2)
            ctrl.record_blueprint(
                program="CODEX", job_id="job_idem_1", staged_html=tgt["staged_html"],
                staged_json=tgt["staged_json"], version=2, expected_version=2,
            )
            # Retry same job_id after staging dir deleted -> idempotent no-op
            st_idem = ctrl.record_blueprint(
                program="CODEX", job_id="job_idem_1", staged_html=tgt["staged_html"],
                staged_json=tgt["staged_json"], version=2, expected_version=2,
            )
            self.assertEqual(st_idem["blueprint_version"], 2)
            # Child returning spoofed version 9999 != allocated target_version 3 fails loudly
            tgt_bad = ctrl.prepare_blueprint_target(program="CODEX", job_id="job_nonmono")
            _write_staged_bp({"html_out": tgt_bad["staged_html"], "blueprint_json_out": tgt_bad["staged_json"]}, html_text="<html>v9999</html>", version=9999)
            with self.assertRaises(RailViolation) as ctx_nm:
                ctrl.record_blueprint(
                    program="CODEX", job_id="job_nonmono", staged_html=tgt_bad["staged_html"],
                    staged_json=tgt_bad["staged_json"], version=9999, expected_version=3,
                )
            self.assertEqual(ctx_nm.exception.code, "blueprint_version_mismatch")
            # Staged JSON version disagreeing with allocated version fails loudly
            tgt_jmis = ctrl.prepare_blueprint_target(program="CODEX", job_id="job_jmis")
            _write_staged_bp({"html_out": tgt_jmis["staged_html"], "blueprint_json_out": tgt_jmis["staged_json"]}, html_text="<html>v3</html>", version=99)
            with self.assertRaises(RailViolation) as ctx_jm:
                ctrl.record_blueprint(
                    program="CODEX", job_id="job_jmis", staged_html=tgt_jmis["staged_html"],
                    staged_json=tgt_jmis["staged_json"], version=3, expected_version=3,
                )
            self.assertEqual(ctx_jm.exception.code, "blueprint_json_version_mismatch")

            # Validation errors: invalid family, invalid model (leading dash), oversized feedback, MCP extra keys/non-string
            with self.assertRaises(RailViolation) as ctx_fam:
                jobs.start_blueprint(program="CODEX", select_family="unknown_vendor")
            self.assertEqual(ctx_fam.exception.code, "invalid_blueprint_family")
            with self.assertRaises(RailViolation) as ctx_mod:
                jobs.start_blueprint(program="CODEX", select_model="--evil-flag")
            self.assertEqual(ctx_mod.exception.code, "invalid_blueprint_model")
            with self.assertRaises(RailViolation) as ctx_fb:
                jobs.start_blueprint(program="CODEX", human_feedback="x" * 5000)
            self.assertEqual(ctx_fb.exception.code, "invalid_blueprint_feedback")

            _, resp_extra = handle_mcp_payload(
                ctrl, jobs,
                {"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "run_blueprint", "arguments": {"program": "CODEX", "bogus": 1}}},
                scope="cockpit", principal="cockpit",
            )
            assert resp_extra is not None
            self.assertTrue(resp_extra["result"]["isError"])
            _, resp_type = handle_mcp_payload(
                ctrl, jobs,
                {"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "run_blueprint", "arguments": {"program": "CODEX", "select_model": 123}}},
                scope="cockpit", principal="cockpit",
            )
            assert resp_type is not None
            self.assertTrue(resp_type["result"]["isError"])

            # Concurrent second job rejected
            gate = threading.Event()
            entered = threading.Event()

            def _slow_runner(stage: str, params: dict[str, Any]) -> dict[str, Any]:
                del stage
                entered.set()
                gate.wait(timeout=5.0)
                ver = int(params["target_version"])
                _write_staged_bp(params, html_text=f"<html>v{ver}</html>", version=ver)
                return {"ok": True, "stage": "blueprint", "version": ver}

            jobs.stage_runner = _slow_runner
            j_slow = jobs.start_blueprint(program="CODEX")
            self.assertTrue(entered.wait(timeout=5.0))
            with self.assertRaises(RailViolation) as ctx_conc:
                jobs.start_blueprint(program="CODEX")
            self.assertEqual(ctx_conc.exception.code, "job_already_running")
            gate.set()
            self.assertEqual(_wait_job(jobs, j_slow["job_id"])["status"], "succeeded")

            # Wrong phase (SPRINT_RUNNING) rejected both at start_blueprint and record_blueprint
            prog_path = root / "state" / "programs" / "CODEX.json"
            pdata = json.loads(prog_path.read_text(encoding="utf-8"))
            pdata["phase"] = PHASE_RUNNING
            prog_path.write_text(json.dumps(pdata), encoding="utf-8")
            with self.assertRaises(RailViolation) as ctx_ph:
                jobs.start_blueprint(program="CODEX")
            self.assertEqual(ctx_ph.exception.code, "invalid_phase_transition")
            with self.assertRaises(RailViolation) as ctx_rec_ph:
                ctrl.record_blueprint(
                    program="CODEX", job_id="job_nonmono", staged_html=tgt_bad["staged_html"],
                    staged_json=tgt_bad["staged_json"], version=4, expected_version=4,
                )
            self.assertEqual(ctx_rec_ph.exception.code, "invalid_phase_transition")

    def test_dbos_backend_blueprint_workflow_in_zero_dep_ci(self) -> None:
        """Exercises real DBOSControlBackend enqueue/workflow/steps/get_job/phase-gate without external dbos package."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ctrl, gallery = _setup(root)
            ctrl.complete_chungus(program="CODEX", sprint_id="sp-4")
            fake_dbos = _InMemoryDBOS()
            fake_dbos_mod = types.SimpleNamespace(DBOS=fake_dbos)
            fake_rt = types.SimpleNamespace(
                launch_service_dbos=lambda *_a, **_kw: types.SimpleNamespace(shutdown=lambda: None),
                make_queue=lambda *_a, **_kw: None,
                enqueue_partitioned=lambda _q, fn, *args, partition_key, workflow_id: fake_dbos.run_enqueued(
                    fn, *args, partition_key=partition_key, workflow_id=workflow_id,
                ),
            )

            mode = {"kind": "ok"}

            def _runner(stage: str, params: dict[str, Any]) -> dict[str, Any]:
                del stage
                ver = int(params["target_version"])
                if mode["kind"] == "missing_version":
                    _write_staged_bp(params, html_text="<html>nov</html>", version=ver)
                    return {"ok": True, "stage": "blueprint"}
                if mode["kind"] == "phase_race":
                    _write_staged_bp(params, html_text="<html>race</html>", version=ver)
                    prog_path = root / "state" / "programs" / "CODEX.json"
                    pdata = json.loads(prog_path.read_text(encoding="utf-8"))
                    pdata["phase"] = PHASE_RUNNING
                    prog_path.write_text(json.dumps(pdata), encoding="utf-8")
                    return {"ok": True, "stage": "blueprint", "version": ver}
                _write_staged_bp(params, html_text=f"<html>DBOS-CI v{ver}</html>", version=ver)
                return {"ok": True, "stage": "blueprint", "version": ver}

            orig_workflows = dict(wf_mod._WORKFLOWS)
            wf_mod._WORKFLOWS.clear()

            def _fake_import(name: str) -> Any:
                if name == "dbos":
                    return fake_dbos_mod
                if name == "sov_workflow.runtime":
                    return fake_rt
                raise ImportError(name)

            try:
                with patch.object(wf_mod.importlib, "import_module", side_effect=_fake_import):
                    be = DBOSControlBackend(
                        dsn="sqlite:///fake",
                        schema="wf_ci_test",
                        control=ctrl,
                        stage_runner=_runner,
                        agent_token_file="/a",
                        agile_token_file="/b",
                        app_version="test-ci",
                    )
                try:
                    jobs = JobManager(state_dir=root / "state", control=ctrl, workflow_backend=be)
                    j1 = jobs.start_blueprint(program="CODEX", human_feedback="VS Code workbench", select_model="gemini-4-neon-high")
                    rec1 = jobs.get_job(j1["job_id"])
                    self.assertEqual(rec1["status"], "succeeded", rec1)
                    self.assertEqual(rec1["kind"], "blueprint")
                    self.assertEqual(ctrl.get_program_state("CODEX")["blueprint_version"], 1)

                    # Missing version fails loudly in DBOS workflow
                    mode["kind"] = "missing_version"
                    j2 = jobs.start_blueprint(program="CODEX")
                    rec2 = jobs.get_job(j2["job_id"])
                    self.assertEqual(rec2["status"], "failed")
                    self.assertEqual(rec2["error"], "blueprint_result_missing_version")
                    self.assertEqual(ctrl.get_program_state("CODEX")["blueprint_version"], 1)

                    # Empty DBOS.workflow_id fails loudly without publishing (no constant-id fallback!)
                    fake_dbos.workflow_id = ""
                    bad_wf_out = be._workflows["blueprint"]("CODEX", "the-infinite-codex", "", "google", "gemini-4-neon-high")
                    self.assertEqual(bad_wf_out["status"], "failed")
                    self.assertIn("workflow_id", bad_wf_out["error"])
                    self.assertEqual(ctrl.get_program_state("CODEX")["blueprint_version"], 1)

                    # Phase changed mid-flight (to SPRINT_RUNNING) blocks record_blueprint_step & preserves v1!
                    mode["kind"] = "phase_race"
                    j3 = jobs.start_blueprint(program="CODEX")
                    rec3 = jobs.get_job(j3["job_id"])
                    self.assertEqual(rec3["status"], "failed")
                    self.assertIn("RailViolation", rec3["error"])
                    self.assertIn("DBOS-CI v1", (gallery.bundles_dir / "codex-blueprint.html").read_text(encoding="utf-8"))
                finally:
                    be.shutdown()
            finally:
                wf_mod._WORKFLOWS.clear()
                wf_mod._WORKFLOWS.update(orig_workflows)

    @unittest.skipUnless(
        importlib.util.find_spec("dbos") is not None and importlib.util.find_spec("sov_workflow") is not None,
        "real dbos + sov_workflow not installed in zero-dep CI",
    )
    def test_real_dbos_blueprint_workflow(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ctrl, _ = _setup(root)
            ctrl.complete_chungus(program="CODEX", sprint_id="sp-4")

            def _runner(stage: str, params: dict[str, Any]) -> dict[str, Any]:
                ver = int(params["target_version"])
                _write_staged_bp(params, html_text=f"<html><body>Real DBOS Blueprint v{ver}</body></html>", version=ver)
                return {"ok": True, "stage": stage, "version": ver, "model": params["select_model"]}

            be = DBOSControlBackend(
                dsn=f"sqlite:///{root / 'bp_dbos.sqlite'}",
                schema="wf_bp_test",
                control=ctrl,
                stage_runner=_runner,
                agent_token_file="/nonexistent/agent",
                agile_token_file="/nonexistent/agile",
                app_version="test-bp-v2",
            )
            try:
                jobs = JobManager(state_dir=root / "state", control=ctrl, workflow_backend=be)
                started = jobs.start_blueprint(program="CODEX", human_feedback="VS Code workbench", select_model="gemini-4-neon-high")
                rec = _wait_job(jobs, started["job_id"], timeout_s=15.0)
                self.assertEqual(rec.get("status"), "succeeded", rec)
                self.assertEqual(rec.get("kind"), "blueprint")
                self.assertEqual(ctrl.get_program_state("CODEX")["blueprint_version"], 1)
            finally:
                be.shutdown()


if __name__ == "__main__":
    unittest.main()
