"""Tests for 3-Pillar Whole-App Sign-Off Gate (functionality, gui, architecture) in sov-control."""
from __future__ import annotations

import json
import tempfile
import threading
import unittest
import urllib.request
from pathlib import Path
from typing import Any

from sov_control.clients import BundleGallery, ContractInspector
from sov_control.jobs import JobManager
from sov_control.mcp_server import handle_mcp_payload, make_gallery_server
from sov_control.models import PHASE_PRE_SPRINT, PHASE_RUNNING, AuthError, RailViolation
from sov_control.state_machine import ControlPlane


class _FakeAgile:
    def __init__(self) -> None:
        self.visions: Any = [{"id": "vis-1", "version": 1, "title": "Codex Vision", "body": "Initial vision"}]
        self.mvps: Any = [{"id": "mvp-1", "title": "MVP 1", "goal": "Core studio", "scope": "Outline"}]
        self.started: list[str] = []
        self.raise_on_visions = False

    def rpc(self, op: str, **kwargs: Any) -> Any:
        if op == "list_visions":
            if self.raise_on_visions:
                raise RuntimeError("agile_unreachable")
            return list(self.visions) if isinstance(self.visions, list) else self.visions
        if op == "list_mvps":
            return list(self.mvps) if isinstance(self.mvps, list) else self.mvps
        if op == "list_sprints":
            return [{"id": "sp-4", "status": "planned", "created_at": "2026-12-09T00:00:00Z"}]
        if op == "list_sprint_stories":
            return [{"id": "st-1", "title": "CODEX-05a", "status": "backlog"}]
        if op == "lint_story":
            return {"ok": True, "errors": []}
        if op == "start_sprint":
            self.started.append(str(kwargs.get("sprint_id") or ""))
            return {"ok": True}
        return {"ok": True}


def _seed_contract_and_preview(root: Path, ctrl: ControlPlane) -> None:
    def _init_hook(seed: dict[str, Any], out_contract: Path, out_html: Path) -> dict[str, Any]:
        out_contract.write_text(
            json.dumps({
                "schema_version": 1,
                "version": 1,
                "program": seed["program"],
                "sprint_id": seed["sprint_id"],
                "oracles": [{"id": "ORC-01", "name": "health", "status": "active", "kind": "http"}],
                "amendments": [],
            }),
            encoding="utf-8",
        )
        out_html.write_text("<html><body>Pre-Sprint Preview</body></html>", encoding="utf-8")
        return {"ok": True}

    ctrl.init_oracle_hook = _init_hook
    ctrl.generate_pre_sprint_preview(program="CODEX", sprint_id="sp-4", seed={"oracles": [{"id": "ORC-01"}]})
    assert (root / "oracles" / "codex__sp-4.json").is_file()


def _publish_bp(ctrl: ControlPlane, *, job_id: str, html_body: str, invariants_count: int = 3) -> None:
    tgt = ctrl.prepare_blueprint_target(program="CODEX", job_id=job_id)
    ver = int(tgt["target_version"])
    Path(tgt["staged_html"]).write_text(html_body, encoding="utf-8")
    Path(tgt["staged_json"]).write_text(
        json.dumps({
            "schema_version": 1,
            "version": ver,
            "coverage": {"coverage_pct": 100, "expected_epics": ["CODEX-01"], "covered_epics": ["CODEX-01"]},
            "blueprint": {
                "design_system": {"themes": {"dark": {"bg": "#111"}}},
                "shell": {"desktop_layout": "Explorer + Editor", "mobile_layout": "Drawer"},
                "screens": [{"id": "s1", "name": "Workbench"}],
                "navigation": [{"id": "nav1", "label": "Outline"}],
                "ui_invariants": [{"id": f"UI-0{i + 1}", "rule": "0 overflow"} for i in range(invariants_count)],
            },
        }),
        encoding="utf-8",
    )
    ctrl.record_blueprint(
        program="CODEX",
        job_id=job_id,
        staged_html=tgt["staged_html"],
        staged_json=tgt["staged_json"],
        version=ver,
        expected_version=ver,
    )


class TestThreePillarGate(unittest.TestCase):
    def _make_env(self, root: Path, *, allow_cockpit_confirm: bool = True) -> tuple[ControlPlane, BundleGallery, _FakeAgile]:
        oracles, bundles, state = root / "oracles", root / "bundles", root / "state"
        oracles.mkdir()
        bundles.mkdir()
        state.mkdir()
        agile = _FakeAgile()
        gallery = BundleGallery(bundles, "http://127.0.0.1")
        ctrl = ControlPlane(
            state_dir=state,
            agile=agile,  # type: ignore[arg-type]
            agile_human=agile,  # type: ignore[arg-type]
            contracts=ContractInspector(oracles),
            gallery=gallery,
            allow_cockpit_confirm=allow_cockpit_confirm,
        )
        ctrl.register_program(program="CODEX", repo_slug="the-infinite-codex", uat_url="http://sov-apps:8091")
        ctrl.lock_vision(program="CODEX", note="locked")
        ctrl.complete_chungus(program="CODEX", sprint_id="sp-4")
        _seed_contract_and_preview(root, ctrl)
        return ctrl, gallery, agile

    def test_three_pillar_gate_blocks_sprint_until_all_approved_and_invalidates_on_drift(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ctrl, gallery, agile = self._make_env(root)
            jobs = JobManager(state_dir=root / "state", control=ctrl)

            # Before Blueprint exists, request_pillar_approval fails loudly
            with self.assertRaises(RailViolation) as ctx_nobp:
                ctrl.request_pillar_approval(program="CODEX")
            self.assertEqual(ctx_nobp.exception.code, "missing_blueprint_html")

            # Publish Blueprint v1 -> 3-pillar sign-off is now required before sprint start
            _publish_bp(ctrl, job_id="job_bp_1", html_body="<html><body>Blueprint v1</body></html>")
            st = ctrl.get_program_state("CODEX")
            self.assertTrue(st["pillar_approval_required"])
            self.assertFalse(st["all_pillars_approved"])
            self.assertEqual(st["pillar_approvals"]["gui"]["status"], "pending")
            # Each pillar pins a distinct artifact digest
            digests_v1 = {k: st["pillar_approvals"][k]["current_digest"] for k in ("functionality", "gui", "architecture")}
            self.assertEqual(len(set(digests_v1.values())), 3)

            # Requesting sprint approval is blocked until all 3 pillars are approved
            with self.assertRaises(RailViolation) as ctx_miss:
                ctrl.request_sprint_approval(program="CODEX", sprint_id="sp-4")
            self.assertEqual(ctx_miss.exception.code, "missing_pillar_approvals")
            self.assertEqual(ctx_miss.exception.details["missing_or_stale_pillars"], ["functionality", "gui", "architecture"])

            # Approve only functionality + architecture via MCP -> GUI still blocks sprint approval
            code, resp = handle_mcp_payload(
                ctrl,
                jobs,
                {
                    "jsonrpc": "2.0",
                    "id": 11,
                    "method": "tools/call",
                    "params": {
                        "name": "request_pillar_approval",
                        "arguments": {"program": "CODEX", "pillars": ["functionality", "architecture"]},
                    },
                },
                scope="cockpit",
                principal="cockpit",
            )
            self.assertEqual(code, 200)
            assert resp is not None
            ap1 = json.loads(resp["result"]["content"][0]["text"])
            self.assertTrue(ap1["ok"])
            self.assertEqual(ap1["pillars"], ["functionality", "architecture"])
            self.assertIn("Approved functionality, architecture", ap1["human_command"])

            res1 = ctrl.confirm_approval(
                scope="human", principal="mark", approval_id=ap1["approval_id"],
                decision="approve", reviewer="mark", note="Func and Arch LGTM",
            )
            self.assertFalse(res1["all_pillars_approved"])
            with self.assertRaises(RailViolation) as ctx_gui:
                ctrl.request_sprint_approval(program="CODEX", sprint_id="sp-4")
            self.assertEqual(ctx_gui.exception.details["missing_or_stale_pillars"], ["gui"])

            # Rejecting GUI marks it rejected on v1
            ap_rej = ctrl.request_pillar_approval(program="CODEX", pillars=["gui"])
            ctrl.confirm_approval(
                scope="human", principal="mark", approval_id=ap_rej["approval_id"],
                decision="reject", reviewer="mark", note="Fix Tab 2 flex layout",
            )
            self.assertEqual(ctrl.get_program_state("CODEX")["pillar_approvals"]["gui"]["status"], "rejected")

            # Publish Blueprint v2 -> ALL v1 approvals AND v1 rejection become 'stale' (not misleadingly 'rejected')
            _publish_bp(ctrl, job_id="job_bp_2", html_body="<html><body>Blueprint v2 fixed</body></html>", invariants_count=4)
            st_v2 = ctrl.get_program_state("CODEX")
            self.assertEqual(st_v2["pillar_approvals"]["functionality"]["status"], "stale")
            self.assertEqual(st_v2["pillar_approvals"]["gui"]["status"], "stale")
            self.assertEqual(st_v2["pillar_approvals"]["architecture"]["status"], "stale")

            # Request all 3 pillars together with hostile summary -> verify HTML escaping + pinned inventory on /confirm
            ap_all = ctrl.request_pillar_approval(program="CODEX", summary="<script>alert(1)</script> Approve v2")
            srv = make_gallery_server("127.0.0.1", 0, control=ctrl, gallery=gallery)
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/confirm/{ap_all['approval_id']}", timeout=5) as r:
                    confirm_html = r.read().decode("utf-8")
                    self.assertIn("functionality, gui, architecture", confirm_html)
                    self.assertIn("Open Pinned Whole-App Visual Blueprint", confirm_html)
                    self.assertIn("Pinned Functionality", confirm_html)
                    self.assertIn("Pinned Architecture", confirm_html)
                    self.assertNotIn("<script>alert(1)</script>", confirm_html)
                    self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", confirm_html)
                ctrl.confirm_approval(
                    scope="cockpit", principal="cockpit", approval_id=ap_all["approval_id"],
                    decision="approve", reviewer="mark", note="All 3 pillars LGTM",
                )
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as r:
                    idx_html = r.read().decode("utf-8")
                    self.assertIn("Functionality: approved", idx_html)
                    self.assertIn("Gui: approved", idx_html)
                    self.assertIn("Architecture: approved", idx_html)
            finally:
                srv.shutdown()
                srv.server_close()
                t.join(timeout=5)

            # Now sprint approval succeeds and transitions to SPRINT_RUNNING!
            sp_ap = ctrl.request_sprint_approval(program="CODEX", sprint_id="sp-4")
            started = ctrl.confirm_approval(
                scope="human", principal="mark", approval_id=sp_ap["approval_id"],
                decision="approve", reviewer="mark", note="Go Sprint 4",
            )
            self.assertEqual(started["phase"], PHASE_RUNNING)
            self.assertEqual(agile.started, ["sp-4"])

    def test_enforcement_negative_paths_tamper_drift_corrupt_and_agile_errors(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ctrl, gallery, agile = self._make_env(root, allow_cockpit_confirm=False)
            jobs = JobManager(state_dir=root / "state", control=ctrl)
            _publish_bp(ctrl, job_id="job_bp_1", html_body="<html><body>Blueprint v1</body></html>")

            # 1. Strict mode blocks cockpit confirmation of pillar_signoff
            ap = ctrl.request_pillar_approval(program="CODEX")
            with self.assertRaises(AuthError):
                ctrl.confirm_approval(
                    scope="cockpit", principal="cockpit", approval_id=ap["approval_id"],
                    decision="approve", reviewer="mark", note="LGTM",
                )

            # 2. Editing vision body (even keeping title/id) invalidates functionality digest -> pillar_digest_drifted
            agile.visions[0]["body"] = "Changed vision scope!"
            with self.assertRaises(RailViolation) as ctx_drift:
                ctrl.confirm_approval(
                    scope="human", principal="mark", approval_id=ap["approval_id"],
                    decision="approve", reviewer="mark", note="LGTM",
                )
            self.assertEqual(ctx_drift.exception.code, "pillar_digest_drifted")

            # 3. Approve cleanly at v1, request sprint approval at v1, THEN publish v2 & re-approve v2 pillars,
            #    THEN confirm the OLD v1 sprint approval -> must fail with pillar_approvals_changed!
            ap_v1 = ctrl.request_pillar_approval(program="CODEX")
            ctrl.confirm_approval(scope="human", principal="mark", approval_id=ap_v1["approval_id"], decision="approve", reviewer="mark", note="v1 ok")
            old_sp_ap = ctrl.request_sprint_approval(program="CODEX", sprint_id="sp-4")

            _publish_bp(ctrl, job_id="job_bp_2", html_body="<html><body>Blueprint v2</body></html>")
            ap_v2 = ctrl.request_pillar_approval(program="CODEX")
            ctrl.confirm_approval(scope="human", principal="mark", approval_id=ap_v2["approval_id"], decision="approve", reviewer="mark", note="v2 ok")
            with self.assertRaises(RailViolation) as ctx_changed:
                ctrl.confirm_approval(scope="human", principal="mark", approval_id=old_sp_ap["approval_id"], decision="approve", reviewer="mark", note="go old")
            self.assertEqual(ctx_changed.exception.code, "pillar_approvals_changed")

            # 4. Legacy sprint_start approval missing pillar_digests fails closed when Blueprint exists
            sp_ap2 = ctrl.request_sprint_approval(program="CODEX", sprint_id="sp-4")
            sp_path = ctrl.approvals.path_for(sp_ap2["approval_id"])
            sp_rec = json.loads(sp_path.read_text(encoding="utf-8"))
            sp_rec.pop("pillar_digests", None)
            sp_path.write_text(json.dumps(sp_rec), encoding="utf-8")
            with self.assertRaises(RailViolation) as ctx_legacy:
                ctrl.confirm_approval(scope="human", principal="mark", approval_id=sp_ap2["approval_id"], decision="approve", reviewer="mark", note="go")
            self.assertEqual(ctx_legacy.exception.code, "pillar_approvals_changed")

            # 5. Corrupt persisted pillar_signoff record (pillars=None or missing digest) fails with corrupt_pillar_approval
            ap_corrupt = ctrl.request_pillar_approval(program="CODEX", pillars=["gui"])
            c_path = ctrl.approvals.path_for(ap_corrupt["approval_id"])
            c_rec = json.loads(c_path.read_text(encoding="utf-8"))
            c_rec["pillars"] = None
            c_path.write_text(json.dumps(c_rec), encoding="utf-8")
            with self.assertRaises(RailViolation) as ctx_corrupt:
                ctrl.confirm_approval(scope="human", principal="mark", approval_id=ap_corrupt["approval_id"], decision="approve", reviewer="mark", note="ok")
            self.assertEqual(ctx_corrupt.exception.code, "corrupt_pillar_approval")

            # 6. Malformed & failing sov-agile responses fail strictly and surface explicit error in non-strict get_program_state
            orig_mvps = list(agile.mvps)
            agile.mvps = {"ok": False, "error": "degraded"}
            with self.assertRaises(RailViolation) as ctx_ag:
                ctrl.request_pillar_approval(program="CODEX")
            self.assertEqual(ctx_ag.exception.code, "invalid_agile_response")
            st_err = ctrl.get_program_state("CODEX")
            self.assertFalse(st_err["all_pillars_approved"])
            self.assertEqual(st_err["pillar_approvals"]["functionality"]["status"], "error")
            self.assertEqual(st_err["pillar_approvals"]["functionality"]["error"], "invalid_agile_response")
            agile.mvps = orig_mvps

            agile.raise_on_visions = True
            with self.assertRaises(RailViolation) as ctx_unavail:
                ctrl.request_sprint_approval(program="CODEX", sprint_id="sp-4")
            self.assertEqual(ctx_unavail.exception.code, "pillar_digest_unavailable")
            agile.raise_on_visions = False

            # 7. Blueprint HTML tampered at BOTH request_sprint_approval AND _execute_sprint_start
            sp_ap_good = ctrl.request_sprint_approval(program="CODEX", sprint_id="sp-4")
            bp_v2_file = gallery.bundles_dir / "codex-blueprint-v2.html"
            orig_html = bp_v2_file.read_text(encoding="utf-8")
            bp_v2_file.write_text("<html>TAMPERED</html>", encoding="utf-8")
            with self.assertRaises(RailViolation) as ctx_tamp_req:
                ctrl.request_sprint_approval(program="CODEX", sprint_id="sp-4")
            self.assertEqual(ctx_tamp_req.exception.code, "blueprint_html_tampered")
            with self.assertRaises(RailViolation) as ctx_tamp_exec:
                ctrl.confirm_approval(scope="human", principal="mark", approval_id=sp_ap_good["approval_id"], decision="approve", reviewer="mark", note="go")
            self.assertEqual(ctx_tamp_exec.exception.code, "blueprint_html_tampered")
            bp_v2_file.write_text(orig_html, encoding="utf-8")

            # 8. Live Blueprint JSON tampered fails closed
            json_path = ctrl.blueprint_paths("CODEX")["live_json"]
            orig_json = json_path.read_text(encoding="utf-8")
            json_path.write_text('{"tampered": true}', encoding="utf-8")
            with self.assertRaises(RailViolation) as ctx_jtamp:
                ctrl.request_pillar_approval(program="CODEX")
            self.assertEqual(ctx_jtamp.exception.code, "blueprint_json_tampered")
            json_path.write_text(orig_json, encoding="utf-8")

            # 9. Missing recorded blueprint_sha256 fails closed (never skips tamper check)
            prog_path = root / "state" / "programs" / "CODEX.json"
            pdata = json.loads(prog_path.read_text(encoding="utf-8"))
            saved_sha = pdata.pop("blueprint_sha256")
            prog_path.write_text(json.dumps(pdata), encoding="utf-8")
            with self.assertRaises(RailViolation) as ctx_nodig:
                ctrl.request_pillar_approval(program="CODEX")
            self.assertEqual(ctx_nodig.exception.code, "missing_blueprint_digest")
            pdata["blueprint_sha256"] = saved_sha
            prog_path.write_text(json.dumps(pdata), encoding="utf-8")

            # 10. Confirming pillar_signoff after phase moved to SPRINT_RUNNING fails closed
            ap_phase = ctrl.request_pillar_approval(program="CODEX")
            pdata["phase"] = PHASE_RUNNING
            prog_path.write_text(json.dumps(pdata), encoding="utf-8")
            with self.assertRaises(RailViolation) as ctx_ph:
                ctrl.confirm_approval(scope="human", principal="mark", approval_id=ap_phase["approval_id"], decision="approve", reviewer="mark", note="late")
            self.assertEqual(ctx_ph.exception.code, "invalid_phase_transition")
            pdata["phase"] = PHASE_PRE_SPRINT
            prog_path.write_text(json.dumps(pdata), encoding="utf-8")

            # 11. Validation & MCP strict type checking (duplicates, non-list pillars, non-string program/summary, extra keys)
            with self.assertRaises(RailViolation):
                ctrl.request_pillar_approval(program="CODEX", pillars=["gui", "gui"])
            for bad_args in (
                {"program": "CODEX", "extra": 1},
                {"program": 123},
                {"program": "CODEX", "pillars": "gui"},
                {"program": "CODEX", "summary": 42},
            ):
                _, bad_mcp = handle_mcp_payload(
                    ctrl, jobs,
                    {"jsonrpc": "2.0", "id": 99, "method": "tools/call", "params": {"name": "request_pillar_approval", "arguments": bad_args}},
                    scope="cockpit", principal="cockpit",
                )
                assert bad_mcp is not None
                self.assertTrue(bad_mcp["result"]["isError"], bad_args)


if __name__ == "__main__":
    unittest.main()
