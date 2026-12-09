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
        self.mvps = [{"id": "mvp-1", "title": "MVP 1", "goal": "Core studio"}]
        self.started: list[str] = []

    def rpc(self, op: str, **kwargs: Any) -> Any:
        if op == "list_visions":
            return [{"id": "vis-1", "version": 1, "title": "Codex Vision"}]
        if op == "list_mvps":
            return list(self.mvps)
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


def _publish_bp(ctrl: ControlPlane, *, job_id: str, html_body: str) -> None:
    tgt = ctrl.prepare_blueprint_target(program="CODEX", job_id=job_id)
    ver = int(tgt["target_version"])
    Path(tgt["staged_html"]).write_text(html_body, encoding="utf-8")
    Path(tgt["staged_json"]).write_text(json.dumps({"schema_version": 1, "version": ver, "blueprint": {}}), encoding="utf-8")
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

            res1 = ctrl.confirm_approval(
                scope="human", principal="mark", approval_id=ap1["approval_id"],
                decision="approve", reviewer="mark", note="Func and Arch LGTM",
            )
            self.assertFalse(res1["all_pillars_approved"])
            with self.assertRaises(RailViolation) as ctx_gui:
                ctrl.request_sprint_approval(program="CODEX", sprint_id="sp-4")
            self.assertEqual(ctx_gui.exception.details["missing_or_stale_pillars"], ["gui"])

            # Rejecting GUI marks it rejected and still blocks
            ap_rej = ctrl.request_pillar_approval(program="CODEX", pillars=["gui"])
            ctrl.confirm_approval(
                scope="human", principal="mark", approval_id=ap_rej["approval_id"],
                decision="reject", reviewer="mark", note="Fix Tab 2 flex layout",
            )
            self.assertEqual(ctrl.get_program_state("CODEX")["pillar_approvals"]["gui"]["status"], "rejected")

            # Publish Blueprint v2 -> previous v1 functionality/architecture approvals automatically become stale!
            _publish_bp(ctrl, job_id="job_bp_2", html_body="<html><body>Blueprint v2 fixed</body></html>")
            st_v2 = ctrl.get_program_state("CODEX")
            self.assertEqual(st_v2["pillar_approvals"]["functionality"]["status"], "stale")
            self.assertEqual(st_v2["pillar_approvals"]["architecture"]["status"], "stale")

            # Request all 3 pillars together for v2, verify /confirm & Gallery index, then approve
            ap_all = ctrl.request_pillar_approval(program="CODEX", summary="Approve v2 all 3 pillars")
            srv = make_gallery_server("127.0.0.1", 0, control=ctrl, gallery=gallery)
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/confirm/{ap_all['approval_id']}", timeout=5) as r:
                    confirm_html = r.read().decode("utf-8")
                    self.assertIn("functionality, gui, architecture", confirm_html)
                    self.assertIn("Open Pinned Whole-App Visual Blueprint", confirm_html)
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

    def test_drift_tamper_role_separation_and_validation_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ctrl, gallery, agile = self._make_env(root, allow_cockpit_confirm=False)
            jobs = JobManager(state_dir=root / "state", control=ctrl)
            _publish_bp(ctrl, job_id="job_bp_1", html_body="<html><body>Blueprint v1</body></html>")

            # Strict mode blocks cockpit confirmation of pillar_signoff
            ap = ctrl.request_pillar_approval(program="CODEX")
            with self.assertRaises(AuthError):
                ctrl.confirm_approval(
                    scope="cockpit", principal="cockpit", approval_id=ap["approval_id"],
                    decision="approve", reviewer="mark", note="LGTM",
                )

            # MVP drift between request and confirmation fails with pillar_digest_drifted
            agile.mvps.append({"id": "mvp-2", "title": "MVP 2", "goal": "Added scope"})
            with self.assertRaises(RailViolation) as ctx_drift:
                ctrl.confirm_approval(
                    scope="human", principal="mark", approval_id=ap["approval_id"],
                    decision="approve", reviewer="mark", note="LGTM",
                )
            self.assertEqual(ctx_drift.exception.code, "pillar_digest_drifted")

            # Approve cleanly, request sprint approval, then mutate MVPs before sprint confirmation -> blocked!
            ap2 = ctrl.request_pillar_approval(program="CODEX")
            ctrl.confirm_approval(
                scope="human", principal="mark", approval_id=ap2["approval_id"],
                decision="approve", reviewer="mark", note="All 3 approved",
            )
            sp_ap = ctrl.request_sprint_approval(program="CODEX", sprint_id="sp-4")
            agile.mvps.append({"id": "mvp-3", "title": "MVP 3", "goal": "Late scope creep"})
            with self.assertRaises(RailViolation) as ctx_sp_drift:
                ctrl.confirm_approval(
                    scope="human", principal="mark", approval_id=sp_ap["approval_id"],
                    decision="approve", reviewer="mark", note="Go",
                )
            self.assertEqual(ctx_sp_drift.exception.code, "missing_pillar_approvals")
            self.assertEqual(ctrl.get_program_state("CODEX")["phase"], PHASE_PRE_SPRINT)

            # Tampering live Blueprint HTML file fails closed
            (gallery.bundles_dir / "codex-blueprint-v1.html").write_text("<html>TAMPERED</html>", encoding="utf-8")
            with self.assertRaises(RailViolation) as ctx_tamp:
                ctrl.request_pillar_approval(program="CODEX")
            self.assertEqual(ctx_tamp.exception.code, "blueprint_html_tampered")

            # Invalid pillar args & extra MCP keys fail closed
            with self.assertRaises(RailViolation):
                ctrl.request_pillar_approval(program="CODEX", pillars=["bogus"])
            with self.assertRaises(RailViolation):
                ctrl.request_pillar_approval(program="CODEX", pillars=[])
            _, bad_mcp = handle_mcp_payload(
                ctrl, jobs,
                {"jsonrpc": "2.0", "id": 99, "method": "tools/call", "params": {"name": "request_pillar_approval", "arguments": {"program": "CODEX", "extra": 1}}},
                scope="cockpit", principal="cockpit",
            )
            assert bad_mcp is not None
            self.assertTrue(bad_mcp["result"]["isError"])


if __name__ == "__main__":
    unittest.main()
