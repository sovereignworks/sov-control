"""Offline tests proving fail-closed Control binding isolation for non-main disposable trials."""
from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from sov_control.clients import BundleGallery, ContractInspector
from sov_control.hooks import validate_trial_isolation, verify_pinned_deploy_config, write_execution_binding
from sov_control.models import PHASE_PRE_SPRINT, AuthError, RailViolation, atomic_write_json
from sov_control.state_machine import ControlPlane


class _FakeAgile:
    def __init__(self, sprint_id: str, stories: list[dict]) -> None:
        self.sprint_id = sprint_id
        self.stories = stories
        self.sprint_status = "planned"
        self.calls: list[tuple[str, dict]] = []

    def rpc(self, method: str, **kwargs):
        self.calls.append((method, kwargs))
        if method == "list_sprints":
            return [{"id": self.sprint_id, "program_code": "CANARY", "status": self.sprint_status}]
        if method == "list_sprint_stories":
            return list(self.stories)
        if method == "lint_story":
            return {"ok": True}
        if method == "start_sprint":
            self.sprint_status = "active"
        if method == "resume_sprint":
            self.sprint_status = "active"
        return {"ok": True}


class IsolatedTrialBindingTests(unittest.TestCase):
    def _setup_control(self, td: Path) -> tuple[ControlPlane, Path, str]:
        state_dir, bundles_dir, oracles_dir = td / "state", td / "bundles", td / "oracles"
        for d in (state_dir / "programs", state_dir / "bindings", state_dir / "approvals", bundles_dir, oracles_dir):
            d.mkdir(parents=True, exist_ok=True)
        sid = "sp-trial-01"
        stories = [{"id": "st-a", "title": "TRIAL-1 Conflict", "body": "Resolve conflict", "status": "backlog"}]
        pre_html = bundles_dir / f"canary__{sid}-pre.html"
        pre_html.write_text("<html>preview</html>", encoding="utf-8")
        cpath = oracles_dir / f"canary__{sid}.json"
        cpath.write_text(json.dumps({
            "schema_version": "sov.living_oracle@1", "program": "CANARY", "sprint_id": sid, "version": 1,
            "oracles": [{"id": "O1", "name": "ok", "detail": "check", "status": "active"}],
            "amendments": [], "evaluations": [],
        }), encoding="utf-8")
        atomic_write_json(state_dir / "programs" / "CANARY.json", {
            "program": "CANARY", "repo_slug": "sov-canary", "uat_url": "http://live-uat.example:8089",
            "uat_auth_file": "", "loop_instance": "canary", "phase": PHASE_PRE_SPRINT,
            "current_sprint_id": sid, "oracle_contract_path": str(cpath), "pre_sprint_html": pre_html.name,
            "after_action_html": "", "created_at": "2026-12-14T00:00:00Z", "updated_at": "2026-12-14T00:00:00Z",
        })
        agile = _FakeAgile(sid, stories)
        self.triggers: list[tuple] = []
        self.after_action_uats: list[str] = []
        self.agile = agile
        cp = ControlPlane(
            state_dir=state_dir, agile=agile, agile_human=agile,  # type: ignore[arg-type]
            contracts=ContractInspector(oracles_dir),
            gallery=BundleGallery(bundles_dir, "http://127.0.0.1:18799"),
            sprint_start_hook=lambda *a: self.triggers.append(a),
            after_action_hook=lambda _c, uat, _a, out, _e: (self.after_action_uats.append(uat), out.write_text("<html>aa</html>", encoding="utf-8"), {"ok": True, "uat_url": uat})[2],
        )
        return cp, state_dir, sid

    def test_validate_rejects_incomplete_or_live_isolated_config(self) -> None:
        with tempfile.TemporaryDirectory() as td_raw:
            td = Path(td_raw)
            with self.assertRaises(RailViolation) as ctx1:
                validate_trial_isolation(base_branch="trial/recovery-20261214", deploy_config_path="", uat_url="http://127.0.0.1:18999")
            self.assertEqual(ctx1.exception.code, "isolated_trial_incomplete")

            live_toml = td / "live.toml"
            live_toml.write_text(
                'environment = "uat"\ndeploy_cmd = ["/usr/local/sbin/sov-deploy-app", "sov-canary", "{sha}"]\n'
                'smoke_cmd = ["./scripts/smoke.sh", "{sha}", "http://sov-apps:8089/version"]\n',
                encoding="utf-8",
            )
            with self.assertRaises(RailViolation) as ctx2:
                validate_trial_isolation(base_branch="trial/recovery-20261214", deploy_config_path=str(live_toml), uat_url="http://127.0.0.1:18999")
            self.assertEqual(ctx2.exception.code, "live_deploy_forbidden_in_isolated_mode")

            disp_toml = td / "disp.toml"
            disp_toml.write_text('environment = "disp"\ndeploy_cmd = ["/bin/true"]\nsmoke_cmd = ["/bin/true"]\n', encoding="utf-8")
            with self.assertRaises(RailViolation):
                validate_trial_isolation(base_branch="trial/recovery-20261214", deploy_config_path=str(disp_toml), uat_url="http://sov-apps:8089")

    def test_approval_pins_isolated_target_detects_tamper_and_keeps_live_prog_unchanged(self) -> None:
        with tempfile.TemporaryDirectory() as td_raw:
            td = Path(td_raw)
            cp, state_dir, sid = self._setup_control(td)
            dep_toml = td / "disposable_deploy.toml"
            dep_toml.write_text(
                'environment = "disposable-uat"\ndeploy_cmd = ["/bin/true", "{sha}"]\n'
                'smoke_cmd = ["/bin/echo", "live_sha={sha}"]\n',
                encoding="utf-8",
            )
            req = cp.request_sprint_approval(
                program="CANARY", sprint_id=sid, summary="Isolated trial",
                base_branch="trial/recovery-20261214", enable_phase3_recovery=True,
                deploy_config_path=str(dep_toml), uat_url="http://127.0.0.1:18999",
            )
            aid = req["approval_id"]

            # Tamper trusted deploy config after request -> confirm_approval MUST fail closed!
            orig_bytes = dep_toml.read_bytes()
            dep_toml.write_text(orig_bytes.decode("utf-8") + "# tampered\n", encoding="utf-8")
            with self.assertRaises(RailViolation) as ctx_t:
                cp.confirm_approval(scope="human", principal="mark", approval_id=aid, decision="approve", reviewer="mark", note="Approved")
            self.assertEqual(ctx_t.exception.code, "deploy_config_tampered")

            # Restore exact bytes -> confirm succeeds and writes pinned binding while keeping live prog uat_url intact
            dep_toml.write_bytes(orig_bytes)
            res = cp.confirm_approval(scope="human", principal="mark", approval_id=aid, decision="approve", reviewer="mark", note="Approved")
            self.assertTrue(res["ok"])
            binding = json.loads((state_dir / "bindings" / "canary.json").read_text(encoding="utf-8"))
            self.assertEqual(binding["base_branch"], "trial/recovery-20261214")
            self.assertTrue(binding["enable_phase3_recovery"])
            self.assertEqual(binding["deploy_config_path"], str(dep_toml.resolve()))
            self.assertEqual(binding["deploy_config_sha256"], hashlib.sha256(orig_bytes).hexdigest())
            self.assertEqual(binding["uat_url"], "http://127.0.0.1:18999")
            self.assertNotIn("expires_at", binding)
            prog = json.loads((state_dir / "programs" / "CANARY.json").read_text(encoding="utf-8"))
            self.assertEqual(prog["uat_url"], "http://live-uat.example:8089")

    def test_binding_expiry_resume_preservation_and_after_action_disposable_uat(self) -> None:
        with tempfile.TemporaryDirectory() as td_raw:
            td = Path(td_raw)
            cp, state_dir, sid = self._setup_control(td)
            dep_toml = td / "disposable_deploy.toml"
            dep_toml.write_text('environment = "disp"\ndeploy_cmd = ["/bin/true"]\nsmoke_cmd = ["/bin/true"]\n', encoding="utf-8")
            want_exp = "2099-01-01T00:00:00+00:00"
            req = cp.request_sprint_approval(
                program="CANARY", sprint_id=sid, base_branch="trial/recovery-20261214",
                enable_phase3_recovery=True, deploy_config_path=str(dep_toml),
                uat_url="http://127.0.0.1:18999", binding_expires_at=want_exp,
            )
            cp.confirm_approval(scope="human", principal="mark", approval_id=req["approval_id"], decision="approve", reviewer="mark", note="Approved")
            bpath = state_dir / "bindings" / "canary.json"
            b1 = json.loads(bpath.read_text(encoding="utf-8"))
            self.assertEqual(b1["expires_at"], want_exp)

            # Tampering deploy TOML before resume MUST fail closed BEFORE Agile resume_sprint, and restoring lets resume succeed!
            orig_dep = dep_toml.read_bytes()
            self.agile.sprint_status = "paused"
            dep_toml.write_text(orig_dep.decode("utf-8") + "# tampered\n", encoding="utf-8")
            with self.assertRaises(RailViolation) as ctx_dt:
                cp.resume_paused_sprint(scope="human", principal="mark", program="CANARY", reason="Should fail before resume")
            self.assertEqual(ctx_dt.exception.code, "deploy_config_tampered")
            self.assertEqual(self.agile.sprint_status, "paused")
            dep_toml.write_bytes(orig_dep)

            # Pausing & resuming with intact TOML MUST preserve every isolated binding field (never reset to main / False / None)
            res = cp.resume_paused_sprint(scope="human", principal="mark", program="CANARY", reason="Verified recovery fix")
            self.assertTrue(res["ok"])
            b2 = json.loads(bpath.read_text(encoding="utf-8"))
            for key in ("base_branch", "enable_phase3_recovery", "deploy_config_path", "deploy_config_sha256", "uat_url", "expires_at"):
                self.assertEqual(b2[key], b1[key])

            # After-action evaluation MUST target the approved disposable UAT URL, never the live program UAT URL
            cp.build_after_action(scope="human", program="CANARY")
            self.assertEqual(self.after_action_uats, ["http://127.0.0.1:18999"])

            # Removing uat_url from an isolated non-main binding MUST fail closed on build_after_action (zero fallback to live UAT!)
            b_no_uat = {k: v for k, v in b2.items() if k != "uat_url"}
            bpath.write_text(json.dumps(b_no_uat), encoding="utf-8")
            with self.assertRaises(RailViolation) as ctx_nu:
                cp.build_after_action(scope="human", program="CANARY")
            self.assertEqual(ctx_nu.exception.code, "isolated_trial_incomplete")
            self.assertEqual(self.after_action_uats, ["http://127.0.0.1:18999"])

            # Deleting persisted binding MUST fail closed on BOTH resume and build_after_action (zero silent fallback to main/live UAT!)
            bpath.unlink()
            self.agile.sprint_status = "paused"
            with self.assertRaises(RailViolation) as ctx_mb:
                cp.resume_paused_sprint(scope="human", principal="mark", program="CANARY", reason="Missing binding")
            self.assertEqual(ctx_mb.exception.code, "execution_binding_missing_or_corrupt")
            self.assertEqual(self.agile.sprint_status, "paused")
            self.assertFalse(bpath.exists())
            with self.assertRaises(RailViolation) as ctx_aa:
                cp.build_after_action(scope="human", program="CANARY")
            self.assertEqual(ctx_aa.exception.code, "execution_binding_missing_or_corrupt")
            self.assertEqual(self.after_action_uats, ["http://127.0.0.1:18999"])

    def test_default_binding_preserves_unchanged_production_defaults(self) -> None:
        with tempfile.TemporaryDirectory() as td_raw:
            td = Path(td_raw)
            cpath = td / "c.json"
            cpath.write_text("{}", encoding="utf-8")
            bpath = write_execution_binding(td, "codex", program="CODEX", sprint_id="sp-1", contract_path=cpath)
            data = json.loads(bpath.read_text(encoding="utf-8"))
            self.assertEqual(data["base_branch"], "main")
            self.assertFalse(data["enable_phase3_recovery"])
            self.assertNotIn("deploy_config_path", data)
            self.assertNotIn("uat_url", data)
            verify_pinned_deploy_config(data)

    def test_denied_human_approval_non_human_scope_and_mismatched_scope_prevent_launch(self) -> None:
        with tempfile.TemporaryDirectory() as td_raw:
            td = Path(td_raw)
            cp, state_dir, sid = self._setup_control(td)
            dep_toml = td / "disposable_deploy.toml"
            dep_toml.write_text('environment = "disp"\ndeploy_cmd = ["/bin/true"]\nsmoke_cmd = ["/bin/true"]\n', encoding="utf-8")

            # Past expiry fails closed before creating approval
            with self.assertRaises(RailViolation) as ctx_exp:
                cp.request_sprint_approval(
                    program="CANARY", sprint_id=sid, base_branch="trial/recovery-20261214",
                    deploy_config_path=str(dep_toml), uat_url="http://127.0.0.1:18999",
                    binding_expires_at="2020-01-01T00:00:00+00:00",
                )
            self.assertEqual(ctx_exp.exception.code, "binding_already_expired")

            req = cp.request_sprint_approval(
                program="CANARY", sprint_id=sid, base_branch="trial/recovery-20261214",
                enable_phase3_recovery=True, deploy_config_path=str(dep_toml),
                uat_url="http://127.0.0.1:18999", binding_expires_at="2099-01-01T00:00:00+00:00",
            )
            aid = req["approval_id"]

            # 1. Non-human (cockpit) scope MUST be denied with zero triggers/bindings/Agile starts
            with self.assertRaises(AuthError):
                cp.confirm_approval(scope="cockpit", principal="neon", approval_id=aid, decision="approve", reviewer="neon", note="nope")
            self.assertEqual(self.triggers, [])
            self.assertFalse((state_dir / "bindings" / "canary.json").exists())

            # 2. Explicit human denial (decision="reject") MUST prevent launch with zero triggers/bindings/Agile starts
            rej = cp.confirm_approval(scope="human", principal="mark", approval_id=aid, decision="reject", reviewer="mark", note="Do not launch")
            self.assertEqual(rej["decision"], "reject")
            self.assertEqual(self.triggers, [])
            self.assertFalse((state_dir / "bindings" / "canary.json").exists())
            self.assertFalse(any(m in ("sign_approval", "start_sprint") for m, _ in self.agile.calls))
            prog = json.loads((state_dir / "programs" / "CANARY.json").read_text(encoding="utf-8"))
            self.assertEqual(prog["phase"], PHASE_PRE_SPRINT)

            # 3. Mismatched scope (story set mutated after approval request) MUST fail closed with zero triggers/bindings
            req2 = cp.request_sprint_approval(
                program="CANARY", sprint_id=sid, base_branch="trial/recovery-20261214",
                deploy_config_path=str(dep_toml), uat_url="http://127.0.0.1:18999",
            )
            self.agile.stories.append({"id": "st-injected", "title": "TRIAL-99 Injected", "body": "Sneak", "status": "backlog"})
            with self.assertRaises(RailViolation) as ctx_sc:
                cp.confirm_approval(scope="human", principal="mark", approval_id=req2["approval_id"], decision="approve", reviewer="mark", note="Approved")
            self.assertEqual(ctx_sc.exception.code, "story_set_changed")
            self.assertEqual(self.triggers, [])
            self.assertFalse((state_dir / "bindings" / "canary.json").exists())
            self.assertFalse(any(m in ("sign_approval", "start_sprint") for m, _ in self.agile.calls))


if __name__ == "__main__":
    unittest.main()
