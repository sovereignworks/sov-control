"""Adversarial rail-bypass, tamper-detection, SSRF/path-confinement, DoS, and job-slot tests."""
from __future__ import annotations

import json
import os
import socket
import tempfile
import unittest
from pathlib import Path

from test_rails_and_mcp import build_test_env, http_req, mcp_call

from sov_control.jobs import JobManager
from sov_control.models import (
    PHASE_PRE_SPRINT,
    PHASE_RUNNING,
    RailViolation,
    atomic_write_json,
    validate_uat_url,
)
from sov_control.state_machine import DEFAULT_ALLOWED_UAT_HOSTS


class TestSecurityAndAdversarialRails(unittest.TestCase):
    def test_c1_c2_c3_sync_lockdown_live_contract_protection_and_digest_pinning(self):
        with tempfile.TemporaryDirectory() as td:
            agile, control, _jobs, _hooks, ctrl_url, _gal_url, odir, bdir, _adir, _edir = build_test_env(self, td)
            agile.visions.append({"id": "v1"})
            agile.mvps.append({"id": "m1"})
            agile.sprints.append({"id": "sp2", "program_code": "CODEX", "status": "planned"})
            agile.sprints.append({"id": "foreign-sp", "program_code": "OTHER", "status": "planned"})
            agile.stories["sp2"] = [{"id": "s2", "title": "Story 2", "body": "AC", "status": "backlog"}]
            agile.stories["foreign-sp"] = [{"id": "sf", "title": "Foreign", "body": "AC", "status": "backlog"}]

            cpath = odir / "codex__sp2.json"
            atomic_write_json(cpath, {"version": 1, "program": "CODEX", "sprint_id": "sp2", "oracles": [{"id": "ORC-1", "status": "active"}], "amendments": [], "evaluations": []})
            pre_file = bdir / "codex__sp2-pre.html"
            pre_file.write_text("<h1>Original Preview</h1>", encoding="utf-8")

            # C1: Cockpit CANNOT call sync_program_state (403)
            st_sync_forb, _ = mcp_call(ctrl_url, "cockpit-tok-123", "sync_program_state", {
                "program": "CODEX", "repo_slug": "the-infinite-codex", "uat_url": "http://sov-apps:8091",
                "sprint_id": "sp2", "oracle_contract_path": str(cpath), "pre_sprint_html": "codex__sp2-pre.html",
            })
            self.assertEqual(st_sync_forb, 403)

            # Human sync succeeds from INIT, then second sync MUST fail (INIT-only!)
            st = control.sync_program_state(
                scope="human", program="CODEX", repo_slug="the-infinite-codex", uat_url="http://sov-apps:8091",
                sprint_id="sp2", oracle_contract_path=str(cpath), pre_sprint_html="codex__sp2-pre.html",
            )
            self.assertEqual(st["phase"], PHASE_PRE_SPRINT)
            with self.assertRaises(RailViolation) as ctx_dup:
                control.sync_program_state(
                    scope="human", program="CODEX", repo_slug="the-infinite-codex", uat_url="http://sov-apps:8091",
                    sprint_id="sp2", oracle_contract_path=str(cpath), pre_sprint_html="codex__sp2-pre.html",
                )
            self.assertEqual(ctx_dup.exception.code, "program_already_registered")

            # H1: Foreign sprint_id blocked in generate_pre_sprint_preview
            seed = {"title": "X", "oracles": [{"id": "ORC-1", "status": "active"}]}
            with self.assertRaises(RailViolation) as ctx_f:
                control.generate_pre_sprint_preview(program="CODEX", sprint_id="foreign-sp", seed=seed)
            self.assertEqual(ctx_f.exception.code, "sprint_not_in_program")

            # C3a: HTML tamper after request_sprint_approval -> pre_sprint_html_tampered
            req1 = control.request_sprint_approval(program="CODEX", sprint_id="sp2")
            pre_file.write_text("<h1>TAMPERED</h1>", encoding="utf-8")
            with self.assertRaises(RailViolation) as ctx_t1:
                control.confirm_approval(scope="human", principal="mark", approval_id=req1["approval_id"], decision="approve", reviewer="mark", note="ok")
            self.assertEqual(ctx_t1.exception.code, "pre_sprint_html_tampered")

            # C3b: Contract content tamper (same version=1!) -> oracle_contract_changed
            req2 = control.request_sprint_approval(program="CODEX", sprint_id="sp2")
            atomic_write_json(cpath, {"version": 1, "program": "CODEX", "sprint_id": "sp2", "oracles": [{"id": "ORC-WEAK", "status": "active"}], "amendments": [], "evaluations": []})
            with self.assertRaises(RailViolation) as ctx_t2:
                control.confirm_approval(scope="human", principal="mark", approval_id=req2["approval_id"], decision="approve", reviewer="mark", note="ok")
            self.assertEqual(ctx_t2.exception.code, "oracle_contract_changed")

            # C3c: Story mutation between request and confirm -> story_set_changed
            req3 = control.request_sprint_approval(program="CODEX", sprint_id="sp2")
            agile.stories["sp2"][0]["body"] = "SNUCK IN BACKDOOR"
            with self.assertRaises(RailViolation) as ctx_t3:
                control.confirm_approval(scope="human", principal="mark", approval_id=req3["approval_id"], decision="approve", reviewer="mark", note="ok")
            self.assertEqual(ctx_t3.exception.code, "story_set_changed")

            # C2: Live contract with evaluation history cannot be overwritten by generate_pre_sprint_preview
            atomic_write_json(cpath, {"version": 1, "program": "CODEX", "sprint_id": "sp2", "oracles": [{"id": "ORC-1", "status": "active"}], "amendments": [], "evaluations": [{"ok": True}]})
            with self.assertRaises(RailViolation) as ctx_live:
                control.generate_pre_sprint_preview(program="CODEX", sprint_id="sp2", seed=seed)
            self.assertEqual(ctx_live.exception.code, "contract_already_live")

    def test_c4_h2_h5_h6_h7_h9_ssrf_paths_stages_dos_symlinks_and_hook_resilience(self):
        with tempfile.TemporaryDirectory() as td:
            agile, control, jobs, _hooks, ctrl_url, gal_url, odir, bdir, _adir, _edir = build_test_env(self, td, fail_start_hook=True)

            # C4: SSRF uat_url and non-UAT auth file and bad repo_slug all rejected
            with self.assertRaises(RailViolation) as ctx_ssrf:
                control.register_program(program="BAD1", repo_slug="demo", uat_url="http://evil.example.com/steal")
            self.assertEqual(ctx_ssrf.exception.code, "uat_host_not_allowed")
            with self.assertRaises(RailViolation) as ctx_auth:
                control.register_program(program="BAD2", repo_slug="demo", uat_auth_file="/etc/sovworks/control_token_human")
            self.assertEqual(ctx_auth.exception.code, "invalid_uat_auth_file")
            with self.assertRaises(RailViolation) as ctx_repo:
                control.register_program(program="BAD3", repo_slug="--evil-flag")
            self.assertEqual(ctx_repo.exception.code, "invalid_repo_slug")

            # H2: run_chungus rejects non-canonical / audit-skipping stage sequences
            control.register_program(program="SEQ", repo_slug="demo", uat_url="http://127.0.0.1:9")
            agile.visions.append({"id": "v1"})
            agile.mvps.append({"id": "m1"})
            control.lock_vision(program="SEQ", note="locked")
            for bad_stages in (["backlog"], ["backlog", "backlog"], ["audit", "backlog"]):
                with self.assertRaises(RailViolation) as ctx_st:
                    jobs.start_chungus(program="SEQ", stages=bad_stages)
                self.assertEqual(ctx_st.exception.code, "invalid_chungus_stages")

            # H6: Restart reconciliation marks stale on-disk running jobs as interrupted_by_restart
            stale_job = Path(td) / "state" / "jobs" / "job_stale1234.json"
            atomic_write_json(stale_job, {"job_id": "job_stale1234", "program": "SEQ", "status": "running"})
            restarted = JobManager(state_dir=Path(td) / "state", control=control)
            self.assertEqual(restarted.get_job("job_stale1234")["status"], "interrupted_by_restart")

            # H7: sprint_start_hook failure still completes approval cleanly with loop_trigger_warning
            agile.sprints.append({"id": "sp9", "program_code": "HOOKTEST", "status": "planned"})
            agile.stories["sp9"] = [{"id": "s9", "title": "S9", "body": "AC", "status": "backlog"}]
            cpath = odir / "hooktest__sp9.json"
            atomic_write_json(cpath, {"version": 1, "program": "HOOKTEST", "sprint_id": "sp9", "oracles": [{"id": "O1", "status": "active"}], "amendments": [], "evaluations": []})
            (bdir / "hooktest__sp9-pre.html").write_text("<h1>Pre</h1>", encoding="utf-8")
            control.sync_program_state(scope="human", program="HOOKTEST", repo_slug="demo", uat_url="http://127.0.0.1:9", sprint_id="sp9", oracle_contract_path=str(cpath), pre_sprint_html="hooktest__sp9-pre.html")
            req = control.request_sprint_approval(program="HOOKTEST", sprint_id="sp9")
            res = control.confirm_approval(scope="human", principal="mark", approval_id=req["approval_id"], decision="approve", reviewer="mark", note="go")
            self.assertEqual(res["phase"], PHASE_RUNNING)
            self.assertIn("systemctl_unavailable", res["loop_trigger_warning"])
            self.assertEqual(control.get_approval(req["approval_id"])["status"], "approved")

            # C4: Unconfined evidence_json_path rejected
            with self.assertRaises(RailViolation) as ctx_ev:
                control.build_after_action(scope="cockpit", program="HOOKTEST", evidence_json_path="/etc/passwd")
            self.assertEqual(ctx_ev.exception.code, "invalid_evidence_path")

            # Gallery blocks in-root symlinks via O_NOFOLLOW BEFORE resolve() AND blocks path traversal
            real_html = bdir / "real.html"
            real_html.write_text("<h1>Real</h1>", encoding="utf-8")
            os.symlink(real_html, bdir / "inroot-link.html")
            st_sym, _, _ = http_req("GET", f"{gal_url}/bundles/inroot-link.html")
            self.assertEqual(st_sym, 404)
            st_trav, _, _ = http_req("GET", f"{gal_url}/bundles/..%2Fsecret.html")
            self.assertEqual(st_trav, 404)

            # H9: Negative Content-Length rejected with 400 (raw socket) and non-ASCII token returns 401
            host, port_s = ctrl_url.replace("http://", "").split(":")
            with socket.create_connection((host, int(port_s)), timeout=5) as sock:
                sock.sendall(b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer cockpit-tok-123\r\nContent-Length: -1\r\n\r\n")
                resp = sock.recv(512).decode("utf-8", errors="replace")
            self.assertIn("400", resp.splitlines()[0])

            with socket.create_connection((host, int(port_s)), timeout=5) as sock:
                sock.sendall("POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer café-bad\r\nContent-Length: 2\r\n\r\n{}".encode("latin-1"))
                resp2 = sock.recv(512).decode("utf-8", errors="replace")
            self.assertIn("401", resp2.splitlines()[0])

            # B1 regression: 0-byte HTML bundle returns exists_regular=False & 404 (no double os.close EBADF!)
            (bdir / "empty.html").write_bytes(b"")
            self.assertFalse(control.gallery.exists_regular("empty.html"))
            st_emp, _, _ = http_req("GET", f"{gal_url}/bundles/empty.html")
            self.assertEqual(st_emp, 404)
            st_idx, _, _ = http_req("GET", f"{gal_url}/")
            self.assertEqual(st_idx, 200)

            # C3 amendment digest tamper + unsupported action (approve blocked, reject succeeds)
            cdata = json.loads(cpath.read_text(encoding="utf-8"))
            cdata["amendments"] = [
                {"amendment_id": "AMD-001", "oracle_id": "O1", "action": "amend", "direction": "relaxed", "status": "pending_human_review", "needs_human_review": True, "before": {"detail": "a"}, "after": {"detail": "b"}, "reason": "r", "evidence": "e"},
                {"amendment_id": "AMD-002", "oracle_id": "O1", "action": "bogus", "direction": "relaxed", "status": "pending_human_review", "needs_human_review": True, "before": {}, "after": {}, "reason": "r", "evidence": "e"},
            ]
            atomic_write_json(cpath, cdata)
            r_o1 = control.request_oracle_resolution(program="HOOKTEST", amendment_id="AMD-001", proposed_decision="approve", rationale="check")
            cdata["amendments"][0]["after"] = {"detail": "TAMPERED"}
            atomic_write_json(cpath, cdata)
            with self.assertRaises(RailViolation) as ctx_at:
                control.confirm_approval(scope="human", principal="mark", approval_id=r_o1["approval_id"], decision="approve", reviewer="mark", note="ok")
            self.assertEqual(ctx_at.exception.code, "amendment_changed_since_request")

            r_o2 = control.request_oracle_resolution(program="HOOKTEST", amendment_id="AMD-002", proposed_decision="reject", rationale="bogus action")
            with self.assertRaises(RailViolation) as ctx_unsup:
                control.confirm_approval(scope="human", principal="mark", approval_id=r_o2["approval_id"], decision="approve", reviewer="mark", note="try")
            self.assertEqual(ctx_unsup.exception.code, "unsupported_amendment_action")
            rej_res = control.confirm_approval(scope="human", principal="mark", approval_id=r_o2["approval_id"], decision="reject", reviewer="mark", note="reject bogus")
            self.assertTrue(rej_res["ok"])

            # Default production UAT host allowlist blocks localhost/127.0.0.1 and __ program codes
            with self.assertRaises(RailViolation) as ctx_lh:
                validate_uat_url("http://127.0.0.1:18780", DEFAULT_ALLOWED_UAT_HOSTS)
            self.assertEqual(ctx_lh.exception.code, "uat_host_not_allowed")
            with self.assertRaises(RailViolation) as ctx_du:
                control.register_program(program="A__B", repo_slug="demo")
            self.assertEqual(ctx_du.exception.code, "invalid_program_code")


if __name__ == "__main__":
    unittest.main()
