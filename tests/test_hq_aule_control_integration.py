"""Integration and disposable-infrastructure tests for opt-in hq_aule / ops_triage.v1 over sov-control."""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from sov_control.clients import (
    HQ_AULE_SCOPE,
    HQ_OPS_SCOPE,
    SPECIALIST_SCOPE,
    BundleGallery,
    ContractInspector,
    SpecialistControlBridge,
)
from sov_control.jobs import JobManager
from sov_control.mcp_server import make_control_server
from sov_control.state_machine import ControlPlane

_M1_SHA = "feaee3f89949e7ce959400827896ff252d55f6e4a2271b5d7088aedbf9c5b9bf"
_M2_SHA = "04d2312beb44970c3c36ae621ccfcd22269e800173ad38820a41597a8aa1a81e"
_M1_PACK = {
    "cases": [],
    "display_name": "HQ Operations",
    "format": "hq_ops.pack.v1",
    "legacy_role_ids": ["hq_aule"],
    "memory_snapshot": [{"content": {"scheduler_owner": "HQ"}, "evidence_refs": ["synthetic:decision-0001"], "memory_id": "m1", "revision": 1}],
    "role_id": "hq_ops",
    "skill": {
        "heartbeat_current_s": 60,
        "id": "ops_triage",
        "instructions": "Question: is this worker stalled, and who owns the next action? Inputs: job_id, owner, heartbeat_age_s, progress_age_s, stall_after_s (default 300). If heartbeat_age_s is missing, invalid (negative, non-finite, boolean, non-numeric) or > 60, or progress_age_s is missing or invalid: state=unknown. stall_after_s must be a finite positive number, else refuse. Else if progress_age_s > stall_after_s: state=stalled. Else: state=progressing. next_owner: for stalled or unknown, the approved role-memory value scheduler_owner; for progressing, the job owner. Always cite skill_version, memory_id, memory_revision and evidence_refs. Recommend only; take no action.",
        "skill_version": "ops_triage.v1",
        "stall_after_s_default": 300,
    },
}
_M2_PACK = {
    **_M1_PACK,
    "memory_snapshot": [{"content": {"scheduler_owner": "Neon"}, "evidence_refs": ["synthetic:decision-0002"], "memory_id": "m2", "revision": 1}],
}


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _post_mcp(port: int, token: str, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/mcp",
        data=json.dumps(payload).encode("utf-8"),
        method="POST",
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=15.0) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


class _NoopAgile:
    def call(self, op: str, args: dict[str, Any] | None = None) -> dict[str, Any]:
        del op, args
        return {}


class _InRepoHQAuleStub:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []
        self._by_key: dict[tuple[str, str], dict[str, Any]] = {}
        self._by_wf: dict[str, dict[str, Any]] = {}

    def invoke(self, *, caller: str, request_id: str, triage_input: dict[str, Any], pack_path: Path, wait: bool = True, include_explanation: bool = False) -> dict[str, Any]:
        pack = json.loads(pack_path.read_text(encoding="utf-8"))
        mem = pack["memory_snapshot"][0]
        sig = json.dumps({"in": triage_input, "mid": mem["memory_id"], "exp": include_explanation}, sort_keys=True)
        key = (caller, request_id)
        if key in self._by_key:
            if self._by_key[key]["_sig"] != sig:
                raise RuntimeError("idempotency_conflict")
            return {**self._by_key[key]["rec"], "duplicate": True}
        self.calls.append({"caller": caller, "request_id": request_id, "triage_input": triage_input, "wait": wait, "include_explanation": include_explanation})
        wf_id = f"specialist:{caller}:hq_ops:{request_id}"
        rec = {"ok": True, "completed": True, "caller": caller, "role_id": "hq_ops", "skill_version": "ops_triage.v1", "memory_id": mem["memory_id"], "scheduler_owner": mem["content"]["scheduler_owner"], "workflow_id": wf_id, "no_autonomous_actions": True}
        self._by_key[key] = {"_sig": sig, "rec": rec}
        self._by_wf[wf_id] = rec
        return {**rec, "duplicate": False}

    def get_result(self, workflow_id: str, *, caller: str) -> dict[str, Any]:
        rec = self._by_wf.get(workflow_id)
        if rec is None:
            raise LookupError("specialist_workflow_not_found")
        if rec["caller"] != caller:
            raise PermissionError("specialist_result_principal_mismatch")
        return dict(rec)


class TestHQAuleControlIntegration(unittest.TestCase):
    def test_scope_isolation_default_disabled_and_caller_override_denied(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pack = root / "pack.json"
            pack.write_text(json.dumps(_M1_PACK), encoding="utf-8")
            control = ControlPlane(state_dir=root / "st", agile=_NoopAgile(), contracts=ContractInspector(root / "c"), gallery=BundleGallery(root / "b", "http://127.0.0.1:18786"))  # type: ignore[arg-type]
            jobs = JobManager(state_dir=root / "j", control=control)
            tokens = {
                "tok_hq": {"principal": "hq_caller", "scope": HQ_OPS_SCOPE},
                "tok_legacy": {"principal": "hq_legacy", "scope": HQ_AULE_SCOPE},
                "tok_other": {"principal": "other_caller", "scope": HQ_OPS_SCOPE},
                "tok_code": {"principal": "auditor", "scope": SPECIALIST_SCOPE},
                "tok_cockpit": {"principal": "cockpit", "scope": "cockpit"},
            }
            # 1. Default disabled (bridge=None): hq_aule token gets empty tools & 403.
            srv_off = make_control_server("127.0.0.1", 0, control=control, jobs=jobs, tokens=tokens, specialist_bridge=None)
            t_off = threading.Thread(target=srv_off.serve_forever, daemon=True)
            t_off.start()
            try:
                st_l, body_l = _post_mcp(srv_off.server_address[1], "tok_hq", {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
                self.assertEqual((st_l, body_l["result"]["tools"]), (200, []))
                st_c, _ = _post_mcp(srv_off.server_address[1], "tok_hq", {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "invoke_specialist_hq_aule", "arguments": {"request_id": "r1", "job_id": "j1", "owner": "scheduler"}}})
                self.assertEqual(st_c, 403)
            finally:
                srv_off.shutdown()
                srv_off.server_close()

            # 2. Opt-in enabled: strict scope isolation + caller override denied + principal isolation.
            stub = _InRepoHQAuleStub()
            bridge = SpecialistControlBridge(result_fn=stub.get_result, hq_aule_invoke_fn=stub.invoke, hq_aule_pack_path=pack)
            srv = make_control_server("127.0.0.1", 0, control=control, jobs=jobs, tokens=tokens, specialist_bridge=bridge)
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            try:
                port = srv.server_address[1]
                st_tools, tools_b = _post_mcp(port, "tok_hq", {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
                self.assertEqual((st_tools, {t["name"] for t in tools_b["result"]["tools"]}), (200, {"invoke_specialist_hq_ops", "get_specialist_result"}))
                st_ltools, ltools_b = _post_mcp(port, "tok_legacy", {"jsonrpc": "2.0", "id": 11, "method": "tools/list", "params": {}})
                self.assertEqual((st_ltools, {t["name"] for t in ltools_b["result"]["tools"]}), (200, {"invoke_specialist_hq_aule", "get_specialist_result"}))
                for tok, tool in (("tok_cockpit", "invoke_specialist_hq_ops"), ("tok_code", "invoke_specialist_hq_ops"), ("tok_hq", "invoke_specialist_hq_aule"), ("tok_legacy", "invoke_specialist_hq_ops"), ("tok_hq", "invoke_specialist_code_auditor"), ("tok_hq", "list_programs")):
                    st_f, _ = _post_mcp(port, tok, {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": tool, "arguments": {}}})
                    self.assertEqual(st_f, 403)
                # Legacy specialist_hq_aule token succeeds on its own listed invocation tool.
                st_leg, body_leg = _post_mcp(port, "tok_legacy", {"jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": {"name": "invoke_specialist_hq_aule", "arguments": {"request_id": "r-leg", "job_id": "j1", "owner": "worker-1", "heartbeat_age_s": 10, "progress_age_s": 400}}})
                self.assertEqual((st_leg, body_leg["result"].get("isError", False)), (200, False))
                # Caller override attempt rejected fail-closed.
                st_ov, body_ov = _post_mcp(port, "tok_hq", {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "invoke_specialist_hq_ops", "arguments": {"request_id": "r-ov", "job_id": "j1", "owner": "scheduler", "memory_revision": "m99", "scheduler_owner": "attacker"}}})
                self.assertEqual((st_ov, body_ov["result"]["isError"]), (200, True))
                self.assertIn("unexpected_arguments", body_ov["result"]["content"][0]["text"])
                # Valid call -> succeeds, other caller denied.
                st_ok, body_ok = _post_mcp(port, "tok_hq", {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "invoke_specialist_hq_ops", "arguments": {"request_id": "r-1", "job_id": "j1", "owner": "worker-1", "heartbeat_age_s": 10, "progress_age_s": 400}}})
                self.assertEqual(st_ok, 200)
                res = json.loads(body_ok["result"]["content"][0]["text"])
                self.assertEqual((res["role_id"], res["memory_id"], res["scheduler_owner"]), ("hq_ops", "m1", "HQ"))
                st_other, _ = _post_mcp(port, "tok_other", {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "get_specialist_result", "arguments": {"workflow_id": res["workflow_id"]}}})
                self.assertEqual(st_other, 403)
            finally:
                srv.shutdown()
                srv.server_close()

    def test_disposable_serve_no_tty_detached_caller_exit_fresh_retrieval_and_m1_to_m2_restart(self) -> None:
        try:
            import sov_workflow.specialist_roles as _sr  # noqa: F401
        except ImportError:
            self.skipTest("sov_workflow.specialist_roles not on PYTHONPATH")

        broker_calls: list[dict[str, Any]] = []

        class _SimBrokerHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: object) -> None:
                del fmt, args

            def do_POST(self) -> None:
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8"))
                broker_calls.append(body)
                time.sleep(0.35)  # Guarantees caller --no-wait exits BEFORE broker finishes.
                prompt = str(body.get("prompt") or "")
                # Simulate broker failure for explicit-failure check, disagreeing prose on m1, agreeing prose on m2.
                if '"job_id": "fail-broker"' in prompt:
                    out = json.dumps({"id": f"sim-{len(broker_calls)}", "state": "failed", "family": "local", "lane_key": "local/aule-llama/qwen4-35b-a3b", "answer": "", "error": "unavailable"}).encode("utf-8")
                elif "scheduler_owner=HQ" in prompt:
                    ans = json.dumps({"state": "progressing", "next_owner": "wrong_model_owner", "reason": "disagreeing prose"})
                    out = json.dumps({"id": f"sim-{len(broker_calls)}", "state": "done", "family": "local", "lane_key": "local/aule-llama/qwen4-35b-a3b", "answer": ans}).encode("utf-8")
                else:
                    ans = json.dumps({"state": "stalled", "next_owner": "Neon", "skill_version": "ops_triage.v1", "memory_id": "m2", "memory_revision": "1", "evidence_refs": ["synthetic:decision-0002"], "no_autonomous_actions": True})
                    out = json.dumps({"id": f"sim-{len(broker_calls)}", "state": "done", "family": "local", "lane_key": "local/aule-llama/qwen4-35b-a3b", "answer": ans}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

            def do_GET(self) -> None:
                cid = self.path.split("/")[3] if len(self.path.split("/")) > 3 else "sim"
                out = json.dumps({"id": cid, "state": "done", "family": "local", "writable_workspace": False}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

        broker = ThreadingHTTPServer(("127.0.0.1", 0), _SimBrokerHandler)
        threading.Thread(target=broker.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                pack = root / "active_pack.json"
                pack.write_text(json.dumps(_M1_PACK), encoding="utf-8")
                tokens_p = root / "tokens.json"
                tokens_p.write_text(json.dumps({"tok_hq": {"principal": "hq_caller", "scope": HQ_OPS_SCOPE}, "tok_other": {"principal": "other_caller", "scope": HQ_OPS_SCOPE}}), encoding="utf-8")
                for fname, val in (("tok_hq.txt", "tok_hq"), ("tok_other.txt", "tok_other"), ("tok_agent.txt", "tok_agent"), ("tok_agile.txt", "tok_agile"), ("dsn.txt", f"sqlite:///{root / 'dbos.sqlite'}")):
                    (root / fname).write_text(val + "\n", encoding="utf-8")
                env = {**os.environ, "PYTHONPATH": os.pathsep.join([str(Path(__file__).resolve().parent.parent), *(os.environ.get("PYTHONPATH", "").split(os.pathsep) if os.environ.get("PYTHONPATH") else [])])}

                def _start_server() -> tuple[subprocess.Popen[str], int]:
                    cp, gp = _free_port(), _free_port()
                    proc = subprocess.Popen(
                        [sys.executable, "-m", "sov_control", "serve", "--host", "127.0.0.1", "--port", str(cp), "--gallery-host", "127.0.0.1", "--gallery-port", str(gp), "--state-dir", str(root / "st"), "--oracles-dir", str(root / "o"), "--evidence-dir", str(root / "e"), "--bundles-dir", str(root / "b"), "--tokens-file", str(tokens_p), "--agile-token-file", str(root / "tok_agile.txt"), "--agile-human-token-file", str(root / "tok_agile.txt"), "--agent-url", f"http://127.0.0.1:{broker.server_address[1]}", "--agent-token-file", str(root / "tok_agent.txt"), "--specialist-agent-token-file", str(root / "tok_agent.txt"), "--hq-ops-pack-file", str(pack), "--dbos-dsn-file", str(root / "dsn.txt"), "--dbos-schema", "wf_hq_ops_test"],
                        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, env=env,
                    )
                    for _ in range(80):
                        try:
                            st, _ = _post_mcp(cp, "tok_hq", {"jsonrpc": "2.0", "id": 0, "method": "ping", "params": {}})
                            if st == 200:
                                return proc, cp
                        except OSError:
                            pass
                        time.sleep(0.1)
                    proc.terminate()
                    _, err = proc.communicate(timeout=5)
                    raise AssertionError(f"server failed to start: {err}")

                def _cli(args: list[str]) -> subprocess.CompletedProcess[str]:
                    return subprocess.run([sys.executable, "-m", "sov_control", *args], stdin=subprocess.DEVNULL, capture_output=True, text=True, env=env, timeout=20.0, check=False)

                srv1, p1 = _start_server()
                try:
                    # 0. Routine triage default (no --include-explanation): rules-only, ZERO broker calls!
                    r0 = _cli(["hq-ops-invoke", "--url", f"http://127.0.0.1:{p1}", "--token-file", str(root / "tok_hq.txt"), "--request-id", "req-e2e-rules", "--job-id", "sched-42", "--owner", "worker-alpha", "--heartbeat-age-s", "15", "--progress-age-s", "420"])
                    self.assertEqual(r0.returncode, 0, r0.stderr)
                    r0_json = json.loads(r0.stdout)
                    self.assertEqual((r0_json["ok"], r0_json["state"], r0_json["verdict_ok"], r0_json["state_classification"], r0_json["next_owner"], r0_json["explanation_status"], len(broker_calls)), (True, "done", True, "stalled", "HQ", "skipped", 0))

                    # 1. Explicit --include-explanation detached CLI invoke exits BEFORE broker completes (no TTY!).
                    sub = _cli(["hq-ops-invoke", "--url", f"http://127.0.0.1:{p1}", "--token-file", str(root / "tok_hq.txt"), "--request-id", "req-e2e-1", "--job-id", "sched-42", "--owner", "worker-alpha", "--heartbeat-age-s", "15", "--progress-age-s", "420", "--include-explanation", "--no-wait"])
                    self.assertEqual(sub.returncode, 0, sub.stderr)
                    sub_json = json.loads(sub.stdout)
                    self.assertTrue(sub_json["accepted"] and not sub_json["completed"])
                    self.assertEqual((sub_json["role_id"], sub_json["pack_sha256"]), ("hq_ops", _M1_SHA))
                    wf_id = sub_json["workflow_id"]

                    # 2. Fresh separate CLI process retrieves completed m1 result; deterministic verdict overrides disagreeing model prose!
                    res_m1: dict[str, Any] = {}
                    for _ in range(40):
                        pol = _cli(["hq-ops-result", "--url", f"http://127.0.0.1:{p1}", "--token-file", str(root / "tok_hq.txt"), "--workflow-id", wf_id])
                        self.assertEqual(pol.returncode, 0, pol.stderr)
                        res_m1 = json.loads(pol.stdout)
                        if res_m1.get("completed"):
                            break
                        time.sleep(0.1)
                    self.assertTrue(res_m1.get("completed") and res_m1.get("ok"))
                    self.assertEqual((res_m1["role_id"], res_m1["memory_id"], res_m1["state_classification"], res_m1["next_owner"], res_m1["model_prose_agreed"], res_m1["pack_sha256"]), ("hq_ops", "m1", "stalled", "HQ", False, _M1_SHA))
                    self.assertEqual(len(broker_calls), 1)

                    # 3. Duplicate replay -> ZERO extra broker invocation; changed payload & other caller denied!
                    dup = _cli(["hq-ops-invoke", "--url", f"http://127.0.0.1:{p1}", "--token-file", str(root / "tok_hq.txt"), "--request-id", "req-e2e-1", "--job-id", "sched-42", "--owner", "worker-alpha", "--heartbeat-age-s", "15", "--progress-age-s", "420", "--include-explanation"])
                    self.assertEqual((dup.returncode, json.loads(dup.stdout)["duplicate"], len(broker_calls)), (0, True, 1))
                    bad = _cli(["hq-ops-invoke", "--url", f"http://127.0.0.1:{p1}", "--token-file", str(root / "tok_hq.txt"), "--request-id", "req-e2e-1", "--job-id", "sched-42", "--owner", "worker-alpha", "--heartbeat-age-s", "15", "--progress-age-s", "999", "--include-explanation"])
                    self.assertNotEqual(bad.returncode, 0)
                    oth = _cli(["hq-ops-result", "--url", f"http://127.0.0.1:{p1}", "--token-file", str(root / "tok_other.txt"), "--workflow-id", wf_id])
                    self.assertNotEqual(oth.returncode, 0)
                finally:
                    srv1.terminate()
                    srv1.communicate(timeout=10)

                # 4. Cold restart with verified m2 pack -> prior result retains m1 (HQ), new request uses m2 (Neon)!
                pack.write_text(json.dumps(_M2_PACK), encoding="utf-8")
                srv2, p2 = _start_server()
                try:
                    prev_after = _cli(["hq-ops-result", "--url", f"http://127.0.0.1:{p2}", "--token-file", str(root / "tok_hq.txt"), "--workflow-id", wf_id])
                    self.assertEqual(prev_after.returncode, 0, prev_after.stderr)
                    prev_json = json.loads(prev_after.stdout)
                    self.assertEqual((prev_json["memory_id"], prev_json["next_owner"], prev_json["pack_sha256"]), ("m1", "HQ", _M1_SHA))
                    r2 = _cli(["hq-ops-invoke", "--url", f"http://127.0.0.1:{p2}", "--token-file", str(root / "tok_hq.txt"), "--request-id", "req-e2e-2", "--job-id", "sched-42", "--owner", "worker-alpha", "--heartbeat-age-s", "15", "--progress-age-s", "420", "--include-explanation"])
                    self.assertEqual(r2.returncode, 0, r2.stderr)
                    r2_json = json.loads(r2.stdout)
                    self.assertEqual((r2_json["memory_id"], r2_json["state_classification"], r2_json["next_owner"], r2_json["pack_sha256"], r2_json["model_prose_agreed"], len(broker_calls)), ("m2", "stalled", "Neon", _M2_SHA, True, 2))
                    # 5. Invalid telemetry over no-TTY HTTP/MCP (rules-only default -> 0 extra broker calls); explicit null/zero stall_after_s refused; broker failure preserves ok=False + verified verdict!
                    st_bad_tel, b_bad_tel = _post_mcp(p2, "tok_hq", {"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "invoke_specialist_hq_ops", "arguments": {"request_id": "req-e2e-bad-tel", "job_id": "trial", "owner": "worker", "heartbeat_age_s": -5, "progress_age_s": 10}}})
                    self.assertEqual(st_bad_tel, 200)
                    tel_res = json.loads(b_bad_tel["result"]["content"][0]["text"])
                    self.assertEqual((tel_res["ok"], tel_res["state_classification"], tel_res["next_owner"], tel_res["explanation_status"], len(broker_calls)), (True, "unknown", "Neon", "skipped", 2))
                    for rid, bad_s in (("req-e2e-bad-stall-0", 0), ("req-e2e-bad-stall-null", None)):
                        st_bs, b_bs = _post_mcp(p2, "tok_hq", {"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "invoke_specialist_hq_ops", "arguments": {"request_id": rid, "job_id": "trial", "owner": "worker", "heartbeat_age_s": 0, "progress_age_s": 720, "stall_after_s": bad_s}}})
                        self.assertEqual((st_bs, b_bs["result"]["isError"], len(broker_calls)), (200, True, 2))
                    st_fail, b_fail = _post_mcp(p2, "tok_hq", {"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "invoke_specialist_hq_ops", "arguments": {"request_id": "req-e2e-broker-fail", "job_id": "fail-broker", "owner": "worker", "heartbeat_age_s": 15, "progress_age_s": 420, "include_explanation": True}}})
                    self.assertEqual(st_fail, 200)
                    fail_res = json.loads(b_fail["result"]["content"][0]["text"])
                    self.assertEqual((fail_res["ok"], fail_res["state"], fail_res["explanation_ok"], fail_res["explanation_error"], fail_res["verdict_ok"], fail_res["state_classification"], fail_res["next_owner"], len(broker_calls)), (False, "failed", False, "unavailable", True, "stalled", "Neon", 3))
                finally:
                    srv2.terminate()
                    srv2.communicate(timeout=10)
        finally:
            broker.shutdown()
            broker.server_close()
