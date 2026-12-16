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
    SPECIALIST_SCOPE,
    BundleGallery,
    ContractInspector,
    SpecialistControlBridge,
)
from sov_control.jobs import JobManager
from sov_control.mcp_server import make_control_server
from sov_control.state_machine import ControlPlane

_M1_PACK = {
    "role_id": "hq_aule",
    "skill_version": "ops_triage.v1",
    "instructions": "Triage synthetic worker job snapshot read-only: heartbeat<=60 and progress>stall_after => stalled; missing/stale heartbeat or missing progress => unknown; else progressing.",
    "memory_id": "hq_aule_scheduler_routing",
    "memory_revision": "m1",
    "scheduler_owner": "HQ",
    "evidence_refs": [{"ref_id": "mem-m1", "path": "memory/m1.json", "revision": "m1", "content": "{\"scheduler_owner\":\"HQ\"}\n"}],
}
_M2_PACK = {
    **_M1_PACK,
    "memory_revision": "m2",
    "scheduler_owner": "Neon",
    "evidence_refs": [{"ref_id": "mem-m2", "path": "memory/m2.json", "revision": "m2", "content": "{\"scheduler_owner\":\"Neon\"}\n"}],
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

    def invoke(self, *, caller: str, request_id: str, triage_input: dict[str, Any], pack_path: Path, wait: bool = True) -> dict[str, Any]:
        pack = json.loads(pack_path.read_text(encoding="utf-8"))
        sig = json.dumps({"in": triage_input, "rev": pack["memory_revision"]}, sort_keys=True)
        key = (caller, request_id)
        if key in self._by_key:
            if self._by_key[key]["_sig"] != sig:
                raise RuntimeError("idempotency_conflict")
            return {**self._by_key[key]["rec"], "duplicate": True}
        self.calls.append({"caller": caller, "request_id": request_id, "triage_input": triage_input, "wait": wait})
        wf_id = f"specialist:{caller}:hq_aule:{request_id}"
        rec = {"ok": True, "completed": True, "caller": caller, "role_id": "hq_aule", "skill_version": "ops_triage.v1", "memory_revision": pack["memory_revision"], "scheduler_owner": pack["scheduler_owner"], "workflow_id": wf_id, "no_autonomous_actions": True}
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
                "tok_hq": {"principal": "hq_caller", "scope": HQ_AULE_SCOPE},
                "tok_other": {"principal": "other_caller", "scope": HQ_AULE_SCOPE},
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
                self.assertEqual((st_tools, {t["name"] for t in tools_b["result"]["tools"]}), (200, {"invoke_specialist_hq_aule", "get_specialist_result"}))
                for tok, tool in (("tok_cockpit", "invoke_specialist_hq_aule"), ("tok_code", "invoke_specialist_hq_aule"), ("tok_hq", "invoke_specialist_code_auditor"), ("tok_hq", "list_programs")):
                    st_f, _ = _post_mcp(port, tok, {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": tool, "arguments": {}}})
                    self.assertEqual(st_f, 403)
                # Caller override attempt rejected fail-closed.
                st_ov, body_ov = _post_mcp(port, "tok_hq", {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "invoke_specialist_hq_aule", "arguments": {"request_id": "r-ov", "job_id": "j1", "owner": "scheduler", "memory_revision": "m99", "scheduler_owner": "attacker"}}})
                self.assertEqual((st_ov, body_ov["result"]["isError"]), (200, True))
                self.assertIn("unexpected_arguments", body_ov["result"]["content"][0]["text"])
                # Valid call -> succeeds, other caller denied.
                st_ok, body_ok = _post_mcp(port, "tok_hq", {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "invoke_specialist_hq_aule", "arguments": {"request_id": "r-1", "job_id": "j1", "owner": "scheduler", "heartbeat_age_s": 10, "progress_age_s": 400}}})
                self.assertEqual(st_ok, 200)
                res = json.loads(body_ok["result"]["content"][0]["text"])
                self.assertEqual((res["memory_revision"], res["scheduler_owner"]), ("m1", "HQ"))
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
                owner = "Neon" if "scheduler_owner=Neon" in prompt else "HQ"
                rev = "m2" if "memory_revision=m2" in prompt else "m1"
                ans = json.dumps({"status": "stalled", "next_action_owner": owner, "skill_version": "ops_triage.v1", "memory_id": "hq_aule_scheduler_routing", "memory_revision": rev, "evidence_refs": [f"mem-{rev}"], "no_autonomous_actions": True})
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
                tokens_p.write_text(json.dumps({"tok_hq": {"principal": "hq_caller", "scope": HQ_AULE_SCOPE}, "tok_other": {"principal": "other_caller", "scope": HQ_AULE_SCOPE}}), encoding="utf-8")
                for fname, val in (("tok_hq.txt", "tok_hq"), ("tok_other.txt", "tok_other"), ("tok_agent.txt", "tok_agent"), ("tok_agile.txt", "tok_agile"), ("dsn.txt", f"sqlite:///{root / 'dbos.sqlite'}")):
                    (root / fname).write_text(val + "\n", encoding="utf-8")
                env = {**os.environ, "PYTHONPATH": os.pathsep.join([str(Path(__file__).resolve().parent.parent), *(os.environ.get("PYTHONPATH", "").split(os.pathsep) if os.environ.get("PYTHONPATH") else [])])}

                def _start_server() -> tuple[subprocess.Popen[str], int]:
                    cp, gp = _free_port(), _free_port()
                    proc = subprocess.Popen(
                        [sys.executable, "-m", "sov_control", "serve", "--host", "127.0.0.1", "--port", str(cp), "--gallery-host", "127.0.0.1", "--gallery-port", str(gp), "--state-dir", str(root / "st"), "--oracles-dir", str(root / "o"), "--evidence-dir", str(root / "e"), "--bundles-dir", str(root / "b"), "--tokens-file", str(tokens_p), "--agile-token-file", str(root / "tok_agile.txt"), "--agile-human-token-file", str(root / "tok_agile.txt"), "--agent-url", f"http://127.0.0.1:{broker.server_address[1]}", "--agent-token-file", str(root / "tok_agent.txt"), "--specialist-agent-token-file", str(root / "tok_agent.txt"), "--hq-aule-pack-file", str(pack), "--dbos-dsn-file", str(root / "dsn.txt"), "--dbos-schema", "wf_hq_aule_test"],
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
                    # 1. Detached CLI invoke exits BEFORE broker completes (no TTY!).
                    sub = _cli(["hq-aule-invoke", "--url", f"http://127.0.0.1:{p1}", "--token-file", str(root / "tok_hq.txt"), "--request-id", "req-e2e-1", "--job-id", "sched-42", "--owner", "scheduler", "--heartbeat-age-s", "15", "--progress-age-s", "420", "--no-wait"])
                    self.assertEqual(sub.returncode, 0, sub.stderr)
                    sub_json = json.loads(sub.stdout)
                    self.assertTrue(sub_json["accepted"] and not sub_json["completed"])
                    wf_id = sub_json["workflow_id"]

                    # 2. Fresh separate CLI process polls & retrieves completed m1 result.
                    res_m1: dict[str, Any] = {}
                    for _ in range(40):
                        pol = _cli(["hq-aule-result", "--url", f"http://127.0.0.1:{p1}", "--token-file", str(root / "tok_hq.txt"), "--workflow-id", wf_id])
                        self.assertEqual(pol.returncode, 0, pol.stderr)
                        res_m1 = json.loads(pol.stdout)
                        if res_m1.get("completed"):
                            break
                        time.sleep(0.1)
                    self.assertTrue(res_m1.get("completed") and res_m1.get("ok"))
                    self.assertEqual((res_m1["memory_revision"], res_m1["scheduler_owner"], res_m1["no_autonomous_actions"]), ("m1", "HQ", True))
                    self.assertEqual(len(broker_calls), 1)

                    # 3. Duplicate replay -> ZERO extra broker invocation; changed payload & other caller denied!
                    dup = _cli(["hq-aule-invoke", "--url", f"http://127.0.0.1:{p1}", "--token-file", str(root / "tok_hq.txt"), "--request-id", "req-e2e-1", "--job-id", "sched-42", "--owner", "scheduler", "--heartbeat-age-s", "15", "--progress-age-s", "420"])
                    self.assertEqual((dup.returncode, json.loads(dup.stdout)["duplicate"], len(broker_calls)), (0, True, 1))
                    bad = _cli(["hq-aule-invoke", "--url", f"http://127.0.0.1:{p1}", "--token-file", str(root / "tok_hq.txt"), "--request-id", "req-e2e-1", "--job-id", "sched-42", "--owner", "scheduler", "--heartbeat-age-s", "15", "--progress-age-s", "999"])
                    self.assertNotEqual(bad.returncode, 0)
                    oth = _cli(["hq-aule-result", "--url", f"http://127.0.0.1:{p1}", "--token-file", str(root / "tok_other.txt"), "--workflow-id", wf_id])
                    self.assertNotEqual(oth.returncode, 0)
                finally:
                    srv1.terminate()
                    srv1.communicate(timeout=10)

                # 4. Restart server with approved m2 pack -> prior result retains m1, new request uses m2!
                pack.write_text(json.dumps(_M2_PACK), encoding="utf-8")
                srv2, p2 = _start_server()
                try:
                    prev_after = _cli(["hq-aule-result", "--url", f"http://127.0.0.1:{p2}", "--token-file", str(root / "tok_hq.txt"), "--workflow-id", wf_id])
                    self.assertEqual(prev_after.returncode, 0, prev_after.stderr)
                    prev_json = json.loads(prev_after.stdout)
                    self.assertEqual((prev_json["memory_revision"], prev_json["scheduler_owner"]), ("m1", "HQ"))
                    r2 = _cli(["hq-aule-invoke", "--url", f"http://127.0.0.1:{p2}", "--token-file", str(root / "tok_hq.txt"), "--request-id", "req-e2e-2", "--job-id", "sched-42", "--owner", "scheduler", "--heartbeat-age-s", "15", "--progress-age-s", "420"])
                    self.assertEqual(r2.returncode, 0, r2.stderr)
                    r2_json = json.loads(r2.stdout)
                    self.assertEqual((r2_json["memory_revision"], r2_json["scheduler_owner"], len(broker_calls)), ("m2", "Neon", 2))
                finally:
                    srv2.terminate()
                    srv2.communicate(timeout=10)
        finally:
            broker.shutdown()
            broker.server_close()
