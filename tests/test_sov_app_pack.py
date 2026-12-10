"""Tests for SovWorks SOV App v1.2 pack (packs/sovworks-ops) and stdio MCP bridge."""
from __future__ import annotations

import io
import json
import os
import re
import tempfile
import threading
import tomllib
import types
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any
from unittest import mock

from sov_control.mcp_server import AGENT_TOOLS, PRIVILEGED_TOOLS, _allowed_tools_for
from sov_control.models import RailViolation
from sov_control.sov_app_mcp import (
    _TOOL_MAP,
    ControlHttpTransport,
    handle_rpc_line,
    load_token_file,
    serve_stdio,
    validate_loopback_url,
    validate_tool_args,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
PACK_DIR = REPO_ROOT / "packs" / "sovworks-ops"


class TestSovAppPackAndBridge(unittest.TestCase):
    def test_three_way_tool_consistency_and_privileged_exclusion(self) -> None:
        manifest = tomllib.loads((REPO_ROOT / "sov-app.toml").read_text(encoding="utf-8"))
        self.assertEqual(manifest["app"]["id"], "sov-control")
        self.assertEqual(manifest["scope"]["prefix"], "program:")

        tools_text = (PACK_DIR / "tools.yaml").read_text(encoding="utf-8")
        policy_text = (PACK_DIR / "policy.yaml").read_text(encoding="utf-8")
        yaml_tools = set(re.findall(r'^\s*-\s*name:\s*"(sovworks\.[a-z_]+)"', tools_text, re.M))
        policy_tools = set(re.findall(r"^\s*(sovworks\.[a-z_]+):", policy_text, re.M))
        self.assertEqual(set(_TOOL_MAP), yaml_tools)
        self.assertEqual(set(_TOOL_MAP), policy_tools)
        self.assertIn("default_action: deny", policy_text)
        self.assertIn('"-I"', tools_text)
        self.assertNotIn("PYTHONPATH", tools_text)

        for priv in PRIVILEGED_TOOLS:
            self.assertNotIn(priv, tools_text)
            self.assertNotIn(priv, policy_text)
            self.assertNotIn(priv, _TOOL_MAP.values())

        # Assert PRIVILEGED_TOOLS explicitly contains all 3 human-only ops (non-vacuous check).
        self.assertTrue({"confirm_approval", "resume_paused_sprint", "sync_program_state"} <= PRIVILEGED_TOOLS)
        # Upstream dedicated 'agent' scope MUST refuse all privileged ops even when allow_cockpit_confirm=True!
        ctrl_strict = types.SimpleNamespace(allow_cockpit_confirm=False)
        ctrl_cockpit_on = types.SimpleNamespace(allow_cockpit_confirm=True)
        for allowed in (
            _allowed_tools_for("cockpit", ctrl_strict),  # type: ignore[arg-type]
            _allowed_tools_for("sov_app_agent", ctrl_strict),  # type: ignore[arg-type]
            _allowed_tools_for("sov_app_agent", ctrl_cockpit_on),  # type: ignore[arg-type]
        ):
            for priv in PRIVILEGED_TOOLS:
                self.assertNotIn(priv, allowed)
        self.assertEqual(set(_TOOL_MAP.values()), set(AGENT_TOOLS))

    def test_loopback_url_proxy_bypass_and_token_file_hardening(self) -> None:
        self.assertEqual(validate_loopback_url("http://127.0.0.1:18785/"), "http://127.0.0.1:18785")
        self.assertEqual(validate_loopback_url("http://[::1]:18785/mcp"), "http://[::1]:18785")
        for bad in (
            "http://localhost:18785",
            "http://192.168.0.125:18785",
            "https://127.0.0.1:18785",
            "http://user:pass@127.0.0.1:18785",
            "http://127.0.0.1:18785?x=1",
            "http://127.0.0.1:18785/admin",
        ):
            with self.assertRaises(ValueError, msg=bad):
                validate_loopback_url(bad)

        # Verify real HTTP call bypasses http_proxy and reaches loopback directly.
        class _MiniHandler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(length)
                body = json.dumps(
                    {"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": json.dumps({"ok": True, "programs": []})}], "isError": False}}
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: object) -> None:
                _ = (format, args)

        srv = HTTPServer(("127.0.0.1", 0), _MiniHandler)
        t = threading.Thread(target=srv.handle_request, daemon=True)
        t.start()
        try:
            with mock.patch.dict(os.environ, {"http_proxy": "http://192.0.2.1:3128", "HTTP_PROXY": "http://192.0.2.1:3128"}):
                tr = ControlHttpTransport(f"http://127.0.0.1:{srv.server_port}", "A" * 32, timeout_s=3.0)
                out, is_err = tr("list_programs", {})
                self.assertTrue(out["ok"])
                self.assertFalse(is_err)
        finally:
            srv.server_close()
            t.join(timeout=2)

        with tempfile.TemporaryDirectory() as td:
            real = Path(td) / "tok"
            real.write_text("A" * 32 + "\n", encoding="utf-8")
            os.chmod(real, 0o600)
            self.assertEqual(load_token_file(str(real)), "A" * 32)

            # Group-readable token file rejected.
            os.chmod(real, 0o640)
            with self.assertRaises(ValueError):
                load_token_file(str(real))
            os.chmod(real, 0o600)

            # Multi-line / invalid charset token rejected (prevents header-injection file read).
            bad_tok = Path(td) / "bad"
            bad_tok.write_text("line1_aaaaaaaaaaaaaaaa\nline2_secret\n", encoding="utf-8")
            os.chmod(bad_tok, 0o600)
            with self.assertRaises(ValueError):
                load_token_file(str(bad_tok))

            # Symlink rejected via O_NOFOLLOW.
            link = Path(td) / "sym_tok"
            link.symlink_to(real)
            with self.assertRaises(ValueError):
                load_token_file(str(link))

    def test_strict_type_and_path_validation(self) -> None:
        self.assertEqual(validate_tool_args("sovworks.get_program_state", {"program": "CODEX"}), {"program": "CODEX"})
        self.assertEqual(
            validate_tool_args("sovworks.build_after_action", {"program": "CODEX", "evidence_json_path": "codex_s5.json"}),
            {"program": "CODEX", "evidence_json_path": "codex_s5.json"},
        )
        with self.assertRaises(KeyError):
            validate_tool_args("sovworks.confirm_approval", {"approval_id": "x"})
        # Reject non-string coercion on scope-bearing args.
        for bad_args in (
            {"program": 123},
            {"program": None},
            {"program": ["CODEX"]},
            {"program": "CODEX", "evil": 1},
        ):
            with self.assertRaises(ValueError):
                validate_tool_args("sovworks.get_program_state", bad_args)
        with self.assertRaises(RailViolation):
            validate_tool_args("sovworks.get_program_state", {"program": "bad lowercase"})
        # Reject absolute, tilde, nested, traversal, and NUL evidence paths.
        for bad_path in ("/etc/passwd", "/etc/sovworks/control_token_cockpit", "~/a.json", "sub/a.json", "../a.json", "a.json\x00"):
            with self.assertRaises(ValueError, msg=bad_path):
                validate_tool_args("sovworks.build_after_action", {"program": "CODEX", "evidence_json_path": bad_path})
        # Reject finalize=True (strictly human-only) and control/newline chars in summary.
        with self.assertRaises(ValueError):
            validate_tool_args("sovworks.build_after_action", {"program": "CODEX", "finalize": True})
        with self.assertRaises(ValueError):
            validate_tool_args("sovworks.request_pillar_approval", {"program": "CODEX", "summary": "ok\nevil"})

    def test_mcp_conformance_errors_and_resilience(self) -> None:
        calls: list[tuple[str, dict[str, Any]]] = []

        def fake_transport(remote_tool: str, arguments: dict[str, Any]) -> tuple[dict[str, Any], bool]:
            calls.append((remote_tool, arguments))
            if remote_tool == "get_job":
                return {"ok": False, "error": "job_not_found"}, True
            return {"ok": True, "remote_tool": remote_tool, "args": arguments}, False

        # Notifications and client responses (id without method) emit nothing.
        self.assertIsNone(handle_rpc_line(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}), fake_transport))
        self.assertIsNone(handle_rpc_line(json.dumps({"jsonrpc": "2.0", "id": 9, "result": {}}), fake_transport))
        # Non-object JSON and RecursionError do not crash server.
        arr_resp = json.loads(handle_rpc_line("[]", fake_transport) or "{}")
        self.assertEqual(arr_resp["error"]["code"], -32600)
        with mock.patch("sov_control.sov_app_mcp.json.loads", side_effect=RecursionError("deep")):
            raw_rec = handle_rpc_line("{}", fake_transport) or "{}"
        self.assertEqual(json.loads(raw_rec)["error"]["code"], -32700)

        inp = io.StringIO(
            "\n".join(
                [
                    json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}}),
                    json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
                    json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
                    json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "sovworks.get_program_state", "arguments": {"program": "CODEX"}}}),
                    json.dumps({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "sovworks.get_job", "arguments": {"job_id": "job_missing"}}}),
                    json.dumps({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "sovworks.confirm_approval", "arguments": {}}}),
                ]
            )
            + "\n"
        )
        out = io.StringIO()
        serve_stdio(fake_transport, stdin=inp, stdout=out)
        lines = [json.loads(ln) for ln in out.getvalue().splitlines() if ln.strip()]
        self.assertEqual(len(lines), 5)
        self.assertEqual(lines[0]["result"]["protocolVersion"], "2025-06-18")
        self.assertIn("inputSchema", lines[1]["result"]["tools"][0])
        self.assertEqual(lines[2]["result"]["structuredContent"]["remote_tool"], "get_program_state")
        self.assertFalse(lines[2]["result"]["isError"])
        self.assertTrue(lines[3]["result"]["isError"])
        self.assertEqual(lines[4]["error"]["code"], -32602)
        # Oversized line is drained cleanly so subsequent valid request still succeeds.
        huge_plus_ok = io.StringIO(
            '{"a":"' + ("x" * (260 * 1024)) + '"}\n'
            + json.dumps({"jsonrpc": "2.0", "id": 77, "method": "ping"}) + "\n"
        )
        huge_out = io.StringIO()
        serve_stdio(fake_transport, stdin=huge_plus_ok, stdout=huge_out)
        huge_lines = [json.loads(ln) for ln in huge_out.getvalue().splitlines() if ln.strip()]
        self.assertEqual(len(huge_lines), 2)
        self.assertEqual(huge_lines[0]["error"]["code"], -32600)
        self.assertEqual(huge_lines[1]["id"], 77)
        self.assertEqual(len(calls), 2)


if __name__ == "__main__":
    unittest.main()
