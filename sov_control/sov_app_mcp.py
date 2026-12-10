"""SOV App v1.2 stdio MCP bridge for SovWorks Control Plane (packs/sovworks-ops).

Strictly loopback-bound HTTP client (proxies disabled, no redirects) to sov-control (:18785)
exposing deterministic read-only factory tools and Tier-2 confirmation-gated control actions.
Uses least-privilege cockpit token (sov-control enforces exclusion of confirm_approval,
sync_program_state, and resume_paused_sprint in default mode).
"""
from __future__ import annotations

import json
import os
import re
import stat
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from typing import Any, TextIO

from .models import (
    ALLOWED_BLUEPRINT_FAMILIES,
    APPROVAL_PILLARS,
    MAX_BLUEPRINT_FEEDBACK_CHARS,
    RailViolation,
    validate_blueprint_family,
    validate_blueprint_feedback,
    validate_blueprint_model,
    validate_identifier,
    validate_program_code,
)

DEFAULT_CONTROL_URL = "http://127.0.0.1:18785"
DEFAULT_AGENT_TOKEN_FILE = "/etc/sovworks/control_token_agent"
DEFAULT_TOKEN_FILE = "/etc/sovworks/control_token_cockpit"
_LOOPBACK_IPS = frozenset({"127.0.0.1", "::1"})
_MAX_RESP_BYTES = 2 * 1024 * 1024
_MAX_LINE_BYTES = 256 * 1024
_TOKEN_RE = re.compile(r"^[A-Za-z0-9._~+/=-]{16,512}$")
_EVIDENCE_BASENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,119}\.json$")
_CTRL_OR_BIDI_RE = re.compile(r"[\x00-\x1f\x7f\u0085\u061c\u200b-\u200f\u2028-\u202e\u2066-\u2069\ufeff]")
_SUPPORTED_PROTOCOLS = ("2025-06-18", "2025-03-26", "2024-11-05")

_TOOL_MAP: dict[str, str] = {
    "sovworks.list_programs": "list_programs",
    "sovworks.get_program_state": "get_program_state",
    "sovworks.get_sprint_status": "get_sprint_status",
    "sovworks.get_job": "get_job",
    "sovworks.request_pillar_approval": "request_pillar_approval",
    "sovworks.request_sprint_approval": "request_sprint_approval",
    "sovworks.build_after_action": "build_after_action",
    "sovworks.run_blueprint": "run_blueprint",
}

_TOOL_SCHEMAS: dict[str, dict[str, Any]] = {
    "sovworks.list_programs": {"type": "object", "additionalProperties": False, "properties": {}},
    "sovworks.get_program_state": {
        "type": "object",
        "additionalProperties": False,
        "required": ["program"],
        "properties": {"program": {"type": "string", "pattern": "^[A-Z0-9][A-Z0-9_-]{1,23}$"}},
    },
    "sovworks.get_sprint_status": {
        "type": "object",
        "additionalProperties": False,
        "required": ["program"],
        "properties": {"program": {"type": "string", "pattern": "^[A-Z0-9][A-Z0-9_-]{1,23}$"}},
    },
    "sovworks.get_job": {
        "type": "object",
        "additionalProperties": False,
        "required": ["job_id"],
        "properties": {"job_id": {"type": "string", "maxLength": 80}},
    },
    "sovworks.request_pillar_approval": {
        "type": "object",
        "additionalProperties": False,
        "required": ["program"],
        "properties": {
            "program": {"type": "string", "pattern": "^[A-Z0-9][A-Z0-9_-]{1,23}$"},
            "pillars": {
                "type": "array",
                "items": {"type": "string", "enum": list(APPROVAL_PILLARS)},
                "minItems": 1,
                "uniqueItems": True,
            },
            "summary": {"type": "string", "maxLength": 300},
        },
    },
    "sovworks.request_sprint_approval": {
        "type": "object",
        "additionalProperties": False,
        "required": ["program", "sprint_id"],
        "properties": {
            "program": {"type": "string", "pattern": "^[A-Z0-9][A-Z0-9_-]{1,23}$"},
            "sprint_id": {"type": "string", "maxLength": 80},
            "summary": {"type": "string", "maxLength": 300},
        },
    },
    "sovworks.build_after_action": {
        "type": "object",
        "additionalProperties": False,
        "required": ["program"],
        "properties": {
            "program": {"type": "string", "pattern": "^[A-Z0-9][A-Z0-9_-]{1,23}$"},
            "evidence_json_path": {"type": "string", "pattern": _EVIDENCE_BASENAME_RE.pattern},
            "finalize": {"type": "boolean"},
        },
    },
    "sovworks.run_blueprint": {
        "type": "object",
        "additionalProperties": False,
        "required": ["program"],
        "properties": {
            "program": {"type": "string", "pattern": "^[A-Z0-9][A-Z0-9_-]{1,23}$"},
            "human_feedback": {"type": "string", "maxLength": MAX_BLUEPRINT_FEEDBACK_CHARS},
            "select_family": {"type": "string", "enum": sorted(ALLOWED_BLUEPRINT_FAMILIES)},
            "select_model": {"type": "string", "maxLength": 64},
        },
    },
}

TransportFn = Callable[[str, dict[str, Any]], tuple[dict[str, Any], bool]]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        del msg, newurl
        raise urllib.error.HTTPError(req.full_url, code, "redirect_blocked", headers, fp)


def validate_loopback_url(raw_url: str) -> str:
    """Enforce loopback-IP-only http:// URL with no userinfo, query, or fragment."""
    parsed = urllib.parse.urlsplit(raw_url.strip())
    host = parsed.hostname or ""
    if parsed.scheme != "http" or host not in _LOOPBACK_IPS:
        raise ValueError("SOV_CONTROL_URL must use http://127.0.0.1 or http://[::1]")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("SOV_CONTROL_URL must not contain credentials, query, or fragment")
    if parsed.path.rstrip("/") not in ("", "/mcp"):
        raise ValueError("SOV_CONTROL_URL path must be empty or /mcp")
    port = parsed.port or 18785
    netloc = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    return f"http://{netloc}"


def load_token_file(path_str: str) -> str:
    """Open token file with O_NOFOLLOW|O_NONBLOCK + fstat owner/mode checks and strict charset validation."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path_str, flags)
    except OSError:
        raise ValueError("SOV_CONTROL_TOKEN_FILE cannot be opened safely") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("SOV_CONTROL_TOKEN_FILE must be a regular file")
        if st.st_uid != os.geteuid() or (st.st_mode & 0o077) != 0:
            raise ValueError("SOV_CONTROL_TOKEN_FILE must be owner-only (0400/0600)")
        raw = os.read(fd, 1024)
    finally:
        os.close(fd)
    tok = raw.decode("ascii", errors="strict").strip()
    if not _TOKEN_RE.fullmatch(tok):
        raise ValueError("SOV_CONTROL_TOKEN_FILE contains an invalid token")
    return tok


def _require_str(args: dict[str, Any], key: str) -> str:
    val = args.get(key)
    if not isinstance(val, str):
        raise ValueError(f"{key} must be a string")
    return val


def _validate_summary(raw: Any) -> str:
    if not isinstance(raw, str) or len(raw) > 300 or _CTRL_OR_BIDI_RE.search(raw):
        raise ValueError("summary must be a single-line string <= 300 chars without control chars")
    return raw


def _validate_pillars(raw: Any) -> list[str]:
    if not isinstance(raw, list) or not raw:
        raise ValueError("pillars must be a non-empty list")
    out: list[str] = []
    for item in raw:
        if not isinstance(item, str) or item not in APPROVAL_PILLARS or item in out:
            raise ValueError("Invalid or duplicate pillar")
        out.append(item)
    return out


def _validate_after_action_args(args: dict[str, Any], clean: dict[str, Any]) -> None:
    if "evidence_json_path" in args:
        val = _require_str(args, "evidence_json_path")
        if not _EVIDENCE_BASENAME_RE.fullmatch(val):
            raise ValueError("evidence_json_path must be a safe relative .json filename")
        clean["evidence_json_path"] = val
    if "finalize" in args:
        if not isinstance(args["finalize"], bool):
            raise ValueError("finalize must be a boolean")
        if args["finalize"]:
            raise ValueError("finalize=true is strictly human-only")
        clean["finalize"] = False


def _validate_pillar_approval_args(args: dict[str, Any], clean: dict[str, Any]) -> None:
    if "pillars" in args:
        clean["pillars"] = _validate_pillars(args["pillars"])
    if "summary" in args:
        clean["summary"] = _validate_summary(args["summary"])


def _validate_sprint_approval_args(args: dict[str, Any], clean: dict[str, Any]) -> None:
    sid = _require_str(args, "sprint_id")
    if validate_identifier(sid, "sprint_id") != sid:
        raise ValueError("sprint_id must be normalized")
    clean["sprint_id"] = sid
    if "summary" in args:
        clean["summary"] = _validate_summary(args["summary"])


def _validate_job_args(args: dict[str, Any], clean: dict[str, Any]) -> None:
    jid = _require_str(args, "job_id")
    if validate_identifier(jid, "job_id") != jid:
        raise ValueError("job_id must be normalized")
    clean["job_id"] = jid


def _validate_blueprint_args(args: dict[str, Any], clean: dict[str, Any]) -> None:
    if "human_feedback" in args:
        clean["human_feedback"] = validate_blueprint_feedback(_require_str(args, "human_feedback"))
    if "select_family" in args:
        clean["select_family"] = validate_blueprint_family(_require_str(args, "select_family"))
    if "select_model" in args:
        clean["select_model"] = validate_blueprint_model(_require_str(args, "select_model"))


_EXTRA_VALIDATORS: dict[str, Callable[[dict[str, Any], dict[str, Any]], None]] = {
    "sovworks.get_job": _validate_job_args,
    "sovworks.request_pillar_approval": _validate_pillar_approval_args,
    "sovworks.request_sprint_approval": _validate_sprint_approval_args,
    "sovworks.build_after_action": _validate_after_action_args,
    "sovworks.run_blueprint": _validate_blueprint_args,
}


def validate_tool_args(tool_name: str, args: dict[str, Any]) -> dict[str, Any]:
    """Validate tool name and strict non-coerced arguments before forwarding to sov-control."""
    if tool_name not in _TOOL_MAP:
        raise KeyError(tool_name)
    props = set(_TOOL_SCHEMAS[tool_name]["properties"])
    if set(args) - props:
        raise ValueError("Unexpected arguments")
    clean: dict[str, Any] = {}
    if "program" in props:
        raw_prog = _require_str(args, "program")
        if validate_program_code(raw_prog) != raw_prog:
            raise ValueError("program code must be canonical")
        clean["program"] = raw_prog
    if validator := _EXTRA_VALIDATORS.get(tool_name):
        validator(args, clean)
    return clean


class ControlHttpTransport:
    """Loopback-only HTTP MCP client for sov-control (:18785) with proxies and redirects disabled."""

    def __init__(self, base_url: str, token: str, *, timeout_s: float = 20.0) -> None:
        self.base_url = validate_loopback_url(base_url)
        if not _TOKEN_RE.fullmatch(token):
            raise ValueError("Invalid control bearer token")
        self._token = token
        self._timeout_s = timeout_s
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())

    def __call__(self, remote_tool: str, arguments: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": remote_tool, "arguments": arguments},
        }
        req = urllib.request.Request(
            f"{self.base_url}/mcp",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Authorization": f"Bearer {self._token}", "Content-Type": "application/json"},
            method="POST",
        )
        try:
            with self._opener.open(req, timeout=self._timeout_s) as resp:
                raw = resp.read(_MAX_RESP_BYTES + 1)
        except urllib.error.HTTPError as exc:
            exc.close()
            raise RuntimeError(f"sov-control HTTP {exc.code}") from None
        except OSError as exc:
            raise RuntimeError(f"sov-control connection failed: {type(exc).__name__}") from None
        if len(raw) > _MAX_RESP_BYTES:
            raise RuntimeError("sov-control response exceeded max bytes")
        envelope = json.loads(raw.decode("utf-8"))
        if not isinstance(envelope, dict) or envelope.get("id") != 1:
            raise RuntimeError("Invalid sov-control JSON-RPC response")
        if "error" in envelope:
            raise RuntimeError("sov-control RPC error")
        return _extract_tool_payload(envelope.get("result") or {})


def _extract_tool_payload(result: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    is_err = bool(result.get("isError", False))
    content = result.get("content")
    if isinstance(content, list) and content and isinstance(content[0], dict):
        text = content[0].get("text")
        if isinstance(text, str):
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                return parsed, is_err or (parsed.get("ok") is False)
    return dict(result), is_err


def _tool_result(payload: dict[str, Any], *, is_error: bool) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}],
        "structuredContent": payload,
        "isError": is_error,
    }


def _dispatch_call(req_id: Any, params: dict[str, Any], transport: TransportFn) -> str:
    tname = params.get("name")
    raw_args = params.get("arguments", {})
    if not isinstance(tname, str) or not isinstance(raw_args, dict):
        return json.dumps({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": "Invalid params"}})
    try:
        clean = validate_tool_args(tname, raw_args)
    except KeyError:
        return json.dumps({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": "Unknown tool"}})
    except (ValueError, RailViolation) as exc:
        return json.dumps({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": str(exc)}})
    try:
        out, is_err = transport(_TOOL_MAP[tname], clean)
    except Exception as exc:
        print(f"sovworks-ops transport error: {type(exc).__name__}", file=sys.stderr)
        return json.dumps({"jsonrpc": "2.0", "id": req_id, "result": _tool_result({"ok": False, "error": "upstream_unavailable"}, is_error=True)})
    return json.dumps({"jsonrpc": "2.0", "id": req_id, "result": _tool_result(out, is_error=is_err)})


def handle_rpc_line(raw_line: str, transport: TransportFn) -> str | None:
    """Process one JSON-RPC 2.0 stdio request line (notifications and responses return None)."""
    if len(raw_line.encode("utf-8", errors="replace")) > _MAX_LINE_BYTES:
        return json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Request too large"}})
    try:
        req = json.loads(raw_line)
    except (json.JSONDecodeError, RecursionError):
        return json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}})
    if not isinstance(req, dict):
        return json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}})
    if "id" not in req or "method" not in req:
        return None
    req_id = req["id"]
    method = str(req["method"])
    raw_params = req.get("params")
    params: dict[str, Any] = raw_params if isinstance(raw_params, dict) else {}
    if method == "initialize":
        req_ver = str(params.get("protocolVersion") or "")
        ver = req_ver if req_ver in _SUPPORTED_PROTOCOLS else _SUPPORTED_PROTOCOLS[0]
        res: dict[str, Any] = {
            "protocolVersion": ver,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "sovworks-ops-mcp", "version": "0.2.0"},
        }
        return json.dumps({"jsonrpc": "2.0", "id": req_id, "result": res})
    if method == "ping":
        return json.dumps({"jsonrpc": "2.0", "id": req_id, "result": {}})
    if method == "tools/list":
        tools = [
            {"name": n, "description": f"SovWorks tool {n}", "inputSchema": _TOOL_SCHEMAS[n]}
            for n in sorted(_TOOL_MAP)
        ]
        return json.dumps({"jsonrpc": "2.0", "id": req_id, "result": {"tools": tools}})
    if method == "tools/call":
        return _dispatch_call(req_id, params, transport)
    return json.dumps({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": "Method not found"}})


def _write_line(stdout: TextIO, payload: str) -> bool:
    try:
        stdout.write(payload + "\n")
        stdout.flush()
    except BrokenPipeError:
        return False
    return True


def _read_bounded_line(stdin: TextIO) -> tuple[str | None, str | None]:
    """Read one line; returns (line_or_None_on_eof, error_json_or_None)."""
    try:
        line = stdin.readline(_MAX_LINE_BYTES + 2)
    except UnicodeDecodeError:
        return "", json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Invalid UTF-8"}})
    if not line:
        return None, None
    if len(line) > _MAX_LINE_BYTES and not line.endswith("\n"):
        while chunk := stdin.readline(_MAX_LINE_BYTES):
            if chunk.endswith("\n"):
                break
        return "", json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Request too large"}})
    return line, None


def serve_stdio(transport: TransportFn, *, stdin: TextIO = sys.stdin, stdout: TextIO = sys.stdout) -> None:
    while True:
        line, err = _read_bounded_line(stdin)
        if err is not None:
            if not _write_line(stdout, err):
                return
            continue
        if line is None:
            return
        if not line.strip():
            continue
        reply = handle_rpc_line(line, transport)
        if reply is not None and not _write_line(stdout, reply):
            return


def _resolve_default_token_file() -> str:
    if explicit := os.environ.get("SOV_CONTROL_TOKEN_FILE"):
        return explicit
    return DEFAULT_AGENT_TOKEN_FILE if os.path.exists(DEFAULT_AGENT_TOKEN_FILE) else DEFAULT_TOKEN_FILE


def main() -> int:
    url = os.environ.get("SOV_CONTROL_URL") or DEFAULT_CONTROL_URL
    transport = ControlHttpTransport(url, load_token_file(_resolve_default_token_file()))
    serve_stdio(transport)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
