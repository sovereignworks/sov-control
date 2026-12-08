"""Dual-port SovWorks Control Plane HTTP/MCP server + read-only HTML5 Gallery + human confirmation UI."""
from __future__ import annotations

import hmac
import html
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from . import __version__
from .clients import BundleGallery
from .jobs import JobManager
from .models import AuthError, RailViolation
from .state_machine import ControlPlane

SUPPORTED_PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
DEFAULT_PROTOCOL_VERSION = "2025-03-26"
DEFAULT_COCKPIT_SKILL_PATH = Path("/opt/sovworks/sov-templates/current/skills/sovworks-cockpit/SKILL.md")

TOOL_CATALOG: list[dict[str, Any]] = [
    {"name": "list_programs", "description": "List all programs registered in sov-control with current phase and sprint.", "inputSchema": {"type": "object", "properties": {}}},
    {"name": "get_program_state", "description": "Get authoritative phase, allowed_next_actions, pending Living Oracle sign-offs, pending approvals, and clickable HTML5 bundle_urls.", "inputSchema": {"type": "object", "required": ["program"], "properties": {"program": {"type": "string"}}}},
    {"name": "register_program", "description": "Register a brand-new program in INIT -> VISION_NEGOTIATION.", "inputSchema": {"type": "object", "required": ["program", "repo_slug"], "properties": {"program": {"type": "string"}, "repo_slug": {"type": "string"}, "uat_url": {"type": "string"}, "uat_auth_file": {"type": "string"}, "loop_instance": {"type": "string"}}}},
    {"name": "sync_program_state", "description": "Onboard an existing in-flight program by verifying Vision, MVP, Sprint, Living Oracle contract, and HTML5 bundle.", "inputSchema": {"type": "object", "required": ["program", "repo_slug", "uat_url", "sprint_id", "oracle_contract_path", "pre_sprint_html"], "properties": {"program": {"type": "string"}, "repo_slug": {"type": "string"}, "uat_url": {"type": "string"}, "sprint_id": {"type": "string"}, "oracle_contract_path": {"type": "string"}, "pre_sprint_html": {"type": "string"}, "after_action_html": {"type": "string"}, "uat_auth_file": {"type": "string"}, "loop_instance": {"type": "string"}}}},
    {"name": "lock_vision", "description": "Transition VISION_NEGOTIATION -> CHUNGUS_READY after verifying Vision + MVP exist in sov-agile.", "inputSchema": {"type": "object", "required": ["program", "note"], "properties": {"program": {"type": "string"}, "note": {"type": "string"}}}},
    {"name": "run_chungus", "description": "Launch async Big Chungus pipeline (backlog -> breakdown -> audit) in CHUNGUS_READY (max 1 active job per program).", "inputSchema": {"type": "object", "required": ["program"], "properties": {"program": {"type": "string"}, "stages": {"type": "array", "items": {"type": "string"}}}}},
    {"name": "get_job", "description": "Inspect status and results of an async factory job (run_chungus or submit_sprint_review).", "inputSchema": {"type": "object", "required": ["job_id"], "properties": {"job_id": {"type": "string"}}}},
    {"name": "generate_pre_sprint_preview", "description": "Generate Living Oracle v1 + Pre-Sprint HTML5 Explainer (valid in PRE_SPRINT_REVIEW or BACKLOG_REEVAL_DONE).", "inputSchema": {"type": "object", "required": ["program", "sprint_id", "seed"], "properties": {"program": {"type": "string"}, "sprint_id": {"type": "string"}, "seed": {"type": "object"}}}},
    {"name": "request_sprint_approval", "description": "Validate all sprint-start rails and create a human-only confirmation request (returns confirm_url + approval_id).", "inputSchema": {"type": "object", "required": ["program", "sprint_id"], "properties": {"program": {"type": "string"}, "sprint_id": {"type": "string"}, "summary": {"type": "string"}}}},
    {"name": "get_sprint_status", "description": "Get live story status counts, pending Oracle sign-offs, and HTML5 URLs for the current sprint.", "inputSchema": {"type": "object", "required": ["program"], "properties": {"program": {"type": "string"}}}},
    {"name": "request_oracle_resolution", "description": "Create a human-only confirmation request to approve or reject a NEEDS SIGN-OFF Living Oracle amendment.", "inputSchema": {"type": "object", "required": ["program", "amendment_id", "proposed_decision", "rationale"], "properties": {"program": {"type": "string"}, "amendment_id": {"type": "string"}, "proposed_decision": {"type": "string", "enum": ["approve", "reject"]}, "rationale": {"type": "string"}}}},
    {"name": "build_after_action", "description": "Run live 0-token Living Oracle evaluate + render After-Action HTML5 Report URL (transitions to AFTER_ACTION_REVIEW when all stories verified or finalize=true).", "inputSchema": {"type": "object", "required": ["program"], "properties": {"program": {"type": "string"}, "evidence_json_path": {"type": "string"}, "finalize": {"type": "boolean"}}}},
    {"name": "submit_sprint_review", "description": "Launch async Stage 8 spec & backlog re-evaluation (blocked unless After-Action exists and 0 NEEDS SIGN-OFF Oracle amendments remain).", "inputSchema": {"type": "object", "required": ["program", "human_feedback"], "properties": {"program": {"type": "string"}, "human_feedback": {"type": "string"}, "reeval_specs": {"type": "boolean"}}}},
    {"name": "confirm_approval", "description": "HUMAN-ONLY: confirm or reject a pending sprint_start or oracle_resolution approval_id.", "inputSchema": {"type": "object", "required": ["approval_id", "decision", "reviewer", "note"], "properties": {"approval_id": {"type": "string"}, "decision": {"type": "string", "enum": ["approve", "reject"]}, "reviewer": {"type": "string"}, "note": {"type": "string"}}}},
]

COCKPIT_TOOLS = frozenset(t["name"] for t in TOOL_CATALOG if t["name"] != "confirm_approval")
HUMAN_TOOLS = frozenset(t["name"] for t in TOOL_CATALOG)


def _jrpc_err(ident: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": ident, "error": {"code": code, "message": message}}


def _tool_ok(payload: dict[str, Any] | list[Any], *, is_error: bool = False) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}], "isError": is_error}


def authenticate_bearer(auth_header: str | None, tokens: dict[str, dict[str, str]]) -> dict[str, str]:
    if not auth_header or not auth_header.startswith("Bearer "):
        raise AuthError("missing_bearer_token")
    presented = auth_header[7:].strip()
    if not presented:
        raise AuthError("empty_bearer_token")
    matched: dict[str, str] | None = None
    for tok, info in tokens.items():
        if hmac.compare_digest(presented, tok):
            matched = info
    if matched is None:
        raise AuthError("invalid_bearer_token")
    return matched


def dispatch_tool(
    control: ControlPlane,
    jobs: JobManager,
    *,
    scope: str,
    name: str,
    args: dict[str, Any],
) -> dict[str, Any]:
    allowed = HUMAN_TOOLS if scope == "human" else COCKPIT_TOOLS
    if name not in allowed:
        raise AuthError(f"tool_forbidden_for_scope:{name}:{scope}")
    if name == "list_programs":
        return {"ok": True, "programs": control.list_programs()}
    if name == "get_program_state":
        return control.get_program_state(str(args.get("program") or ""))
    if name == "register_program":
        return control.register_program(
            program=str(args.get("program") or ""), repo_slug=str(args.get("repo_slug") or ""),
            uat_url=str(args.get("uat_url") or ""), uat_auth_file=str(args.get("uat_auth_file") or ""),
            loop_instance=str(args.get("loop_instance") or ""),
        )
    if name == "sync_program_state":
        return control.sync_program_state(
            program=str(args.get("program") or ""), repo_slug=str(args.get("repo_slug") or ""),
            uat_url=str(args.get("uat_url") or ""), sprint_id=str(args.get("sprint_id") or ""),
            oracle_contract_path=str(args.get("oracle_contract_path") or ""),
            pre_sprint_html=str(args.get("pre_sprint_html") or ""),
            after_action_html=str(args.get("after_action_html") or ""),
            uat_auth_file=str(args.get("uat_auth_file") or ""),
            loop_instance=str(args.get("loop_instance") or ""),
        )
    if name == "lock_vision":
        return control.lock_vision(program=str(args.get("program") or ""), note=str(args.get("note") or ""))
    if name == "run_chungus":
        raw_st = args.get("stages")
        stages = [str(s) for s in raw_st] if isinstance(raw_st, list) else None
        return jobs.start_chungus(program=str(args.get("program") or ""), stages=stages)
    if name == "get_job":
        return jobs.get_job(str(args.get("job_id") or ""))
    if name == "generate_pre_sprint_preview":
        raw_seed = args.get("seed")
        seed: dict[str, Any] = raw_seed if isinstance(raw_seed, dict) else {}
        return control.generate_pre_sprint_preview(
            program=str(args.get("program") or ""), sprint_id=str(args.get("sprint_id") or ""), seed=seed,
        )
    if name == "request_sprint_approval":
        return control.request_sprint_approval(
            program=str(args.get("program") or ""), sprint_id=str(args.get("sprint_id") or ""),
            summary=str(args.get("summary") or ""),
        )
    if name == "get_sprint_status":
        return control.get_sprint_status(str(args.get("program") or ""))
    if name == "request_oracle_resolution":
        return control.request_oracle_resolution(
            program=str(args.get("program") or ""), amendment_id=str(args.get("amendment_id") or ""),
            proposed_decision=str(args.get("proposed_decision") or ""), rationale=str(args.get("rationale") or ""),
        )
    if name == "build_after_action":
        return control.build_after_action(
            program=str(args.get("program") or ""),
            evidence_json_path=str(args.get("evidence_json_path") or ""),
            finalize=bool(args.get("finalize", False)),
        )
    if name == "submit_sprint_review":
        return jobs.start_sprint_review(
            program=str(args.get("program") or ""),
            human_feedback=str(args.get("human_feedback") or ""),
            reeval_specs=bool(args.get("reeval_specs", True)),
        )
    if name == "confirm_approval":
        return control.confirm_approval(
            scope=scope,
            approval_id=str(args.get("approval_id") or ""),
            decision=str(args.get("decision") or ""),
            reviewer=str(args.get("reviewer") or ""),
            note=str(args.get("note") or ""),
        )
    raise RailViolation("unknown_tool", f"Unknown tool: {name}")


def handle_mcp_payload(
    control: ControlPlane,
    jobs: JobManager,
    payload: Any,
    *,
    scope: str,
    skill_path: Path = DEFAULT_COCKPIT_SKILL_PATH,
) -> tuple[int, dict[str, Any] | None]:
    if not isinstance(payload, dict) or payload.get("jsonrpc") != "2.0" or not isinstance(payload.get("method"), str):
        return 400, _jrpc_err(None, -32600, "Invalid Request")
    ident = payload.get("id")
    if "id" not in payload:
        return 202, None
    method = payload["method"]
    raw_params = payload.get("params")
    params: dict[str, Any] = raw_params if isinstance(raw_params, dict) else {}

    if method == "initialize":
        req_ver = params.get("protocolVersion")
        proto = req_ver if req_ver in SUPPORTED_PROTOCOL_VERSIONS else DEFAULT_PROTOCOL_VERSION
        return 200, {
            "jsonrpc": "2.0", "id": ident,
            "result": {
                "protocolVersion": proto,
                "capabilities": {"tools": {"listChanged": False}, "resources": {"listChanged": False, "subscribe": False}},
                "serverInfo": {"name": "sov-control", "version": __version__},
            },
        }
    if method == "ping":
        return 200, {"jsonrpc": "2.0", "id": ident, "result": {}}
    if method == "tools/list":
        allowed = HUMAN_TOOLS if scope == "human" else COCKPIT_TOOLS
        return 200, {"jsonrpc": "2.0", "id": ident, "result": {"tools": [t for t in TOOL_CATALOG if t["name"] in allowed]}}
    if method == "resources/list":
        return 200, {"jsonrpc": "2.0", "id": ident, "result": {"resources": [{"uri": "sovworks://skills/sovworks-cockpit.md", "name": "sovworks-cockpit", "mimeType": "text/markdown"}]}}
    if method == "resources/read":
        uri = str(params.get("uri") or "")
        if uri != "sovworks://skills/sovworks-cockpit.md":
            return 200, _jrpc_err(ident, -32602, "Unknown resource URI")
        text = skill_path.read_text(encoding="utf-8") if skill_path.is_file() else "# SovWorks Cockpit\n"
        return 200, {"jsonrpc": "2.0", "id": ident, "result": {"contents": [{"uri": uri, "mimeType": "text/markdown", "text": text}]}}
    if method == "tools/call":
        tname = str(params.get("name") or "")
        raw_targs = params.get("arguments")
        targs: dict[str, Any] = raw_targs if isinstance(raw_targs, dict) else {}
        try:
            res = dispatch_tool(control, jobs, scope=scope, name=tname, args=targs)
            return 200, {"jsonrpc": "2.0", "id": ident, "result": _tool_ok(res)}
        except AuthError as exc:
            return 403, _jrpc_err(ident, -32001, str(exc))
        except RailViolation as exc:
            return 200, {"jsonrpc": "2.0", "id": ident, "result": _tool_ok(exc.to_dict(), is_error=True)}
    return 200, _jrpc_err(ident, -32601, f"Method not found: {method}")


def make_control_server(
    host: str,
    port: int,
    *,
    control: ControlPlane,
    jobs: JobManager,
    tokens: dict[str, dict[str, str]],
) -> ThreadingHTTPServer:
    class ControlHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            del format, args
            return

        def _send_json(self, status: int, body: dict[str, Any] | None) -> None:
            raw = b"" if body is None else json.dumps(body, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            if raw:
                self.wfile.write(raw)

        def do_GET(self) -> None:
            if self.path == "/healthz":
                self._send_json(200, {"ok": True, "service": "sov-control", "version": __version__})
                return
            self._send_json(404, {"ok": False, "error": "not_found"})

        def do_POST(self) -> None:
            try:
                principal = authenticate_bearer(self.headers.get("Authorization"), tokens)
            except AuthError as exc:
                self._send_json(401, {"ok": False, "error": str(exc)})
                return
            length = int(self.headers.get("Content-Length", "0") or 0)
            if length > 2 * 1024 * 1024:
                self._send_json(413, {"ok": False, "error": "payload_too_large"})
                return
            try:
                body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
            except ValueError:
                self._send_json(400, {"ok": False, "error": "invalid_json"})
                return
            if self.path == "/mcp":
                st, resp = handle_mcp_payload(control, jobs, body, scope=principal["scope"])
                self._send_json(st, resp)
                return
            if self.path == "/v1/confirm":
                try:
                    res = control.confirm_approval(
                        scope=principal["scope"],
                        approval_id=str(body.get("approval_id") or ""),
                        decision=str(body.get("decision") or ""),
                        reviewer=str(body.get("reviewer") or principal.get("principal") or "human"),
                        note=str(body.get("note") or ""),
                    )
                    self._send_json(200, res)
                except AuthError as exc:
                    self._send_json(403, {"ok": False, "error": str(exc)})
                except RailViolation as exc:
                    self._send_json(409, exc.to_dict())
                return
            self._send_json(404, {"ok": False, "error": "not_found"})

    return ThreadingHTTPServer((host, port), ControlHandler)


def _render_gallery_index(control: ControlPlane, gallery: BundleGallery) -> str:
    progs = [control.get_program_state(p["program"]) for p in control.list_programs()]
    prog_cards = []
    for st in progs:
        links = []
        if st["bundle_urls"].get("pre_sprint"):
            links.append(f'<a class="btn" href="{html.escape(st["bundle_urls"]["pre_sprint"])}">Pre-Sprint Explainer</a>')
        if st["bundle_urls"].get("after_action"):
            links.append(f'<a class="btn" href="{html.escape(st["bundle_urls"]["after_action"])}">After-Action Report</a>')
        for ap in st.get("pending_approvals") or []:
            links.append(f'<a class="btn warn" href="{html.escape(ap["confirm_url"])}">Pending Confirmation: {html.escape(ap["kind"])}</a>')
        prog_cards.append(
            f'<div class="card"><h3>{html.escape(st["program"])} <span class="pill">{html.escape(st["phase"])}</span></h3>'
            f'<p class="muted">Repo: {html.escape(str(st.get("repo_slug") or "-"))} · Sprint: {html.escape(str(st.get("current_sprint_id") or "-"))}</p>'
            f'<div class="row">{"".join(links) or "<span class=muted>No HTML5 bundles yet</span>"}</div></div>'
        )
    bundle_rows = "".join(
        f'<tr><td><a href="{html.escape(b["url"])}">{html.escape(b["name"])}</a></td><td>{b["size_bytes"] // 1024} KB</td></tr>'
        for b in gallery.list_bundles()
    )
    return (
        "<!doctype html><html><head><meta charset='utf-8'><title>SovWorks HTML5 Gallery</title>"
        "<style>body{font-family:Inter,system-ui,sans-serif;background:#0f1117;color:#e8ecf5;margin:0;padding:28px}"
        ".wrap{max-width:980px;margin:0 auto}.card{background:#171b24;border:1px solid #2c3447;border-radius:12px;padding:18px;margin-bottom:16px}"
        ".pill{background:#1f2533;border:1px solid #3c4863;color:#7aa2ff;border-radius:999px;padding:3px 10px;font-size:12px;margin-left:8px}"
        ".row{display:flex;flex-wrap:wrap;gap:10px;margin-top:10px}.btn{background:#24304a;color:#e8ecf5;text-decoration:none;padding:8px 13px;border-radius:8px;font-size:13px;font-weight:600}"
        ".btn.warn{background:#523b12;color:#fbbf24;border:1px solid #fbbf24}.muted{color:#98a2b8;font-size:13px}"
        "table{width:100%;border-collapse:collapse;background:#171b24;border:1px solid #2c3447;border-radius:10px}td,th{padding:10px 12px;border-bottom:1px solid #2c3447;text-align:left}a{color:#7aa2ff}</style></head>"
        f"<body><div class='wrap'><h1>SovWorks Control Plane — HTML5 Gallery</h1>"
        f"<p class='muted'>Read-only Pre-Sprint Explainers, After-Action Reports, and Human Trust-Gate Confirmations.</p>"
        f"<h2>Enrolled Programs</h2>{''.join(prog_cards) or '<p class=muted>No programs registered yet.</p>'}"
        f"<h2>All HTML5 Bundles</h2><table><tr><th>Bundle</th><th>Size</th></tr>{bundle_rows}</table></div></body></html>"
    )


def _render_confirm_page(rec: dict[str, Any], message: str = "") -> str:
    msg_html = f"<div class='msg'>{html.escape(message)}</div>" if message else ""
    extra = ""
    if rec.get("pre_sprint_url"):
        extra += f"<p><a href='{html.escape(str(rec['pre_sprint_url']))}' target='_blank'>Open Pre-Sprint HTML5 Explainer &rarr;</a></p>"
    if rec.get("amendment"):
        amd = rec["amendment"]
        extra += f"<pre>{html.escape(json.dumps(amd, indent=2))}</pre>"
    disabled = "disabled" if rec.get("status") != "pending" else ""
    return (
        "<!doctype html><html><head><meta charset='utf-8'><title>SovWorks Human Confirmation</title>"
        "<style>body{font-family:Inter,system-ui,sans-serif;background:#0f1117;color:#e8ecf5;padding:32px}"
        ".card{max-width:720px;margin:0 auto;background:#171b24;border:1px solid #2c3447;border-radius:14px;padding:24px}"
        "label{display:block;font-size:12px;color:#98a2b8;margin-top:12px}input,textarea{width:100%;padding:9px;margin-top:4px;background:#0c0f14;color:#e8ecf5;border:1px solid #2c3447;border-radius:8px;box-sizing:border-box}"
        "button{margin-top:16px;padding:10px 18px;border:0;border-radius:8px;font-weight:700;cursor:pointer;margin-right:10px}"
        ".ok{background:#34d399;color:#062319}.bad{background:#f87171;color:#2b0909}.msg{padding:10px;background:#1f2937;border:1px solid #7aa2ff;border-radius:8px;margin-bottom:14px}"
        "pre{background:#0c0f14;padding:12px;border-radius:8px;overflow:auto;font-size:12px}a{color:#7aa2ff}</style></head>"
        f"<body><div class='card'><h1>Human Trust-Gate Confirmation</h1>{msg_html}"
        f"<p><strong>ID:</strong> {html.escape(str(rec['approval_id']))} · <strong>Status:</strong> {html.escape(str(rec['status']))}</p>"
        f"<p><strong>Program:</strong> {html.escape(str(rec['program']))} · <strong>Kind:</strong> {html.escape(str(rec['kind']))}</p>"
        f"<p>{html.escape(str(rec.get('summary') or ''))}</p>{extra}"
        "<form method='POST'>"
        "<label>Human Approval Token (human-scoped secret)</label><input type='password' name='human_token' required " + disabled + ">"
        "<label>Reviewer</label><input name='reviewer' value='mark' required " + disabled + ">"
        "<label>Approval / Rejection Note</label><textarea name='note' rows='2' required " + disabled + ">Approved after reviewing HTML5 artifact</textarea>"
        f"<button class='ok' type='submit' name='decision' value='approve' {disabled}>Approve</button>"
        f"<button class='bad' type='submit' name='decision' value='reject' {disabled}>Reject</button>"
        "</form></div></body></html>"
    )


def make_gallery_server(
    host: str,
    port: int,
    *,
    control: ControlPlane,
    gallery: BundleGallery,
    tokens: dict[str, dict[str, str]],
) -> ThreadingHTTPServer:
    class GalleryHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            del format, args
            return

        def _send_html(self, status: int, body: bytes | str) -> None:
            raw = body.encode("utf-8") if isinstance(body, str) else body
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            if self.path == "/" or self.path == "/index.html":
                self._send_html(200, _render_gallery_index(control, gallery))
                return
            if self.path.startswith("/bundles/"):
                name = urllib.parse.unquote(self.path[len("/bundles/"):])
                try:
                    self._send_html(200, gallery.read_bytes(name))
                except (FileNotFoundError, RailViolation):
                    self._send_html(404, "<h1>Bundle not found</h1>")
                return
            if self.path.startswith("/confirm/"):
                aid = urllib.parse.unquote(self.path[len("/confirm/"):])
                try:
                    rec = control.get_approval(aid)
                    self._send_html(200, _render_confirm_page(rec))
                except RailViolation:
                    self._send_html(404, "<h1>Approval request not found</h1>")
                return
            self._send_html(404, "<h1>Not found</h1>")

        def do_POST(self) -> None:
            if not self.path.startswith("/confirm/"):
                self._send_html(404, "<h1>Not found</h1>")
                return
            aid = urllib.parse.unquote(self.path[len("/confirm/"):])
            length = int(self.headers.get("Content-Length", "0") or 0)
            if length > 64 * 1024:
                self._send_html(413, "<h1>Payload too large</h1>")
                return
            form = urllib.parse.parse_qs(self.rfile.read(length).decode("utf-8", errors="replace"))
            htok = (form.get("human_token") or [""])[0].strip()
            decision = (form.get("decision") or [""])[0].strip()
            reviewer = (form.get("reviewer") or ["mark"])[0].strip()
            note = (form.get("note") or [""])[0].strip()
            try:
                principal = authenticate_bearer(f"Bearer {htok}", tokens)
                res = control.confirm_approval(scope=principal["scope"], approval_id=aid, decision=decision, reviewer=reviewer, note=note)
                rec = control.get_approval(aid)
                self._send_html(200, _render_confirm_page(rec, f"Success: {json.dumps(res)}"))
            except AuthError:
                rec = control.get_approval(aid)
                self._send_html(403, _render_confirm_page(rec, "Error: invalid or non-human approval token."))
            except RailViolation as exc:
                try:
                    rec = control.get_approval(aid)
                    self._send_html(409, _render_confirm_page(rec, f"Rail blocked: {exc.message}"))
                except RailViolation:
                    self._send_html(404, "<h1>Approval request not found</h1>")

    return ThreadingHTTPServer((host, port), GalleryHandler)


def run_stdio_mcp(*, url: str, token: str) -> int:
    """Stdio JSON-RPC 2.0 MCP bridge forwarding each line to POST <url>/mcp."""
    endpoint = f"{url.rstrip('/')}/mcp"
    for line in sys.stdin:
        raw = line.strip()
        if not raw:
            continue
        req = urllib.request.Request(
            endpoint,
            data=raw.encode("utf-8"),
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=60.0) as resp:
                if resp.status == 202:
                    continue
                out = resp.read().decode("utf-8").strip()
                if out:
                    sys.stdout.write(out + "\n")
                    sys.stdout.flush()
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace").strip()
            if err_body.startswith("{"):
                sys.stdout.write(err_body + "\n")
            else:
                sys.stdout.write(json.dumps(_jrpc_err(None, -32000, f"HTTP {exc.code}: {err_body[:200]}")) + "\n")
            sys.stdout.flush()
    return 0


def load_tokens_file(path: Path) -> dict[str, dict[str, str]]:
    """Load role-scoped tokens JSON (supports {token: {principal, scope}})."""
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not data:
        raise ValueError("invalid_control_tokens_file")
    out: dict[str, dict[str, str]] = {}
    for tok, info in data.items():
        if isinstance(tok, str) and tok.strip() and isinstance(info, dict) and info.get("scope") in ("cockpit", "human"):
            out[tok.strip()] = {"principal": str(info.get("principal") or info["scope"]), "scope": str(info["scope"])}
    if not out:
        raise ValueError("no_valid_tokens_loaded")
    return out


def load_secret_file(path: Path) -> str:
    raw = os.path.abspath(str(path))
    return Path(raw).read_text(encoding="utf-8").strip()
