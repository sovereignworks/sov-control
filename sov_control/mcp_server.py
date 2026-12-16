"""Dual-port SovWorks Control Plane HTTP/MCP server (:18785) + strictly read-only HTML5 Gallery (:18786)."""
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
from .clients import (
    HQ_AULE_SCOPE,
    HQ_AULE_TOOLS,
    HQ_OPS_SCOPE,
    HQ_OPS_TOOLS,
    SPECIALIST_SCOPE,
    SPECIALIST_TOOLS,
    BundleGallery,
    SpecialistControlBridge,
    dispatch_specialist_scope,
    specialist_catalog_for,
)
from .jobs import JobManager
from .models import (
    ALLOWED_BLUEPRINT_FAMILIES,
    APPROVAL_PILLARS,
    DEFAULT_BLUEPRINT_FAMILY,
    DEFAULT_BLUEPRINT_MODEL,
    MAX_BLUEPRINT_FEEDBACK_CHARS,
    AuthError,
    RailViolation,
)
from .state_machine import ControlPlane

SUPPORTED_PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
DEFAULT_PROTOCOL_VERSION = "2025-03-26"
DEFAULT_COCKPIT_SKILL_PATH = Path("/opt/sovworks/sov-templates/current/skills/sovworks-cockpit/SKILL.md")
_MAX_MCP_BODY_BYTES = 2 * 1024 * 1024

TOOL_CATALOG: list[dict[str, Any]] = [
    {"name": "list_programs", "description": "List all programs registered in sov-control with current phase and sprint.", "inputSchema": {"type": "object", "properties": {}}},
    {"name": "get_program_state", "description": "Get authoritative phase, allowed_next_actions, pending Living Oracle sign-offs, pending approvals, and clickable HTML5 bundle_urls.", "inputSchema": {"type": "object", "required": ["program"], "properties": {"program": {"type": "string"}}}},
    {"name": "register_program", "description": "Register a brand-new program in INIT -> VISION_NEGOTIATION.", "inputSchema": {"type": "object", "required": ["program", "repo_slug"], "properties": {"program": {"type": "string"}, "repo_slug": {"type": "string"}, "uat_url": {"type": "string"}, "uat_auth_file": {"type": "string"}, "loop_instance": {"type": "string"}}}},
    {"name": "sync_program_state", "description": "HUMAN-ONLY, INIT-ONLY: onboard an existing in-flight program by verifying Vision, MVP, Sprint, Living Oracle contract, and HTML5 bundle.", "inputSchema": {"type": "object", "required": ["program", "repo_slug", "uat_url", "sprint_id", "oracle_contract_path", "pre_sprint_html"], "properties": {"program": {"type": "string"}, "repo_slug": {"type": "string"}, "uat_url": {"type": "string"}, "sprint_id": {"type": "string"}, "oracle_contract_path": {"type": "string"}, "pre_sprint_html": {"type": "string"}, "after_action_html": {"type": "string"}, "uat_auth_file": {"type": "string"}, "loop_instance": {"type": "string"}}}},
    {"name": "lock_vision", "description": "Transition VISION_NEGOTIATION -> CHUNGUS_READY after verifying Vision + MVP exist in sov-agile.", "inputSchema": {"type": "object", "required": ["program", "note"], "properties": {"program": {"type": "string"}, "note": {"type": "string"}}}},
    {"name": "run_chungus", "description": "Launch async Big Chungus pipeline (valid sequences always include audit, with optional trailing blueprint; max 1 active job per program).", "inputSchema": {"type": "object", "required": ["program"], "properties": {"program": {"type": "string"}, "stages": {"type": "array", "items": {"type": "string"}}}}},
    {"name": "run_blueprint", "description": "Launch async Whole-App Visual Blueprint synthesis/revision via top model in sov-agent (validates 100% epic coverage + renders Desktop/Phone HTML5 Blueprint + Playwright self-checks).", "inputSchema": {"type": "object", "required": ["program"], "additionalProperties": False, "properties": {"program": {"type": "string"}, "human_feedback": {"type": "string", "maxLength": MAX_BLUEPRINT_FEEDBACK_CHARS}, "select_family": {"type": "string", "enum": sorted(ALLOWED_BLUEPRINT_FAMILIES)}, "select_model": {"type": "string", "pattern": "^[a-z0-9][a-z0-9._-]{0,63}$", "maxLength": 64}}}},
    {"name": "request_pillar_approval", "description": "Create a human confirmation request pinning Functionality (visions+MVPs+coverage), GUI (Whole-App Blueprint HTML+screens), and/or Architecture (Blueprint JSON+invariants+contract) digests; all 3 pillars must be approved before sprint start when a Blueprint exists.", "inputSchema": {"type": "object", "required": ["program"], "additionalProperties": False, "properties": {"program": {"type": "string"}, "pillars": {"type": "array", "items": {"type": "string", "enum": list(APPROVAL_PILLARS)}, "minItems": 1, "uniqueItems": True}, "summary": {"type": "string", "maxLength": 300}}}},
    {"name": "get_job", "description": "Inspect status and results of an async factory job (run_chungus, run_blueprint, or submit_sprint_review).", "inputSchema": {"type": "object", "required": ["job_id"], "properties": {"job_id": {"type": "string"}}}},
    {"name": "generate_pre_sprint_preview", "description": "Generate Living Oracle v1 + Pre-Sprint HTML5 Explainer for a planned sprint (valid in PRE_SPRINT_REVIEW or BACKLOG_REEVAL_DONE).", "inputSchema": {"type": "object", "required": ["program", "sprint_id", "seed"], "properties": {"program": {"type": "string"}, "sprint_id": {"type": "string"}, "seed": {"type": "object"}}}},
    {"name": "request_sprint_approval", "description": "Validate all sprint-start rails and create a human-only confirmation request pinning HTML/contract/story digests.", "inputSchema": {"type": "object", "required": ["program", "sprint_id"], "properties": {"program": {"type": "string"}, "sprint_id": {"type": "string"}, "summary": {"type": "string"}, "execution_mode": {"type": "string", "enum": ["autonomous_sprint", "architect_direct"]}, "stop_before_merge": {"type": "boolean"}}}},
    {"name": "get_sprint_status", "description": "Get live story status counts, pending Oracle sign-offs, and HTML5 URLs for the current sprint.", "inputSchema": {"type": "object", "required": ["program"], "properties": {"program": {"type": "string"}}}},
    {"name": "resume_paused_sprint", "description": "Resume a paused sprint in SPRINT_RUNNING after fixing an infra/deploy issue and re-trigger the sprint loop (human scope, or cockpit when --allow-cockpit-confirm is enabled).", "inputSchema": {"type": "object", "required": ["program", "reason"], "properties": {"program": {"type": "string"}, "reason": {"type": "string"}}}},
    {"name": "request_oracle_resolution", "description": "Create a human-only confirmation request to approve or reject a NEEDS SIGN-OFF Living Oracle amendment.", "inputSchema": {"type": "object", "required": ["program", "amendment_id", "proposed_decision", "rationale"], "properties": {"program": {"type": "string"}, "amendment_id": {"type": "string"}, "proposed_decision": {"type": "string", "enum": ["approve", "reject"]}, "rationale": {"type": "string"}}}},
    {"name": "build_after_action", "description": "Run live 0-token Living Oracle evaluate + render After-Action HTML5 Report URL (transitions to AFTER_ACTION_REVIEW when all stories verified).", "inputSchema": {"type": "object", "required": ["program"], "properties": {"program": {"type": "string"}, "evidence_json_path": {"type": "string"}, "finalize": {"type": "boolean"}}}},
    {"name": "submit_sprint_review", "description": "Launch async Stage 8 spec & backlog re-evaluation (blocked unless After-Action exists and 0 NEEDS SIGN-OFF Oracle amendments remain).", "inputSchema": {"type": "object", "required": ["program", "human_feedback"], "properties": {"program": {"type": "string"}, "human_feedback": {"type": "string"}, "reeval_specs": {"type": "boolean"}}}},
    {"name": "confirm_approval", "description": "Confirm or reject a pending sprint_start, pillar_signoff, or oracle_resolution approval_id with the user's verbatim approval note (human scope, or cockpit when --allow-cockpit-confirm is enabled).", "inputSchema": {"type": "object", "required": ["approval_id", "decision", "reviewer", "note"], "properties": {"approval_id": {"type": "string"}, "decision": {"type": "string", "enum": ["approve", "reject"]}, "reviewer": {"type": "string"}, "note": {"type": "string"}}}},
    {"name": "dispatch_routine_pr", "description": "Bind assigned PR handoff, ingest check/repair event, revoke scope, or read target status via control_jobs queue (no deploy, no bulk scan).", "inputSchema": {"type": "object", "required": ["op"], "properties": {"op": {"type": "string", "enum": ["handoff", "event", "revoke", "status"]}}}},
]

COCKPIT_CONFIRM_TOOLS = frozenset({"confirm_approval", "resume_paused_sprint"})
PRIVILEGED_TOOLS = frozenset({"confirm_approval", "resume_paused_sprint", "sync_program_state"})
COCKPIT_TOOLS = frozenset(t["name"] for t in TOOL_CATALOG if t["name"] not in PRIVILEGED_TOOLS)
AGENT_TOOLS = frozenset(
    {
        "list_programs",
        "get_program_state",
        "get_sprint_status",
        "get_job",
        "request_pillar_approval",
        "request_sprint_approval",
        "build_after_action",
        "run_blueprint",
    }
)
HUMAN_TOOLS = frozenset(t["name"] for t in TOOL_CATALOG)


def _allowed_tools_for(
    scope: str, control: ControlPlane, *, specialist_bridge: SpecialistControlBridge | None = None,
) -> frozenset[str]:
    if scope == "human":
        return HUMAN_TOOLS
    if scope == "cockpit":
        return (COCKPIT_TOOLS | COCKPIT_CONFIRM_TOOLS) if control.allow_cockpit_confirm else COCKPIT_TOOLS
    if scope == "sov_app_agent":
        return AGENT_TOOLS
    if scope == SPECIALIST_SCOPE and specialist_bridge is not None and specialist_bridge.has_code_auditor:
        return SPECIALIST_TOOLS
    if scope == HQ_OPS_SCOPE and specialist_bridge is not None and specialist_bridge.has_hq_aule:
        return HQ_OPS_TOOLS
    if scope == HQ_AULE_SCOPE and specialist_bridge is not None and specialist_bridge.has_hq_aule:
        return HQ_AULE_TOOLS
    return frozenset()


def _jrpc_err(ident: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": ident, "error": {"code": code, "message": message}}


def _tool_ok(payload: dict[str, Any] | list[Any], *, is_error: bool = False) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}], "isError": is_error}


def authenticate_bearer(auth_header: str | None, tokens: dict[str, dict[str, str]]) -> dict[str, str]:
    if not auth_header or not auth_header.startswith("Bearer "):
        raise AuthError("missing_bearer_token")
    presented = auth_header[7:].strip().encode("utf-8")
    if not presented:
        raise AuthError("empty_bearer_token")
    matched: dict[str, str] | None = None
    for tok, info in tokens.items():
        if hmac.compare_digest(presented, tok.encode("utf-8")):
            matched = info
    if matched is None:
        raise AuthError("invalid_bearer_token")
    return matched


def _parse_content_length(raw: str | None, max_bytes: int) -> tuple[int, int]:
    """Return (http_error_status_or_0, length). Rejects negative, non-numeric, or oversized lengths."""
    if raw is None or raw == "":
        return 0, 0
    try:
        length = int(raw)
    except ValueError:
        return 400, 0
    if length < 0:
        return 400, 0
    if length > max_bytes:
        return 413, 0
    return 0, length


def dispatch_tool(
    control: ControlPlane,
    jobs: JobManager,
    *,
    scope: str,
    principal: str,
    name: str,
    args: dict[str, Any],
) -> dict[str, Any]:
    if name not in _allowed_tools_for(scope, control):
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
            scope=scope, program=str(args.get("program") or ""), repo_slug=str(args.get("repo_slug") or ""),
            uat_url=str(args.get("uat_url") or ""), sprint_id=str(args.get("sprint_id") or ""),
            oracle_contract_path=str(args.get("oracle_contract_path") or ""),
            pre_sprint_html=str(args.get("pre_sprint_html") or ""),
            after_action_html=str(args.get("after_action_html") or ""),
            uat_auth_file=str(args.get("uat_auth_file") or ""), loop_instance=str(args.get("loop_instance") or ""),
        )
    if name == "lock_vision":
        return control.lock_vision(program=str(args.get("program") or ""), note=str(args.get("note") or ""))
    if name == "run_chungus":
        raw_st = args.get("stages")
        stages = [str(s) for s in raw_st] if isinstance(raw_st, list) else None
        return jobs.start_chungus(program=str(args.get("program") or ""), stages=stages)
    if name == "run_blueprint":
        allowed_bp_keys = {"program", "human_feedback", "select_family", "select_model"}
        extra_keys = sorted(set(args.keys()) - allowed_bp_keys)
        if extra_keys:
            raise RailViolation("unexpected_arguments", f"Unexpected run_blueprint arguments: {extra_keys}.")
        for k in allowed_bp_keys:
            if k in args and args[k] is not None and not isinstance(args[k], str):
                raise RailViolation("invalid_argument_type", f"Argument {k!r} must be a string.")
        return jobs.start_blueprint(
            program=args["program"] if isinstance(args.get("program"), str) else "",
            human_feedback=args["human_feedback"] if isinstance(args.get("human_feedback"), str) else "",
            select_family=args["select_family"] if isinstance(args.get("select_family"), str) else DEFAULT_BLUEPRINT_FAMILY,
            select_model=args["select_model"] if isinstance(args.get("select_model"), str) else DEFAULT_BLUEPRINT_MODEL,
        )
    if name == "request_pillar_approval":
        allowed_p_keys = {"program", "pillars", "summary"}
        extra_p = sorted(set(args.keys()) - allowed_p_keys)
        if extra_p:
            raise RailViolation("unexpected_arguments", f"Unexpected request_pillar_approval arguments: {extra_p}.")
        if "program" in args and not isinstance(args["program"], str):
            raise RailViolation("invalid_argument_type", "Argument 'program' must be a string.")
        if "summary" in args and args["summary"] is not None and not isinstance(args["summary"], str):
            raise RailViolation("invalid_argument_type", "Argument 'summary' must be a string.")
        raw_pillars = args.get("pillars")
        if raw_pillars is not None and not isinstance(raw_pillars, list):
            raise RailViolation("invalid_argument_type", "Argument 'pillars' must be a list of pillar names.")
        return control.request_pillar_approval(
            program=str(args["program"]) if isinstance(args.get("program"), str) else "",
            pillars=raw_pillars,
            summary=str(args["summary"]) if isinstance(args.get("summary"), str) else "",
        )
    if name == "get_job":
        return jobs.get_job(str(args.get("job_id") or ""))
    if name == "generate_pre_sprint_preview":
        return control.generate_pre_sprint_preview(program=str(args.get("program") or ""), sprint_id=str(args.get("sprint_id") or ""), seed=args["seed"] if isinstance(args.get("seed"), dict) else {})
    if name == "request_sprint_approval":
        return control.request_sprint_approval(
            program=str(args.get("program") or ""),
            sprint_id=str(args.get("sprint_id") or ""),
            summary=str(args.get("summary") or ""),
            execution_mode=args.get("execution_mode"),
            stop_before_merge=bool(args.get("stop_before_merge", False)),
        )
    if name == "get_sprint_status":
        return control.get_sprint_status(str(args.get("program") or ""))
    if name == "resume_paused_sprint":
        return control.resume_paused_sprint(scope=scope, principal=principal, program=str(args.get("program") or ""), reason=str(args.get("reason") or ""))
    if name == "request_oracle_resolution":
        return control.request_oracle_resolution(program=str(args.get("program") or ""), amendment_id=str(args.get("amendment_id") or ""), proposed_decision=str(args.get("proposed_decision") or ""), rationale=str(args.get("rationale") or ""))
    if name == "build_after_action":
        return control.build_after_action(scope=scope, program=str(args.get("program") or ""), evidence_json_path=str(args.get("evidence_json_path") or ""), finalize=bool(args.get("finalize", False)))
    if name == "submit_sprint_review":
        return jobs.start_sprint_review(program=str(args.get("program") or ""), human_feedback=str(args.get("human_feedback") or ""), reeval_specs=bool(args.get("reeval_specs", True)))
    if name == "confirm_approval":
        return control.confirm_approval(scope=scope, principal=principal, approval_id=str(args.get("approval_id") or ""), decision=str(args.get("decision") or ""), reviewer=str(args.get("reviewer") or principal), note=str(args.get("note") or ""))
    raise RailViolation("unknown_tool", f"Unknown tool: {name}")


def _dispatch_mcp_call(
    control: ControlPlane,
    jobs: JobManager,
    *,
    scope: str,
    principal: str,
    name: str,
    args: dict[str, Any],
    specialist_bridge: SpecialistControlBridge | None,
) -> dict[str, Any]:
    if scope in (SPECIALIST_SCOPE, HQ_OPS_SCOPE, HQ_AULE_SCOPE):
        return dispatch_specialist_scope(specialist_bridge, scope=scope, principal=principal, name=name, args=args)
    if name == "dispatch_routine_pr":
        if (ctrl := getattr(jobs.workflow_backend, "routine_pr_controller", None)) is None:
            raise RailViolation("routine_pr_backend_unavailable", "DBOS routine PR controller is not configured.")
        return ctrl.dispatch_rpc(args)
    return dispatch_tool(control, jobs, scope=scope, principal=principal, name=name, args=args)


def handle_mcp_payload(
    control: ControlPlane,
    jobs: JobManager,
    payload: Any,
    *,
    scope: str,
    principal: str,
    skill_path: Path = DEFAULT_COCKPIT_SKILL_PATH,
    specialist_bridge: SpecialistControlBridge | None = None,
) -> tuple[int, dict[str, Any] | None]:
    if not isinstance(payload, dict) or payload.get("jsonrpc") != "2.0" or not isinstance(payload.get("method"), str):
        return 400, _jrpc_err(None, -32600, "Invalid Request")
    if "id" not in payload:
        return 202, None
    ident, method = payload.get("id"), payload["method"]
    params: dict[str, Any] = payload["params"] if isinstance(payload.get("params"), dict) else {}

    if method == "initialize":
        proto = params.get("protocolVersion") if params.get("protocolVersion") in SUPPORTED_PROTOCOL_VERSIONS else DEFAULT_PROTOCOL_VERSION
        return 200, {
            "jsonrpc": "2.0", "id": ident,
            "result": {"protocolVersion": proto, "capabilities": {"tools": {"listChanged": False}, "resources": {"listChanged": False, "subscribe": False}}, "serverInfo": {"name": "sov-control", "version": __version__}},
        }
    if method == "ping":
        return 200, {"jsonrpc": "2.0", "id": ident, "result": {}}
    if method == "tools/list":
        allowed = _allowed_tools_for(scope, control, specialist_bridge=specialist_bridge)
        return 200, {"jsonrpc": "2.0", "id": ident, "result": {"tools": [t for t in specialist_catalog_for(scope, TOOL_CATALOG) if t["name"] in allowed]}}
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
            res = _dispatch_mcp_call(control, jobs, scope=scope, principal=principal, name=tname, args=targs, specialist_bridge=specialist_bridge)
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
    specialist_bridge: SpecialistControlBridge | None = None,
) -> ThreadingHTTPServer:
    class ControlHandler(BaseHTTPRequestHandler):
        def setup(self) -> None:
            super().setup()
            self.request.settimeout(15.0)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            del format, args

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
            err_st, length = _parse_content_length(self.headers.get("Content-Length"), _MAX_MCP_BODY_BYTES)
            if err_st:
                self._send_json(err_st, {"ok": False, "error": "invalid_content_length"})
                return
            try:
                body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
            except (ValueError, OSError):
                self._send_json(400, {"ok": False, "error": "invalid_json"})
                return
            try:
                if self.path == "/mcp":
                    st, resp = handle_mcp_payload(
                        control, jobs, body, scope=principal["scope"], principal=principal["principal"],
                        specialist_bridge=specialist_bridge,
                    )
                    self._send_json(st, resp)
                    return
                if self.path == "/v1/confirm":
                    if not isinstance(body, dict):
                        self._send_json(400, {"ok": False, "error": "invalid_json_object"})
                        return
                    res = control.confirm_approval(
                        scope=principal["scope"], principal=principal["principal"],
                        approval_id=str(body.get("approval_id") or ""), decision=str(body.get("decision") or ""),
                        reviewer=str(body.get("reviewer") or principal["principal"]), note=str(body.get("note") or ""),
                    )
                    self._send_json(200, res)
                    return
                self._send_json(404, {"ok": False, "error": "not_found"})
            except AuthError as exc:
                self._send_json(403, {"ok": False, "error": str(exc)})
            except RailViolation as exc:
                self._send_json(409, exc.to_dict())
            except Exception as exc:  # noqa: BLE001
                self._send_json(500, {"ok": False, "error": f"internal_error:{type(exc).__name__}"})

    return ThreadingHTTPServer((host, port), ControlHandler)


def _render_gallery_index(control: ControlPlane, gallery: BundleGallery, *, wf_schemas: tuple[str, ...] = ()) -> str:
    prog_cards = []
    for p in control.list_programs():
        try:
            st = control.get_program_state(p["program"])
        except RailViolation:
            continue
        links = []
        if st["bundle_urls"].get("blueprint"):
            bp_ver = st.get("blueprint_version")
            ver_suffix = f" (v{bp_ver})" if isinstance(bp_ver, int) and not isinstance(bp_ver, bool) and bp_ver >= 1 else ""
            links.append(f'<a class="btn" href="{html.escape(st["bundle_urls"]["blueprint"])}">Whole-App Blueprint{ver_suffix}</a>')
        if st["bundle_urls"].get("pre_sprint"):
            links.append(f'<a class="btn" href="{html.escape(st["bundle_urls"]["pre_sprint"])}">Pre-Sprint Explainer</a>')
        if st["bundle_urls"].get("after_action"):
            links.append(f'<a class="btn" href="{html.escape(st["bundle_urls"]["after_action"])}">After-Action Report</a>')
        for ap in st.get("pending_approvals") or []:
            links.append(f'<a class="btn warn" href="{html.escape(ap["confirm_url"])}">Inspect Pending Approval: {html.escape(ap["kind"])}</a>')
        pillar_badges = ""
        if st.get("pillar_approval_required") and isinstance(st.get("pillar_approvals"), dict):
            b_items = []
            for pkey in APPROVAL_PILLARS:
                pinfo = st["pillar_approvals"].get(pkey)
                pst = str(pinfo.get("status") or "unknown") if isinstance(pinfo, dict) else "unknown"
                cls = "ok" if pst == "approved" else ("bad" if pst in ("rejected", "error", "unknown") else "warn")
                b_items.append(f'<span class="pill {cls}">{html.escape(pkey.title())}: {html.escape(pst)}</span>')
            pillar_badges = f'<div class="row" style="margin-top:8px">{"".join(b_items)}</div>'
        prog_cards.append(
            f'<div class="card"><h3>{html.escape(st["program"])} <span class="pill">{html.escape(st["phase"])}</span></h3>'
            f'<p class="muted">Repo: {html.escape(str(st.get("repo_slug") or "-"))} · Sprint: {html.escape(str(st.get("current_sprint_id") or "-"))}</p>'
            f'{pillar_badges}'
            f'<div class="row">{"".join(links) or "<span class=muted>No HTML5 bundles yet</span>"}</div></div>'
        )
    bundle_rows = "".join(
        f'<tr><td><a href="{html.escape(b["url"])}">{html.escape(b["name"])}</a></td><td>{b["size_bytes"] // 1024} KB</td></tr>'
        for b in gallery.list_bundles()
    )
    schema_list = ", ".join(f"<code>{html.escape(s)}</code>" for s in wf_schemas)
    wf_banner = (
        f'<div class="card"><div style="display:flex;justify-content:space-between;align-items:center;gap:12px">'
        f'<div><strong>Durable Workflows (DBOS · PG17)</strong><div class="muted">Read-only metadata view across {schema_list}.</div></div>'
        f'<a class="btn" href="{html.escape(gallery.gallery_base_url.rstrip("/"))}/workflows">Open Workflows Inspector &rarr;</a></div></div>'
        if wf_schemas
        else ""
    )
    approval_note = (
        "Approvals can be confirmed via cockpit chat delegation (<code>--allow-cockpit-confirm</code>) or localhost <code>sudo sov-control-approve</code>."
        if control.allow_cockpit_confirm
        else "Human approvals are confirmed exclusively over localhost via <code>sudo sov-control-approve</code>."
    )
    return (
        "<!doctype html><html><head><meta charset='utf-8'><title>SovWorks HTML5 Gallery</title>"
        "<style>body{font-family:Inter,system-ui,sans-serif;background:#0f1117;color:#e8ecf5;margin:0;padding:28px}"
        ".wrap{max-width:980px;margin:0 auto}.card{background:#171b24;border:1px solid #2c3447;border-radius:12px;padding:18px;margin-bottom:16px}"
        ".pill{background:#1f2533;border:1px solid #3c4863;color:#7aa2ff;border-radius:999px;padding:3px 10px;font-size:12px;margin-left:8px}"
        ".pill.ok{color:#34d399;border-color:#34d399;background:#102920;margin-left:0}.pill.warn{color:#fbbf24;border-color:#fbbf24;background:#2f2410;margin-left:0}.pill.bad{color:#f87171;border-color:#f87171;background:#331515;margin-left:0}"
        ".row{display:flex;flex-wrap:wrap;gap:10px;margin-top:10px}.btn{background:#24304a;color:#e8ecf5;text-decoration:none;padding:8px 13px;border-radius:8px;font-size:13px;font-weight:600}"
        ".btn.warn{background:#523b12;color:#fbbf24;border:1px solid #fbbf24}.muted{color:#98a2b8;font-size:13px}"
        "table{width:100%;border-collapse:collapse;background:#171b24;border:1px solid #2c3447;border-radius:10px}td,th{padding:10px 12px;border-bottom:1px solid #2c3447;text-align:left}a{color:#7aa2ff}</style></head>"
        f"<body><div class='wrap'><h1>SovWorks Control Plane — Read-Only HTML5 Gallery</h1>"
        f"<p class='muted'>Strictly read-only gallery for Pre-Sprint Explainers, After-Action Reports, Durable Workflows, and pinned Approval Summaries. {approval_note}</p>"
        f"{wf_banner}"
        f"<h2>Enrolled Programs</h2>{''.join(prog_cards) or '<p class=muted>No programs registered yet.</p>'}"
        f"<h2>All HTML5 Bundles</h2><table><tr><th>Bundle</th><th>Size</th></tr>{bundle_rows}</table></div></body></html>"
    )


def _render_approval_inspection_page(rec: dict[str, Any]) -> str:
    facts = [
        ("Approval ID", rec.get("approval_id")), ("Status", rec.get("status")),
        ("Program", rec.get("program")), ("Kind", rec.get("kind")), ("Sprint ID", rec.get("sprint_id")),
    ]
    if rec.get("summary"):
        facts.append(("Summary", rec.get("summary")))
    if rec.get("story_count") is not None:
        facts.append(("Story Count", rec.get("story_count")))
    if rec.get("contract_version") is not None:
        facts.append(("Oracle Contract Version", f"v{rec.get('contract_version')}"))
    if rec.get("pre_sprint_html_sha256"):
        facts.append(("Pre-Sprint HTML SHA-256", str(rec["pre_sprint_html_sha256"])[:16]))
    if rec.get("oracle_contract_sha256"):
        facts.append(("Contract SHA-256", str(rec["oracle_contract_sha256"])[:16]))
    if rec.get("story_set_sha256"):
        facts.append(("Story Set SHA-256", str(rec["story_set_sha256"])[:16]))
    if rec.get("blueprint_version") is not None:
        facts.append(("Blueprint Version", f"v{rec.get('blueprint_version')}"))
    if isinstance(rec.get("pillars"), list):
        facts.append(("Pillars", ", ".join(str(p) for p in rec["pillars"])))
    if isinstance(rec.get("pillar_inventory"), dict):
        for pk, inv in rec["pillar_inventory"].items():
            facts.append((f"Pinned {str(pk).title()}", str(inv)))
    if isinstance(rec.get("pillar_digests"), dict):
        for pk, pv in rec["pillar_digests"].items():
            facts.append((f"Pillar {str(pk).title()} SHA-256", str(pv)))
    rows = "".join(f"<tr><th>{html.escape(k)}</th><td><code>{html.escape(str(v))}</code></td></tr>" for k, v in facts)
    extra = ""
    if rec.get("blueprint_url"):
        extra += f"<p><a href='{html.escape(str(rec['blueprint_url']))}' target='_blank'>Open Pinned Whole-App Visual Blueprint &rarr;</a></p>"
    if rec.get("pre_sprint_url"):
        extra += f"<p><a href='{html.escape(str(rec['pre_sprint_url']))}' target='_blank'>Open Pinned Pre-Sprint HTML5 Explainer &rarr;</a></p>"
    if rec.get("amendment"):
        extra += f"<h3>Pinned Living Oracle Amendment</h3><pre>{html.escape(json.dumps(rec['amendment'], indent=2))}</pre>"
    aid = html.escape(str(rec["approval_id"]))
    return (
        "<!doctype html><html><head><meta charset='utf-8'><title>SovWorks Approval Summary</title>"
        "<style>body{font-family:Inter,system-ui,sans-serif;background:#0f1117;color:#e8ecf5;padding:32px}"
        ".card{max-width:760px;margin:0 auto;background:#171b24;border:1px solid #2c3447;border-radius:14px;padding:24px}"
        "table{width:100%;border-collapse:collapse;margin:14px 0}th,td{padding:8px 10px;border-bottom:1px solid #2c3447;text-align:left;font-size:13px}"
        "pre{background:#0c0f14;padding:12px;border-radius:8px;overflow:auto;font-size:12px;border:1px solid #2c3447}a{color:#7aa2ff}</style></head>"
        f"<body><div class='card'><h1>Pinned Human Trust-Gate Summary (Read-Only)</h1>"
        f"<table>{rows}</table>{extra}"
        "<h3>Confirm Over Localhost (SSH on sov-factory)</h3>"
        f"<pre>sudo sov-control-approve {aid} --decision approve --note \"Approved after viewing HTML5 explainer\"</pre>"
        f"<pre>sudo sov-control-approve {aid} --decision reject --note \"Requested revisions\"</pre>"
        "</div></body></html>"
    )


def make_gallery_server(
    host: str,
    port: int,
    *,
    control: ControlPlane,
    gallery: BundleGallery,
    workflow_inspector: Any = None,
) -> ThreadingHTTPServer:
    """Strictly read-only HTTP Gallery (GET/HEAD only; bundles sandboxed in opaque CSP origin)."""
    class GalleryHandler(BaseHTTPRequestHandler):
        def setup(self) -> None:
            super().setup()
            self.request.settimeout(15.0)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            del format, args

        def _send_html(self, status: int, body: bytes | str, *, csp: str, head_only: bool = False, extra_headers: dict[str, str] | None = None) -> None:
            raw = body.encode("utf-8") if isinstance(body, str) else body
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", csp)
            for k, v in (extra_headers or {}).items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            if raw and not head_only:
                self.wfile.write(raw)

        def _handle_read(self, *, head_only: bool) -> None:
            ui_csp = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
            bundle_csp = "sandbox allow-scripts; frame-ancestors 'none'"
            try:
                if self.path in ("/", "/index.html"):
                    schemas = tuple(getattr(workflow_inspector, "schemas", ("workflows",))) if workflow_inspector is not None else ()
                    self._send_html(200, _render_gallery_index(control, gallery, wf_schemas=schemas), csp=ui_csp, head_only=head_only)
                    return
                if workflow_inspector is not None and (self.path == "/workflows" or self.path.startswith("/workflows?")):
                    query = self.path.split("?", 1)[1] if "?" in self.path else ""
                    qs = urllib.parse.parse_qs(query)
                    schema_filter = str((qs.get("schema") or [""])[0]).strip()
                    try:
                        body = workflow_inspector.render_index_html(schema_filter=schema_filter, gallery_base_url=gallery.gallery_base_url)
                        self._send_html(200, body, csp=ui_csp, head_only=head_only)
                    except ValueError:
                        self._send_html(400, "<h1>Invalid workflow schema filter</h1>", csp=ui_csp, head_only=head_only)
                    return
                if workflow_inspector is not None and self.path.startswith("/workflows/"):
                    raw_rest = self.path[len("/workflows/"):]
                    if "?" not in raw_rest:
                        parts = [urllib.parse.unquote(p) for p in raw_rest.split("/") if p]
                        if len(parts) == 2:
                            try:
                                detail_html = workflow_inspector.render_detail_html(parts[0], parts[1], gallery_base_url=gallery.gallery_base_url)
                            except ValueError:
                                detail_html = None
                            if detail_html is not None:
                                self._send_html(200, detail_html, csp=ui_csp, head_only=head_only)
                                return
                    self._send_html(404, "<h1>Workflow not found</h1>", csp=ui_csp, head_only=head_only)
                    return
                if self.path.startswith("/bundles/"):
                    name = urllib.parse.unquote(self.path[len("/bundles/"):])
                    try:
                        self._send_html(200, gallery.read_bytes(name), csp=bundle_csp, head_only=head_only)
                    except (FileNotFoundError, RailViolation):
                        self._send_html(404, "<h1>Bundle not found</h1>", csp=ui_csp, head_only=head_only)
                    return
                if self.path.startswith("/confirm/"):
                    aid = urllib.parse.unquote(self.path[len("/confirm/"):])
                    try:
                        rec = control.get_approval(aid)
                        self._send_html(200, _render_approval_inspection_page(rec), csp=ui_csp, head_only=head_only)
                    except RailViolation:
                        self._send_html(404, "<h1>Approval request not found</h1>", csp=ui_csp, head_only=head_only)
                    return
                self._send_html(404, "<h1>Not found</h1>", csp=ui_csp, head_only=head_only)
            except Exception:  # noqa: BLE001
                self._send_html(500, "<h1>Internal error</h1>", csp=ui_csp, head_only=head_only)

        def do_GET(self) -> None:
            self._handle_read(head_only=False)

        def do_HEAD(self) -> None:
            self._handle_read(head_only=True)

        def do_POST(self) -> None:
            self._send_html(405, "<h1>Read-only gallery: confirm over localhost via sov-control-approve</h1>", csp="default-src 'none'", extra_headers={"Allow": "GET, HEAD"})

    return ThreadingHTTPServer((host, port), GalleryHandler)


def run_stdio_mcp(*, url: str, token: str) -> int:
    """Stdio JSON-RPC 2.0 MCP bridge forwarding each line to POST <url>/mcp."""
    endpoint = f"{url.rstrip('/')}/mcp"
    for line in sys.stdin:
        raw = line.strip()
        if not raw:
            continue
        req = urllib.request.Request(
            endpoint, data=raw.encode("utf-8"),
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
            sys.stdout.write((err_body if err_body.startswith("{") else json.dumps(_jrpc_err(None, -32000, f"HTTP {exc.code}: {err_body[:200]}"))) + "\n")
            sys.stdout.flush()
    return 0


def load_tokens_file(path: Path) -> dict[str, dict[str, str]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not data:
        raise ValueError("invalid_control_tokens_file")
    out: dict[str, dict[str, str]] = {}
    for tok, info in data.items():
        if isinstance(tok, str) and tok.strip() and isinstance(info, dict) and info.get("scope") in ("cockpit", "human", SPECIALIST_SCOPE, HQ_OPS_SCOPE, HQ_AULE_SCOPE):
            out[tok.strip()] = {"principal": str(info.get("principal") or info["scope"]), "scope": str(info["scope"])}
    if not out:
        raise ValueError("no_valid_tokens_loaded")
    return out


def load_secret_file(path: Path) -> str:
    return Path(os.path.abspath(str(path))).read_text(encoding="utf-8").strip()
