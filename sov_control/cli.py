"""CLI entrypoint for sov-control: serve (Control Plane + Read-Only Gallery), mcp (stdio bridge), approve & sync (human-only)."""
from __future__ import annotations

import argparse
import json
import signal
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path

from .clients import AgileRPCClient, BundleGallery, ContractInspector
from .hooks import trigger_systemd_loop
from .jobs import JobManager, _default_plan_runner
from .mcp_server import (
    load_secret_file,
    load_tokens_file,
    make_control_server,
    make_gallery_server,
    run_stdio_mcp,
)
from .state_machine import ControlPlane
from .workflow_backend import DBOSControlBackend, create_workflow_inspector


def _post_human_json(url: str, token: str, payload: dict) -> int:
    req = urllib.request.Request(
        url, data=json.dumps(payload).encode("utf-8"),
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=30.0) as resp:
            print(resp.read().decode("utf-8"))
            return 0
    except urllib.error.HTTPError as exc:
        print(exc.read().decode("utf-8", errors="replace"), file=sys.stderr)
        return 1


def _post_mcp_tool(url: str, token: str, tool_name: str, arguments: dict) -> int:
    payload = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool_name, "arguments": arguments}}
    req = urllib.request.Request(
        f"{url.rstrip('/')}/mcp", data=json.dumps(payload).encode("utf-8"),
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=30.0) as resp:
            body = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        print(exc.read().decode("utf-8", errors="replace"), file=sys.stderr)
        return 1
    result = body.get("result") if isinstance(body, dict) else None
    if not isinstance(result, dict):
        print(json.dumps(body), file=sys.stderr)
        return 1
    text = str(((result.get("content") or [{}])[0]).get("text") or "")
    if result.get("isError"):
        print(text, file=sys.stderr)
        return 1
    print(text)
    return 0


def _register_specialist_subcommands(sub: argparse._SubParsersAction) -> None:
    p_inv = sub.add_parser("specialist-invoke", help="Invoke scoped tool-free code_auditor over sov-control /mcp")
    p_inv.add_argument("--url", default="http://127.0.0.1:18785")
    p_inv.add_argument("--token-file", required=True)
    p_inv.add_argument("--request-id", required=True)
    p_inv.add_argument("--task", required=True)
    p_inv.add_argument("--evidence-ref", action="append", default=[])
    p_inv.add_argument("--alias", default=None)
    p_inv.add_argument("--continue-workflow-id", default=None)

    p_res = sub.add_parser("specialist-result", help="Fetch persisted specialist result by durable workflow_id over /mcp")
    p_res.add_argument("--url", default="http://127.0.0.1:18785")
    p_res.add_argument("--token-file", required=True)
    p_res.add_argument("--workflow-id", required=True)


def _dispatch_client_cmd(args: argparse.Namespace) -> int | None:
    if args.cmd == "mcp":
        return run_stdio_mcp(url=args.url, token=load_secret_file(Path(args.token_file)))
    if args.cmd == "approve":
        return _post_human_json(
            f"{args.url.rstrip('/')}/v1/confirm",
            load_secret_file(Path(args.token_file)),
            {"approval_id": args.approval_id, "decision": args.decision, "reviewer": args.reviewer, "note": args.note},
        )
    if args.cmd == "specialist-invoke":
        tool_args: dict[str, object] = {"request_id": args.request_id, "task": args.task}
        if args.evidence_ref:
            tool_args["evidence_refs"] = list(args.evidence_ref)
        if args.alias is not None:
            tool_args["alias"] = args.alias
        if args.continue_workflow_id is not None:
            tool_args["continue_workflow_id"] = args.continue_workflow_id
        return _post_mcp_tool(args.url, load_secret_file(Path(args.token_file)), "invoke_specialist_code_auditor", tool_args)
    if args.cmd == "specialist-result":
        return _post_mcp_tool(args.url, load_secret_file(Path(args.token_file)), "get_specialist_result", {"workflow_id": args.workflow_id})
    return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sov-control")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_srv = sub.add_parser("serve", help="Run localhost Control Plane MCP/HTTP server + read-only HTML5 Gallery")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=18785)
    p_srv.add_argument("--gallery-host", default="0.0.0.0")
    p_srv.add_argument("--gallery-port", type=int, default=18786)
    p_srv.add_argument("--gallery-base-url", default="http://sov-factory:18786")
    p_srv.add_argument("--state-dir", default="/var/lib/sovworks/control")
    p_srv.add_argument("--oracles-dir", default="/var/lib/sovworks/qa/oracles")
    p_srv.add_argument("--bundles-dir", default="/var/lib/sovworks/qa/bundles")
    p_srv.add_argument("--evidence-dir", default="/var/lib/sovworks/qa/evidence")
    p_srv.add_argument("--agile-url", default="http://127.0.0.1:18780")
    p_srv.add_argument("--agile-token-file", default="/etc/sovworks/agile_token_author")
    p_srv.add_argument("--agile-human-token-file", default="/etc/sovworks/agile_token_mark")
    p_srv.add_argument("--agent-token-file", default="/etc/sovworks/agent_token_author")
    p_srv.add_argument("--tokens-file", default="/etc/sovworks/control_tokens.json")
    p_srv.add_argument("--allow-cockpit-confirm", action="store_true", help="Solo-operator chat mode: allow cockpit-scoped MCP clients to submit confirm_approval and resume_paused_sprint calls (phase gates, SHA-256 digest checks, and delegated audit records remain enforced).")
    p_srv.add_argument("--dbos-dsn-file", default="", help="Optional PostgreSQL DSN file enabling durable DBOS Transact workflow execution for Chungus and Sprint Review jobs.")
    p_srv.add_argument("--dbos-schema", default="wf_control", help="PostgreSQL schema for sov-control DBOS system tables.")
    p_srv.add_argument("--wf-reader-dsn-file", default="", help="Optional read-only PostgreSQL DSN file enabling the HTML5 Gallery /workflows inspector across SovWorks schemas.")
    p_srv.add_argument("--wf-schemas", default="wf_control,wf_qa,wf_council", help="Comma-separated DBOS schemas exposed in the read-only Gallery /workflows inspector.")

    p_mcp = sub.add_parser("mcp", help="Stdio JSON-RPC 2.0 MCP bridge to sov-control")
    p_mcp.add_argument("--url", default="http://127.0.0.1:18785")
    p_mcp.add_argument("--token-file", required=True)

    p_app = sub.add_parser("approve", help="HUMAN-ONLY: confirm or reject a pending approval_id over localhost")
    p_app.add_argument("approval_id")
    p_app.add_argument("--decision", choices=("approve", "reject"), required=True)
    p_app.add_argument("--reviewer", default="mark")
    p_app.add_argument("--note", required=True)
    p_app.add_argument("--url", default="http://127.0.0.1:18785")
    p_app.add_argument("--token-file", default="/etc/sovworks/control_token_human")
    _register_specialist_subcommands(sub)

    args = parser.parse_args(argv)
    if (client_rc := _dispatch_client_cmd(args)) is not None:
        return client_rc

    tokens = load_tokens_file(Path(args.tokens_file))
    agile = AgileRPCClient(args.agile_url, load_secret_file(Path(args.agile_token_file)))
    agile_human = AgileRPCClient(args.agile_url, load_secret_file(Path(args.agile_human_token_file)))
    contracts = ContractInspector(Path(args.oracles_dir), evidence_dir=Path(args.evidence_dir))
    gallery = BundleGallery(Path(args.bundles_dir), args.gallery_base_url)
    state_dir = Path(args.state_dir)
    control = ControlPlane(
        state_dir=state_dir, agile=agile, agile_human=agile_human,
        contracts=contracts, gallery=gallery,
        sprint_start_hook=lambda inst, sid, cpath: trigger_systemd_loop(inst, sid, cpath, bindings_dir=state_dir / "bindings"),
        allow_cockpit_confirm=bool(args.allow_cockpit_confirm),
    )
    wf_backend = (
        DBOSControlBackend(
            dsn_file=Path(args.dbos_dsn_file),
            schema=str(args.dbos_schema),
            control=control,
            stage_runner=_default_plan_runner,
            agent_token_file=args.agent_token_file,
            agile_token_file=args.agile_token_file,
        )
        if str(args.dbos_dsn_file).strip()
        else None
    )
    wf_schemas = tuple(s.strip() for s in str(args.wf_schemas).split(",") if s.strip())
    wf_inspector = (
        create_workflow_inspector(reader_dsn_file=Path(args.wf_reader_dsn_file), schemas=wf_schemas)
        if str(args.wf_reader_dsn_file).strip()
        else None
    )
    jobs = JobManager(
        state_dir=Path(args.state_dir), control=control,
        agent_token_file=args.agent_token_file, agile_token_file=args.agile_token_file,
        workflow_backend=wf_backend,
    )
    ctrl_srv = make_control_server(args.host, args.port, control=control, jobs=jobs, tokens=tokens)
    gal_srv = make_gallery_server(args.gallery_host, args.gallery_port, control=control, gallery=gallery, workflow_inspector=wf_inspector)
    threading.Thread(target=gal_srv.serve_forever, daemon=True).start()
    if args.allow_cockpit_confirm:
        print("[sov-control] WARNING: --allow-cockpit-confirm enabled (solo-operator chat-delegated confirm_approval & resume_paused_sprint active)", file=sys.stderr, flush=True)
    if wf_backend is not None:
        print(f"[sov-control] DBOS Transact durable workflow backend active (schema={args.dbos_schema})", flush=True)
    print(f"[sov-control] MCP/API on {args.host}:{args.port}, Read-Only HTML5 Gallery on {args.gallery_host}:{args.gallery_port}", flush=True)

    def _on_sigterm(_signum: int, _frame: object) -> None:
        threading.Thread(target=ctrl_srv.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _on_sigterm)
    try:
        ctrl_srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        for cleanup in (
            ctrl_srv.shutdown,
            gal_srv.shutdown,
            wf_inspector.close if wf_inspector is not None else None,
            wf_backend.shutdown if wf_backend is not None else None,
        ):
            if cleanup is not None:
                try:
                    cleanup()
                except Exception as exc:  # noqa: BLE001
                    print(f"[sov-control] cleanup warning: {type(exc).__name__}", file=sys.stderr, flush=True)
    return 0
