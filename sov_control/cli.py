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

from .clients import (
    AgileRPCClient,
    BundleGallery,
    ContractInspector,
    SpecialistControlBridge,
    build_specialist_bridge,
)
from .hooks import trigger_systemd_loop
from .jobs import JobManager, _default_plan_runner
from .mcp_server import (
    load_secret_file,
    load_tokens_file,
    make_control_server,
    make_gallery_server,
    run_stdio_mcp,
)
from .models import RailViolation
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


_SERVE_STR_ARGS = (
    ("--host", "127.0.0.1", None),
    ("--gallery-host", "0.0.0.0", None),
    ("--gallery-base-url", "http://sov-factory:18786", None),
    ("--state-dir", "/var/lib/sovworks/control", None),
    ("--oracles-dir", "/var/lib/sovworks/qa/oracles", None),
    ("--bundles-dir", "/var/lib/sovworks/qa/bundles", None),
    ("--evidence-dir", "/var/lib/sovworks/qa/evidence", None),
    ("--agile-url", "http://127.0.0.1:18780", None),
    ("--agile-token-file", "/etc/sovworks/agile_token_author", None),
    ("--agile-human-token-file", "/etc/sovworks/agile_token_mark", None),
    ("--agent-url", "http://127.0.0.1:18790", None),
    ("--agent-token-file", "/etc/sovworks/agent_token_author", None),
    ("--tokens-file", "/etc/sovworks/control_tokens.json", None),
    ("--dbos-dsn-file", "", "Optional PostgreSQL DSN file enabling durable DBOS Transact workflow execution."),
    ("--dbos-schema", "wf_control", "PostgreSQL schema for sov-control DBOS system tables."),
    ("--wf-reader-dsn-file", "", "Optional read-only PostgreSQL DSN file enabling Gallery /workflows inspector."),
    ("--wf-schemas", "wf_control,wf_qa,wf_council", "Comma-separated DBOS schemas exposed in Gallery /workflows."),
    ("--specialist-evidence-catalog", "", "Opt-in JSON file mapping evidence_ref IDs; enables specialist_code_auditor bridge (disabled by default)."),
    ("--hq-ops-pack-file", "", "Opt-in approved versioned JSON pack+memory file; enables specialist_hq_ops bridge (disabled by default)."),
    ("--hq-aule-pack-file", "", "Legacy alias for --hq-ops-pack-file."),
    ("--specialist-agent-token-file", "", "Dedicated least-privilege sov-agent bearer token file required with specialist bridge flags."),
)


_CLIENT_SUBCOMMANDS: tuple[tuple[str, str, tuple[tuple[str, dict[str, object]], ...]], ...] = (
    ("mcp", "Stdio JSON-RPC 2.0 MCP bridge to sov-control", (
        ("--url", {"default": "http://127.0.0.1:18785"}), ("--token-file", {"required": True}),
    )),
    ("approve", "HUMAN-ONLY: confirm or reject a pending approval_id over localhost", (
        ("approval_id", {}),
        ("--decision", {"choices": ("approve", "reject"), "required": True}),
        ("--reviewer", {"default": "mark"}),
        ("--note", {"required": True}),
        ("--url", {"default": "http://127.0.0.1:18785"}),
        ("--token-file", {"default": "/etc/sovworks/control_token_human"}),
    )),
    ("specialist-invoke", "Invoke scoped tool-free code_auditor over sov-control /mcp", (
        ("--url", {"default": "http://127.0.0.1:18785"}),
        ("--token-file", {"required": True}),
        ("--request-id", {"required": True}),
        ("--task", {"required": True}),
        ("--evidence-ref", {"action": "append", "default": []}),
        ("--alias", {"default": None}),
        ("--continue-workflow-id", {"default": None}),
    )),
    ("specialist-result", "Fetch persisted specialist result by durable workflow_id over /mcp", (
        ("--url", {"default": "http://127.0.0.1:18785"}),
        ("--token-file", {"required": True}),
        ("--workflow-id", {"required": True}),
    )),
    ("hq-ops-invoke", "Invoke opt-in host-pinned HQ Operations (hq_ops/ops_triage.v1) over sov-control /mcp", (
        ("--url", {"default": "http://127.0.0.1:18785"}),
        ("--token-file", {"required": True}),
        ("--request-id", {"required": True}),
        ("--job-id", {"required": True}),
        ("--owner", {"required": True}),
        ("--heartbeat-age-s", {"type": float, "default": None}),
        ("--progress-age-s", {"type": float, "default": None}),
        ("--stall-after-s", {"type": float, "default": 300.0}),
        ("--no-wait", {"action": "store_true"}),
        ("--include-explanation", {"action": "store_true"}),
    )),
    ("hq-ops-result", "Fetch persisted/in-flight HQ Operations result by durable workflow_id over /mcp", (
        ("--url", {"default": "http://127.0.0.1:18785"}),
        ("--token-file", {"required": True}),
        ("--workflow-id", {"required": True}),
    )),
    ("hq-aule-invoke", "Legacy alias for hq-ops-invoke", (
        ("--url", {"default": "http://127.0.0.1:18785"}),
        ("--token-file", {"required": True}),
        ("--request-id", {"required": True}),
        ("--job-id", {"required": True}),
        ("--owner", {"required": True}),
        ("--heartbeat-age-s", {"type": float, "default": None}),
        ("--progress-age-s", {"type": float, "default": None}),
        ("--stall-after-s", {"type": float, "default": 300.0}),
        ("--no-wait", {"action": "store_true"}),
        ("--include-explanation", {"action": "store_true"}),
    )),
    ("hq-aule-result", "Legacy alias for hq-ops-result", (
        ("--url", {"default": "http://127.0.0.1:18785"}),
        ("--token-file", {"required": True}),
        ("--workflow-id", {"required": True}),
    )),
)


def _register_client_subcommands(sub: argparse._SubParsersAction) -> None:
    for name, help_text, specs in _CLIENT_SUBCOMMANDS:
        p = sub.add_parser(name, help=help_text)
        for flag, kw in specs:
            p.add_argument(flag, **kw)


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
        tool_args: dict[str, object] = {
            k: v for k, v in (
                ("request_id", args.request_id), ("task", args.task),
                ("evidence_refs", list(args.evidence_ref) if args.evidence_ref else None),
                ("alias", args.alias), ("continue_workflow_id", args.continue_workflow_id),
            ) if v is not None
        }
        return _post_mcp_tool(args.url, load_secret_file(Path(args.token_file)), "invoke_specialist_code_auditor", tool_args)
    if args.cmd in ("specialist-result", "hq-ops-result", "hq-aule-result"):
        return _post_mcp_tool(args.url, load_secret_file(Path(args.token_file)), "get_specialist_result", {"workflow_id": args.workflow_id})
    if args.cmd in ("hq-ops-invoke", "hq-aule-invoke"):
        t_args: dict[str, object] = {
            "request_id": args.request_id, "job_id": args.job_id, "owner": args.owner,
            "heartbeat_age_s": args.heartbeat_age_s, "progress_age_s": args.progress_age_s,
            "stall_after_s": args.stall_after_s, "wait": not bool(args.no_wait),
            "include_explanation": bool(args.include_explanation),
        }
        tool_name = "invoke_specialist_hq_ops" if args.cmd == "hq-ops-invoke" else "invoke_specialist_hq_aule"
        return _post_mcp_tool(args.url, load_secret_file(Path(args.token_file)), tool_name, t_args)
    return None


def _register_serve_subcommand(sub: argparse._SubParsersAction) -> None:
    p_srv = sub.add_parser("serve", help="Run localhost Control Plane MCP/HTTP server + read-only HTML5 Gallery")
    p_srv.add_argument("--port", type=int, default=18785)
    p_srv.add_argument("--gallery-port", type=int, default=18786)
    p_srv.add_argument("--allow-cockpit-confirm", action="store_true", help="Solo-operator chat mode: allow cockpit-scoped MCP clients to submit confirm_approval and resume_paused_sprint calls.")
    for flag, default, help_text in _SERVE_STR_ARGS:
        p_srv.add_argument(flag, default=default, help=help_text)


def _resolve_serve_specialist_bridge(args: argparse.Namespace) -> SpecialistControlBridge | None:
    catalog_raw = str(getattr(args, "specialist_evidence_catalog", "") or "").strip()
    hq_pack_raw = str(getattr(args, "hq_ops_pack_file", "") or getattr(args, "hq_aule_pack_file", "") or "").strip()
    if not catalog_raw and not hq_pack_raw:
        return None
    tok_raw = str(getattr(args, "specialist_agent_token_file", "") or "").strip()
    if not tok_raw:
        raise RailViolation("missing_specialist_agent_token", "--specialist-agent-token-file is required when a specialist bridge flag is set")
    return build_specialist_bridge(
        catalog_path=Path(catalog_raw) if catalog_raw else None,
        hq_aule_pack_path=Path(hq_pack_raw) if hq_pack_raw else None,
        agent_url=str(getattr(args, "agent_url", "http://127.0.0.1:18790")),
        agent_token=load_secret_file(Path(tok_raw)),
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sov-control")
    sub = parser.add_subparsers(dest="cmd", required=True)
    _register_serve_subcommand(sub)
    _register_client_subcommands(sub)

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
    specialist_bridge = _resolve_serve_specialist_bridge(args)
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
    ctrl_srv = make_control_server(
        args.host, args.port, control=control, jobs=jobs, tokens=tokens, specialist_bridge=specialist_bridge,
    )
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
