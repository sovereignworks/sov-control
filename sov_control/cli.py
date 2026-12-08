"""CLI entrypoint for sov-control: serve (Control Plane + Gallery), mcp (stdio bridge), approve (human-only)."""
from __future__ import annotations

import argparse
import json
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path

from .clients import AgileRPCClient, BundleGallery, ContractInspector
from .hooks import trigger_systemd_loop
from .jobs import JobManager
from .mcp_server import (
    load_secret_file,
    load_tokens_file,
    make_control_server,
    make_gallery_server,
    run_stdio_mcp,
)
from .state_machine import ControlPlane


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sov-control")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_srv = sub.add_parser("serve", help="Run localhost Control Plane MCP/HTTP server + HTML5 Gallery")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=18785)
    p_srv.add_argument("--gallery-host", default="0.0.0.0")
    p_srv.add_argument("--gallery-port", type=int, default=18786)
    p_srv.add_argument("--gallery-base-url", default="http://sov-factory:18786")
    p_srv.add_argument("--state-dir", default="/var/lib/sovworks/control")
    p_srv.add_argument("--oracles-dir", default="/var/lib/sovworks/qa/oracles")
    p_srv.add_argument("--bundles-dir", default="/var/lib/sovworks/qa/bundles")
    p_srv.add_argument("--agile-url", default="http://127.0.0.1:18780")
    p_srv.add_argument("--agile-token-file", default="/etc/sovworks/agile_token_author")
    p_srv.add_argument("--agent-token-file", default="/etc/sovworks/agent_token_author")
    p_srv.add_argument("--tokens-file", default="/etc/sovworks/control_tokens.json")

    p_mcp = sub.add_parser("mcp", help="Stdio JSON-RPC 2.0 MCP bridge to sov-control")
    p_mcp.add_argument("--url", default="http://127.0.0.1:18785")
    p_mcp.add_argument("--token-file", required=True)

    p_app = sub.add_parser("approve", help="HUMAN-ONLY: confirm or reject a pending approval_id")
    p_app.add_argument("approval_id")
    p_app.add_argument("--decision", choices=("approve", "reject"), required=True)
    p_app.add_argument("--reviewer", default="mark")
    p_app.add_argument("--note", required=True)
    p_app.add_argument("--url", default="http://127.0.0.1:18785")
    p_app.add_argument("--token-file", default="/etc/sovworks/control_token_human")

    args = parser.parse_args(argv)
    if args.cmd == "mcp":
        return run_stdio_mcp(url=args.url, token=load_secret_file(Path(args.token_file)))

    if args.cmd == "approve":
        tok = load_secret_file(Path(args.token_file))
        req = urllib.request.Request(
            f"{args.url.rstrip('/')}/v1/confirm",
            data=json.dumps({
                "approval_id": args.approval_id,
                "decision": args.decision,
                "reviewer": args.reviewer,
                "note": args.note,
            }).encode("utf-8"),
            headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=30.0) as resp:
                print(resp.read().decode("utf-8"))
                return 0
        except urllib.error.HTTPError as exc:
            print(exc.read().decode("utf-8", errors="replace"), file=sys.stderr)
            return 1

    tokens = load_tokens_file(Path(args.tokens_file))
    agile = AgileRPCClient(args.agile_url, load_secret_file(Path(args.agile_token_file)))
    contracts = ContractInspector(Path(args.oracles_dir))
    gallery = BundleGallery(Path(args.bundles_dir), args.gallery_base_url)
    control = ControlPlane(
        state_dir=Path(args.state_dir),
        agile=agile,
        contracts=contracts,
        gallery=gallery,
        sprint_start_hook=trigger_systemd_loop,
    )
    jobs = JobManager(
        state_dir=Path(args.state_dir),
        control=control,
        agent_token_file=args.agent_token_file,
        agile_token_file=args.agile_token_file,
    )
    ctrl_srv = make_control_server(args.host, args.port, control=control, jobs=jobs, tokens=tokens)
    gal_srv = make_gallery_server(args.gallery_host, args.gallery_port, control=control, gallery=gallery, tokens=tokens)
    threading.Thread(target=gal_srv.serve_forever, daemon=True).start()
    print(f"[sov-control] MCP/API on {args.host}:{args.port}, HTML5 Gallery on {args.gallery_host}:{args.gallery_port}", flush=True)
    try:
        ctrl_srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        ctrl_srv.shutdown()
        gal_srv.shutdown()
    return 0
