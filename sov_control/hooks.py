"""Subprocess hooks for sov-living-oracle & systemd plus persisted pending-approval storage."""
from __future__ import annotations

import json
import secrets
import subprocess
import sys
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from .models import RailViolation, atomic_write_json, now_utc, validate_identifier

InitOracleHook = Callable[[dict[str, Any], Path, Path], dict[str, Any]]
AfterActionHook = Callable[[Path, str, Path | None, Path, Path | None], dict[str, Any]]
SprintStartHook = Callable[[str, str, Path], None]


def default_init_oracle(seed: dict[str, Any], contract_out: Path, html_out: Path) -> dict[str, Any]:
    seed_tmp = contract_out.with_suffix(".seed.json")
    atomic_write_json(seed_tmp, seed, mode=0o600)
    try:
        proc = subprocess.run(
            [
                "/usr/local/bin/sov-living-oracle", "init", "--overwrite",
                "--seed", str(seed_tmp),
                "--contract-out", str(contract_out),
                "--html-out", str(html_out),
            ],
            capture_output=True, text=True, timeout=60, check=False,
        )
        if proc.returncode != 0:
            raise RailViolation("oracle_init_failed", (proc.stderr or proc.stdout).strip()[:400])
        return json.loads(proc.stdout.strip().splitlines()[-1])
    finally:
        seed_tmp.unlink(missing_ok=True)


def default_after_action(
    contract_path: Path,
    uat_url: str,
    uat_auth_file: Path | None,
    html_out: Path,
    evidence_json: Path | None,
) -> dict[str, Any]:
    ev_cmd = ["/usr/local/bin/sov-living-oracle", "evaluate", "--contract", str(contract_path), "--uat-url", uat_url]
    if uat_auth_file and uat_auth_file.is_file():
        ev_cmd.extend(["--uat-auth-file", str(uat_auth_file)])
    ev_proc = subprocess.run(ev_cmd, capture_output=True, text=True, timeout=90, check=False)
    eval_payload: dict[str, Any] = {}
    if ev_proc.stdout.strip():
        try:
            eval_payload = json.loads(ev_proc.stdout)
        except ValueError:
            eval_payload = {"ok": False, "raw": ev_proc.stdout[:300]}

    aa_cmd = ["/usr/local/bin/sov-living-oracle", "after-action", "--contract", str(contract_path), "--html-out", str(html_out)]
    if evidence_json and evidence_json.is_file():
        aa_cmd.extend(["--evidence-json", str(evidence_json), "--evidence-root", str(evidence_json.parent)])
    aa_proc = subprocess.run(aa_cmd, capture_output=True, text=True, timeout=60, check=False)
    if aa_proc.returncode != 0:
        raise RailViolation("after_action_render_failed", (aa_proc.stderr or aa_proc.stdout).strip()[:400])
    return {"evaluate": eval_payload, "after_action": json.loads(aa_proc.stdout.strip().splitlines()[-1])}


def trigger_systemd_loop(program: str, sprint_id: str, contract_path: Path) -> None:
    """Default production hook: starts sovworks-loop@<program>.service non-blockingly."""
    unit = f"sovworks-loop@{program.lower()}.service"
    subprocess.run(["systemctl", "start", "--no-block", unit], check=False, capture_output=True, text=True, timeout=15)
    print(f"[sov-control] triggered {unit} for sprint {sprint_id} ({contract_path.name})", file=sys.stderr)


class ApprovalStore:
    """0600 file-backed store for pending out-of-band human trust-gate approvals."""

    def __init__(self, approvals_dir: Path) -> None:
        self.approvals_dir = approvals_dir.resolve()

    def path_for(self, approval_id: str) -> Path:
        return self.approvals_dir / f"{validate_identifier(approval_id, 'approval_id')}.json"

    def create(self, payload: dict[str, Any], *, ttl_hours: int = 24) -> dict[str, Any]:
        aid = f"apr_{secrets.token_hex(8)}"
        rec = {
            **payload,
            "approval_id": aid,
            "status": "pending",
            "created_at": now_utc(),
            "expires_at": (datetime.now(UTC) + timedelta(hours=ttl_hours)).isoformat(),
        }
        atomic_write_json(self.path_for(aid), rec, mode=0o600)
        return rec

    def get(self, approval_id: str) -> dict[str, Any]:
        p = self.path_for(approval_id)
        if not p.is_file():
            raise RailViolation("approval_not_found", f"Approval request {approval_id} not found.")
        return json.loads(p.read_text(encoding="utf-8"))

    def list_pending(self, program: str | None = None) -> list[dict[str, Any]]:
        if not self.approvals_dir.is_dir():
            return []
        now = datetime.now(UTC)
        out: list[dict[str, Any]] = []
        for p in sorted(self.approvals_dir.glob("*.json")):
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if data.get("status") != "pending":
                continue
            if program and data.get("program") != program:
                continue
            exp = str(data.get("expires_at") or "")
            if exp and datetime.fromisoformat(exp) < now:
                continue
            out.append(data)
        return out
