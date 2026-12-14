"""Subprocess hooks for sov-living-oracle & systemd plus persisted pending-approval storage."""
from __future__ import annotations

import json
import re
import secrets
import subprocess
import sys
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from .models import (
    RailViolation,
    atomic_write_json,
    file_lock,
    now_utc,
    validate_execution_mode,
    validate_identifier,
    validate_loop_instance,
)

InitOracleHook = Callable[[dict[str, Any], Path, Path], dict[str, Any]]
AfterActionHook = Callable[[Path, str, Path | None, Path, Path | None], dict[str, Any]]
SprintStartHook = Callable[[str, str, Path], None]
DEFAULT_BINDINGS_DIR = Path("/var/lib/sovworks/control/bindings")


def write_execution_binding(
    bindings_dir: Path,
    loop_instance: str,
    *,
    program: str,
    sprint_id: str,
    contract_path: Path,
    contract_sha256: str = "",
    story_set_sha256: str = "",
    approved_by: str = "",
    execution_mode: str = "autonomous_sprint",
    stop_before_merge: bool = False,
) -> Path:
    """Atomically write the immutable approved sprint execution binding consumed by sov-run-loop/qa_runner."""
    inst = validate_loop_instance(loop_instance)
    mode = validate_execution_mode(execution_mode)
    dest = bindings_dir.resolve() / f"{inst}.json"
    record = {
        "schema_version": "sov.sprint.binding@1",
        "loop_instance": inst,
        "program": program,
        "sprint_id": sprint_id,
        "oracle_contract_path": str(contract_path.resolve()),
        "oracle_contract_sha256": contract_sha256,
        "story_set_sha256": story_set_sha256,
        "approved_by": approved_by,
        "execution_mode": mode,
        "stop_before_merge": bool(stop_before_merge),
        "bound_at": now_utc(),
    }
    atomic_write_json(dest, record, mode=0o644)
    return dest


def persist_program_binding(
    state_dir: Path, prog_path: Path, prog: dict[str, Any], *, code: str, sid: str, cpath: Path,
    contract_sha256: str, story_set_sha256: str, approved_by: str,
    execution_mode: str | None = None, stop_before_merge: bool | None = None,
) -> tuple[str, Path]:
    loop_inst = str(prog.get("loop_instance") or code.lower())
    mode = validate_execution_mode(execution_mode if execution_mode is not None else prog.get("execution_mode"))
    stop_flag = bool(stop_before_merge if stop_before_merge is not None else prog.get("stop_before_merge", False))
    bpath = write_execution_binding(
        state_dir / "bindings", loop_inst, program=code, sprint_id=sid, contract_path=cpath,
        contract_sha256=contract_sha256, story_set_sha256=story_set_sha256, approved_by=approved_by,
        execution_mode=mode, stop_before_merge=stop_flag,
    )
    prog["execution_binding_path"] = str(bpath)
    prog["execution_mode"] = mode
    prog["stop_before_merge"] = stop_flag
    if story_set_sha256:
        prog["approved_story_set_sha256"] = story_set_sha256
    atomic_write_json(prog_path, prog)
    return loop_inst, bpath


def run_loop_trigger_and_save(
    hook: SprintStartHook | None,
    prog_path: Path,
    load_prog: Callable[[], dict[str, Any]],
    loop_inst: str,
    sid: str,
    cpath: Path,
) -> str:
    """Invoke sprint_start_hook outside lock and persist honest launch status/warning onto program state."""
    warning = ""
    if hook is not None:
        try:
            hook(loop_inst, sid, cpath)
        except Exception as exc:  # noqa: BLE001
            warning = (str(exc).strip() or type(exc).__name__)[:300]
    with file_lock(prog_path):
        prog = load_prog()
        prog["last_loop_trigger_warning"] = warning
        prog["loop_launch_status"] = "failed" if warning else "launched"
        if not warning and prog.get("pending_intervention_resume_key"):
            prog["pending_intervention_resume_key"] = ""
        prog["updated_at"] = now_utc()
        atomic_write_json(prog_path, prog)
    return warning


def _ev_resume_key(ev: Any) -> str:
    if not isinstance(ev, dict) or ev.get("kind") != "intervention":
        return ""
    try:
        data = json.loads(str(ev.get("summary") or ""))
    except ValueError:
        return ""
    return str(data.get("resume_key") or "") if isinstance(data, dict) else ""


def _has_intervention_resume_key(agile: Any, story_id: str, resume_key: str) -> bool | None:
    if not resume_key:
        return False
    try:
        hist = agile.rpc("story_history", story_id=story_id) or {}
    except Exception:  # noqa: BLE001
        return None
    items = (hist.get("evidence") or []) if isinstance(hist, dict) else ()
    return any(_ev_resume_key(ev) == resume_key for ev in items)


def record_intervention_evidence(
    agile: Any,
    *,
    sprint: dict[str, Any],
    sprint_id: str,
    actor_id: str,
    mode: str,
    reason: str,
    resume_key: str = "",
) -> str | None:
    """Record idempotent story-linked `kind='intervention'` evidence on manual sprint resume."""
    try:
        stories = agile.rpc("list_sprint_stories", sprint_id=sprint_id) or []
    except Exception:  # noqa: BLE001
        return None
    story_ids = [str(s["id"]) for s in stories if isinstance(s, dict) and s.get("id")]
    if not story_ids:
        return None
    pause_tokens = set(re.split(r"[:\s,;()]+", str(sprint.get("pause_reason") or "")))
    target_sid = next((sid for sid in story_ids if sid in pause_tokens), "")
    if not target_sid:
        target_sid = next(
            (str(s["id"]) for s in stories if isinstance(s, dict) and s.get("id") and s.get("status") not in ("verified", "done")),
            story_ids[0],
        )
    already = _has_intervention_resume_key(agile, target_sid, resume_key)
    if already is None:
        return None
    if already:
        return target_sid
    payload: dict[str, Any] = {
        "event": "resume_paused_sprint", "sprint_id": sprint_id, "story_id": target_sid,
        "actor_id": actor_id, "mode": mode, "reason": reason[:200], "ts": now_utc(),
    }
    if resume_key:
        payload["resume_key"] = resume_key
    summary = json.dumps(payload, sort_keys=True)[:1000]
    try:
        agile.rpc("record_evidence", story_id=target_sid, kind="intervention", passed=True, summary=summary)
    except Exception:  # noqa: BLE001
        return None
    return target_sid


def _parse_last_json(stdout: str, code: str) -> dict[str, Any]:
    lines = [ln.strip() for ln in stdout.splitlines() if ln.strip()]
    if not lines:
        raise RailViolation(code, "Subprocess produced empty output.")
    try:
        data = json.loads(lines[-1])
    except ValueError as exc:
        raise RailViolation(code, f"Subprocess returned non-JSON output: {lines[-1][:200]}") from exc
    if not isinstance(data, dict):
        raise RailViolation(code, "Subprocess output was not a JSON object.")
    return data


def default_init_oracle(seed: dict[str, Any], contract_out: Path, html_out: Path) -> dict[str, Any]:
    seed_tmp = contract_out.with_suffix(".seed.json")
    atomic_write_json(seed_tmp, seed, mode=0o600)
    try:
        try:
            proc = subprocess.run(
                [
                    "/usr/local/bin/sov-living-oracle", "init", "--overwrite",
                    "--seed", str(seed_tmp), "--contract-out", str(contract_out), "--html-out", str(html_out),
                ],
                capture_output=True, text=True, timeout=60, check=False,
            )
        except (subprocess.TimeoutExpired, OSError) as exc:
            raise RailViolation("oracle_init_timeout", f"sov-living-oracle init failed: {exc}") from exc
        if proc.returncode != 0:
            raise RailViolation("oracle_init_failed", (proc.stderr or proc.stdout).strip()[:400])
        return _parse_last_json(proc.stdout, "oracle_init_invalid_output")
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
    try:
        ev_proc = subprocess.run(ev_cmd, capture_output=True, text=True, timeout=90, check=False)
    except (subprocess.TimeoutExpired, OSError) as exc:
        raise RailViolation("oracle_evaluate_failed", f"sov-living-oracle evaluate failed: {exc}") from exc
    eval_payload: dict[str, Any] = {"ok": ev_proc.returncode == 0}
    if ev_proc.stdout.strip():
        try:
            parsed = json.loads(ev_proc.stdout)
            if isinstance(parsed, dict):
                eval_payload = parsed
        except ValueError:
            eval_payload = {"ok": False, "raw": ev_proc.stdout[:300]}

    aa_cmd = ["/usr/local/bin/sov-living-oracle", "after-action", "--contract", str(contract_path), "--html-out", str(html_out)]
    if evidence_json and evidence_json.is_file():
        aa_cmd.extend(["--evidence-json", str(evidence_json), "--evidence-root", str(evidence_json.parent)])
    try:
        aa_proc = subprocess.run(aa_cmd, capture_output=True, text=True, timeout=60, check=False)
    except (subprocess.TimeoutExpired, OSError) as exc:
        raise RailViolation("after_action_timeout", f"sov-living-oracle after-action failed: {exc}") from exc
    if aa_proc.returncode != 0:
        raise RailViolation("after_action_render_failed", (aa_proc.stderr or aa_proc.stdout).strip()[:400])
    return {"evaluate": eval_payload, "after_action": _parse_last_json(aa_proc.stdout, "after_action_invalid_output")}


def _binding_matches(bpath: Path, sprint_id: str, contract_path: Path) -> bool:
    if not bpath.is_file():
        return False
    try:
        cur = json.loads(bpath.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return (
        isinstance(cur, dict)
        and cur.get("sprint_id") == sprint_id
        and cur.get("oracle_contract_path") == str(contract_path.resolve())
    )


def trigger_systemd_loop(
    loop_instance: str,
    sprint_id: str,
    contract_path: Path,
    *,
    bindings_dir: Path | None = None,
) -> None:
    """Default production hook: ensures matching binding exists on disk, then starts sovworks-loop@<instance>.service."""
    inst = validate_loop_instance(loop_instance)
    bdir = (bindings_dir or DEFAULT_BINDINGS_DIR).resolve()
    bpath = bdir / f"{inst}.json"
    if not _binding_matches(bpath, sprint_id, contract_path):
        write_execution_binding(bdir, inst, program=inst.upper(), sprint_id=sprint_id, contract_path=contract_path)
    unit = f"sovworks-loop@{inst}.service"
    proc = subprocess.run(["systemctl", "start", "--no-block", unit], check=False, capture_output=True, text=True, timeout=15)
    if proc.returncode != 0:
        raise RuntimeError(f"systemctl_start_failed:{unit}:{(proc.stderr or proc.stdout).strip()[:200]}")
    print(f"[sov-control] triggered {unit} for bound sprint {sprint_id} ({bpath})", file=sys.stderr)


class ApprovalStore:
    """0600 file-backed store for pending out-of-band human trust-gate approvals."""

    def __init__(self, approvals_dir: Path) -> None:
        self.approvals_dir = approvals_dir.resolve()

    def path_for(self, approval_id: str) -> Path:
        return self.approvals_dir / f"{validate_identifier(approval_id, 'approval_id')}.json"

    def create(self, payload: dict[str, Any], *, ttl_hours: int = 24) -> dict[str, Any]:
        aid = f"apr_{secrets.token_hex(8)}"
        rec = {
            **payload, "approval_id": aid, "status": "pending",
            "created_at": now_utc(), "expires_at": (datetime.now(UTC) + timedelta(hours=ttl_hours)).isoformat(),
        }
        atomic_write_json(self.path_for(aid), rec, mode=0o600)
        return rec

    def get(self, approval_id: str) -> dict[str, Any]:
        p = self.path_for(approval_id)
        if not p.is_file():
            raise RailViolation("approval_not_found", f"Approval request {approval_id} not found.")
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except ValueError as exc:
            raise RailViolation("approval_corrupt", f"Approval {approval_id} is malformed.") from exc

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
