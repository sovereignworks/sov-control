"""Subprocess hooks for sov-living-oracle & systemd plus persisted pending-approval storage."""
from __future__ import annotations

import hashlib
import json
import re
import secrets
import subprocess
import sys
import tomllib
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
    validate_uat_url,
)

InitOracleHook = Callable[[dict[str, Any], Path, Path], dict[str, Any]]
AfterActionHook = Callable[[Path, str, Path | None, Path, Path | None], dict[str, Any]]
SprintStartHook = Callable[[str, str, Path], None]
DEFAULT_BINDINGS_DIR = Path("/var/lib/sovworks/control/bindings")
_BRANCH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$")
_LIVE_DEPLOY_MARKERS = ("sov-deploy-app", "sov-deploy", "sov-apps")
_ISOLATED_UAT_HOSTS = ("127.0.0.1", "localhost")


def _load_trusted_deploy_toml(dep_raw: str, branch: str) -> tuple[str, str]:
    dep_path = Path(dep_raw)
    if not dep_path.is_absolute() or not dep_path.is_file() or dep_path.is_symlink():
        raise RailViolation("invalid_deploy_config_path", f"deploy_config_path must be an existing regular absolute file: {dep_raw!r}")
    raw_bytes = dep_path.read_bytes()
    data = tomllib.loads(raw_bytes.decode("utf-8"))
    for label in ("deploy_cmd", "smoke_cmd"):
        if not isinstance(cmd := data.get(label), list) or not cmd or not all(isinstance(x, str) for x in cmd):
            raise RailViolation("invalid_deploy_config", f"Trusted deploy config missing valid {label}.")
        if branch != "main" and any(m in str(part).lower() for part in cmd for m in _LIVE_DEPLOY_MARKERS):
            raise RailViolation("live_deploy_forbidden_in_isolated_mode", f"Isolated deploy config {label} cannot target live deploy/sov-apps.")
    return str(dep_path.resolve()), hashlib.sha256(raw_bytes).hexdigest()


def _validate_expires_at(expires_at: str) -> str:
    exp_raw = str(expires_at or "").strip()
    if exp_raw and datetime.fromisoformat(exp_raw) <= datetime.now(UTC):
        raise RailViolation("binding_already_expired", f"expires_at must be in the future: {exp_raw!r}")
    return exp_raw


def validate_trial_isolation(
    *, base_branch: str = "main", deploy_config_path: str = "", uat_url: str = "",
    expires_at: str = "", allowed_uat_hosts: tuple[str, ...] = ("sov-apps", "127.0.0.1", "localhost"),
) -> dict[str, str]:
    """Validate optional per-sprint isolated base_branch + trusted host-side deploy config + disposable UAT."""
    branch = str(base_branch or "main").strip()
    if not _BRANCH_RE.match(branch) or ".." in branch or branch.endswith(("/", ".lock")):
        raise RailViolation("invalid_base_branch", f"Invalid base_branch: {branch!r}")
    clean_uat = validate_uat_url(uat_url, _ISOLATED_UAT_HOSTS if branch != "main" else allowed_uat_hosts) if str(uat_url or "").strip() else ""
    dep_raw, exp_raw = str(deploy_config_path or "").strip(), _validate_expires_at(expires_at)
    if branch != "main" and (not dep_raw or not clean_uat):
        raise RailViolation("isolated_trial_incomplete", "Non-main base_branch requires both trusted deploy_config_path and disposable uat_url.")
    out: dict[str, str] = {"base_branch": branch, **({"uat_url": clean_uat} if clean_uat else {}), **({"binding_expires_at": exp_raw} if exp_raw else {})}
    if dep_raw:
        out["deploy_config_path"], out["deploy_config_sha256"] = _load_trusted_deploy_toml(dep_raw, branch)
    return out


def verify_pinned_deploy_config(rec: dict[str, Any]) -> None:
    """Re-verify trusted host-side deploy config SHA-256 at confirm_approval time (fail closed)."""
    dep_raw = str(rec.get("deploy_config_path") or "").strip()
    want_sha = str(rec.get("deploy_config_sha256") or "").strip()
    branch = str(rec.get("base_branch") or "main").strip()
    if branch != "main" and (not dep_raw or not want_sha or not str(rec.get("uat_url") or "").strip()):
        raise RailViolation("isolated_trial_incomplete", "Isolated sprint approval missing pinned deploy_config_path, digest, or uat_url.")
    if not dep_raw:
        return
    checked = validate_trial_isolation(base_branch=branch, deploy_config_path=dep_raw, uat_url=str(rec.get("uat_url") or ""))
    if checked["deploy_config_sha256"] != want_sha:
        raise RailViolation("deploy_config_tampered", "Trusted deploy config changed since sprint approval was requested.")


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
    base_branch: str = "main",
    enable_phase3_recovery: bool = False,
    deploy_config_path: str = "",
    deploy_config_sha256: str = "",
    uat_url: str = "",
    expires_at: str = "",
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
        "base_branch": str(base_branch or "main"),
        "enable_phase3_recovery": bool(enable_phase3_recovery),
        **({"deploy_config_path": deploy_config_path, "deploy_config_sha256": deploy_config_sha256} if deploy_config_path else {}),
        **({"uat_url": uat_url} if uat_url else {}),
        **({"expires_at": expires_at} if expires_at else {}),
        "bound_at": now_utc(),
    }
    atomic_write_json(dest, record, mode=0o644)
    return dest


def read_program_binding(prog: dict[str, Any], *, expected_sprint_id: str = "") -> dict[str, Any]:
    """Read the active program's persisted execution binding; fail closed if recorded path is missing/corrupt."""
    raw = str(prog.get("execution_binding_path") or "").strip()
    if not raw:
        return {}
    if not (bp := Path(raw)).is_file():
        raise RailViolation("execution_binding_missing_or_corrupt", f"Approved execution binding missing: {bp.name}")
    try:
        data = json.loads(bp.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise RailViolation("execution_binding_missing_or_corrupt", f"Approved execution binding unreadable: {bp.name}") from exc
    if not isinstance(data, dict) or (expected_sprint_id and str(data.get("sprint_id") or "") != expected_sprint_id):
        raise RailViolation("execution_binding_missing_or_corrupt", "Approved execution binding does not match active sprint.")
    if str(data.get("base_branch") or "main").strip() != "main" and not str(data.get("uat_url") or "").strip():
        raise RailViolation("isolated_trial_incomplete", "Isolated execution binding is missing disposable uat_url.")
    return data


def load_verified_resume_binding(prog: dict[str, Any], *, expected_sprint_id: str) -> dict[str, Any]:
    """Read and re-verify the active sprint's approved binding before any Agile resume side effects."""
    cur_bind = read_program_binding(prog, expected_sprint_id=expected_sprint_id)
    if cur_bind:
        verify_pinned_deploy_config(cur_bind)
    return cur_bind


def persist_program_binding(
    state_dir: Path, prog_path: Path, prog: dict[str, Any], *, code: str, sid: str, cpath: Path,
    contract_sha256: str, story_set_sha256: str, approved_by: str,
    execution_mode: str | None = None, stop_before_merge: bool | None = None,
    base_branch: str = "main", enable_phase3_recovery: bool = False,
    deploy_config_path: str = "", deploy_config_sha256: str = "", uat_url: str = "", expires_at: str = "",
    base_binding: dict[str, Any] | None = None,
) -> tuple[str, Path]:
    loop_inst = str(prog.get("loop_instance") or code.lower())
    mode = validate_execution_mode(execution_mode if execution_mode is not None else prog.get("execution_mode"))
    stop_flag = bool(stop_before_merge if stop_before_merge is not None else prog.get("stop_before_merge", False))
    bb = base_binding or {}
    bpath = write_execution_binding(
        state_dir / "bindings", loop_inst, program=code, sprint_id=sid, contract_path=cpath,
        contract_sha256=contract_sha256, story_set_sha256=story_set_sha256, approved_by=approved_by,
        execution_mode=mode, stop_before_merge=stop_flag,
        base_branch=str(bb.get("base_branch") or base_branch),
        enable_phase3_recovery=bool(bb.get("enable_phase3_recovery", enable_phase3_recovery)),
        deploy_config_path=str(bb.get("deploy_config_path") or deploy_config_path),
        deploy_config_sha256=str(bb.get("deploy_config_sha256") or deploy_config_sha256),
        uat_url=str(bb.get("uat_url") or uat_url), expires_at=str(bb.get("expires_at") or expires_at),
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
