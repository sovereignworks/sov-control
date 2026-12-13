"""Core data models, rail exceptions, strict validators, and atomic Living Oracle resolution."""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import tempfile
import urllib.parse
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

PHASE_INIT = "INIT"
PHASE_VISION = "VISION_NEGOTIATION"
PHASE_CHUNGUS = "CHUNGUS_READY"
PHASE_PRE_SPRINT = "PRE_SPRINT_REVIEW"
PHASE_RUNNING = "SPRINT_RUNNING"
PHASE_AFTER_ACTION = "AFTER_ACTION_REVIEW"
PHASE_REEVAL_DONE = "BACKLOG_REEVAL_DONE"

PHASE_ALLOWED_ACTIONS: dict[str, tuple[str, ...]] = {
    PHASE_INIT: ("register_program", "sync_program_state"),
    PHASE_VISION: ("lock_vision",),
    PHASE_CHUNGUS: ("run_chungus", "run_blueprint", "request_pillar_approval"),
    PHASE_PRE_SPRINT: ("run_blueprint", "request_pillar_approval", "generate_pre_sprint_preview", "request_sprint_approval"),
    PHASE_RUNNING: ("get_sprint_status", "resume_paused_sprint", "request_oracle_resolution", "build_after_action"),
    PHASE_AFTER_ACTION: ("run_blueprint", "request_pillar_approval", "request_oracle_resolution", "build_after_action", "submit_sprint_review"),
    PHASE_REEVAL_DONE: ("run_blueprint", "request_pillar_approval", "generate_pre_sprint_preview"),
}

BLUEPRINT_ALLOWED_PHASES: tuple[str, ...] = (
    PHASE_CHUNGUS,
    PHASE_PRE_SPRINT,
    PHASE_AFTER_ACTION,
    PHASE_REEVAL_DONE,
)
APPROVAL_PILLARS: tuple[str, ...] = ("functionality", "gui", "architecture")
EXECUTION_MODES: tuple[str, ...] = ("autonomous_sprint", "architect_direct")
PILLAR_SIGNOFF_PHASES: tuple[str, ...] = BLUEPRINT_ALLOWED_PHASES
DEFAULT_BLUEPRINT_FAMILY = "google"
DEFAULT_BLUEPRINT_MODEL = "gemini-4-neon-high"
ALLOWED_BLUEPRINT_FAMILIES: frozenset[str] = frozenset({"google", "anthropic", "openai", "xai", "meta"})
MAX_BLUEPRINT_FEEDBACK_CHARS = 4000

MUTABLE_ORACLE_KEYS = ("name", "detail", "check", "kind", "story_code")
VALID_CHUNGUS_SEQUENCES: tuple[tuple[str, ...], ...] = (
    ("backlog", "breakdown", "audit", "blueprint"),
    ("breakdown", "audit", "blueprint"),
    ("audit", "blueprint"),
    ("backlog", "breakdown", "audit"),
    ("breakdown", "audit"),
    ("audit",),
)

_PROG_RE = re.compile(r"^[A-Z0-9][A-Z0-9_-]{1,23}$")
_BUNDLE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,140}\.html$")
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$")
_REPO_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
_LOOP_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,39}$")
_BLUEPRINT_MODEL_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_DSN_CRED_RE = re.compile(r"(postgres(?:ql)?(?:\+\w+)?://[^:/@\s]+:)([^@\s]+)(@)")


class RailViolation(Exception):
    """Raised when a caller attempts an out-of-order or precondition-failing lifecycle action."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        current_phase: str = "",
        allowed_next_actions: tuple[str, ...] = (),
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.current_phase = current_phase
        self.allowed_next_actions = allowed_next_actions
        self.details = details or {}

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": False, "error": "rail_violation", "code": self.code, "message": self.message,
            "current_phase": self.current_phase, "allowed_next_actions": list(self.allowed_next_actions),
            "details": self.details,
        }


class AuthError(Exception):
    """Raised when bearer authentication or role scope authorization fails."""


def now_utc() -> str:
    return datetime.now(UTC).isoformat()


def canonical_sha256(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def validate_program_code(code: str) -> str:
    cleaned = str(code or "").strip().upper()
    if not _PROG_RE.match(cleaned) or "__" in cleaned:
        raise RailViolation("invalid_program_code", f"Invalid program code: {code!r}")
    return cleaned


def validate_bundle_name(name: str) -> str:
    cleaned = str(name or "").strip()
    if not _BUNDLE_RE.match(cleaned) or ".." in cleaned:
        raise RailViolation("invalid_bundle_name", f"Invalid HTML bundle filename: {name!r}")
    return cleaned


def validate_identifier(val: str, label: str = "id") -> str:
    cleaned = str(val or "").strip()
    if not _ID_RE.match(cleaned) or ".." in cleaned:
        raise RailViolation(f"invalid_{label}", f"Invalid {label}: {val!r}")
    return cleaned


def validate_repo_slug(slug: str) -> str:
    cleaned = str(slug or "").strip()
    if not _REPO_RE.match(cleaned) or ".." in cleaned:
        raise RailViolation("invalid_repo_slug", f"Invalid repository slug: {slug!r}")
    return cleaned


def validate_loop_instance(name: str) -> str:
    cleaned = str(name or "").strip().lower()
    if not _LOOP_RE.match(cleaned):
        raise RailViolation("invalid_loop_instance", f"Invalid loop instance: {name!r}")
    return cleaned


def validate_execution_mode(mode: str | None) -> str:
    cleaned = str(mode or "autonomous_sprint").strip()
    if cleaned not in EXECUTION_MODES:
        raise RailViolation("invalid_execution_mode", f"Invalid execution_mode: {mode!r}")
    return cleaned


def validate_blueprint_family(family: str) -> str:
    if not isinstance(family, str):
        raise RailViolation("invalid_blueprint_family", "Blueprint family must be a string.")
    cleaned = family.strip().lower()
    if cleaned not in ALLOWED_BLUEPRINT_FAMILIES:
        raise RailViolation(
            "invalid_blueprint_family",
            f"Unsupported blueprint family {family!r}; allowed: {sorted(ALLOWED_BLUEPRINT_FAMILIES)}.",
        )
    return cleaned


def validate_blueprint_model(model: str) -> str:
    if not isinstance(model, str):
        raise RailViolation("invalid_blueprint_model", "Blueprint model must be a string.")
    cleaned = model.strip()
    if not _BLUEPRINT_MODEL_RE.match(cleaned):
        raise RailViolation(
            "invalid_blueprint_model",
            f"Invalid blueprint model {model!r}; must match ^[a-z0-9][a-z0-9._-]{{0,63}}$.",
        )
    return cleaned


def validate_blueprint_feedback(feedback: str) -> str:
    if not isinstance(feedback, str):
        raise RailViolation("invalid_blueprint_feedback", "Blueprint human_feedback must be a string.")
    if "\x00" in feedback:
        raise RailViolation("invalid_blueprint_feedback", "Blueprint human_feedback must not contain NUL bytes.")
    cleaned = feedback.strip()
    if len(cleaned) > MAX_BLUEPRINT_FEEDBACK_CHARS:
        raise RailViolation(
            "invalid_blueprint_feedback",
            f"Blueprint human_feedback exceeds max length of {MAX_BLUEPRINT_FEEDBACK_CHARS} characters.",
        )
    return cleaned


def validate_pillars(pillars: Any, *, allow_none: bool = True) -> tuple[str, ...]:
    if pillars is None:
        if allow_none:
            return APPROVAL_PILLARS
        raise RailViolation("invalid_pillars", f"pillars must be an explicit non-empty list drawn from {list(APPROVAL_PILLARS)}.")
    if not isinstance(pillars, (list, tuple)) or not pillars:
        raise RailViolation("invalid_pillars", f"pillars must be a non-empty list drawn from {list(APPROVAL_PILLARS)}.")
    chosen: set[str] = set()
    for item in pillars:
        if not isinstance(item, str):
            raise RailViolation("invalid_pillars", f"Each pillar must be a string drawn from {list(APPROVAL_PILLARS)}.")
        cleaned = item.strip().lower()
        if cleaned not in APPROVAL_PILLARS:
            raise RailViolation("invalid_pillars", f"Unknown pillar {item!r}; allowed: {list(APPROVAL_PILLARS)}.")
        if cleaned in chosen:
            raise RailViolation("invalid_pillars", f"Duplicate pillar {cleaned!r} in pillars list.")
        chosen.add(cleaned)
    return tuple(p for p in APPROVAL_PILLARS if p in chosen)


def is_sha256_hex(val: Any) -> bool:
    return isinstance(val, str) and bool(_SHA256_HEX_RE.match(val))


def require_positive_int(val: Any, label: str) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or val < 1:
        raise RailViolation(f"invalid_{label}", f"Expected positive integer for {label}, got {val!r}.")
    return val


def sanitize_untrusted_text(text: str, *, max_len: int = 300) -> str:
    redacted = _DSN_CRED_RE.sub(r"\1***\3", str(text or ""))
    return redacted if len(redacted) <= max_len else redacted[:max_len] + "...<truncated>"


def validate_uat_url(url: str, allowed_hosts: tuple[str, ...]) -> str:
    cleaned = str(url or "").strip()
    if not cleaned:
        return ""
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise RailViolation("invalid_uat_url", f"Invalid UAT URL: {url!r}")
    if parsed.hostname.lower() not in {h.lower() for h in allowed_hosts}:
        raise RailViolation("uat_host_not_allowed", f"UAT host {parsed.hostname!r} is not in allowlist {list(allowed_hosts)}.")
    return cleaned


@contextmanager
def file_lock(path: Path) -> Iterator[None]:
    lock_path = path.with_suffix(path.suffix + ".lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open("a+", encoding="utf-8") as fh:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


def atomic_write_json(path: Path, payload: dict[str, Any], *, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(payload, indent=2) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def append_audit_jsonl(audit_path: Path, record: dict[str, Any]) -> None:
    audit_path.parent.mkdir(parents=True, exist_ok=True)
    entry = {"timestamp_utc": now_utc(), **record}
    line = json.dumps(entry, ensure_ascii=False) + "\n"
    with file_lock(audit_path):
        fd = os.open(audit_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o640)
        with os.fdopen(fd, "a", encoding="utf-8") as handle:
            handle.write(line)
            handle.flush()
            os.fsync(handle.fileno())


def amendment_digest(amd: dict[str, Any]) -> str:
    return canonical_sha256({
        "amendment_id": str(amd.get("amendment_id") or ""),
        "oracle_id": str(amd.get("oracle_id") or ""),
        "action": str(amd.get("action") or ""),
        "direction": str(amd.get("direction") or ""),
        "before": amd.get("before"),
        "after": amd.get("after"),
        "reason": str(amd.get("reason") or ""),
        "evidence": str(amd.get("evidence") or ""),
    })


def list_pending_amendments(contract: dict[str, Any]) -> list[dict[str, Any]]:
    """Authoritative Living Oracle pending-review filter (matches sov-qa anti-gaming gate)."""
    raw = contract.get("amendments")
    if not isinstance(raw, list):
        return []
    return [a for a in raw if isinstance(a, dict) and bool(a.get("needs_human_review")) and not a.get("reviewed_at")]


def resolve_oracle_amendment_in_file(
    contract_path: Path,
    *,
    amendment_id: str,
    expected_digest: str,
    decision: str,
    reviewer: str,
    note: str,
) -> dict[str, Any]:
    """Atomically resolve a pending Living Oracle amendment after verifying its exact content digest."""
    dec = decision.strip().lower()
    if dec not in ("approve", "reject"):
        raise RailViolation("invalid_decision", "Decision must be 'approve' or 'reject'")
    if not reviewer.strip() or not note.strip():
        raise RailViolation("missing_reviewer_or_note", "Human reviewer and note are required")

    with file_lock(contract_path):
        if not contract_path.is_file():
            raise RailViolation("contract_not_found", f"Contract not found: {contract_path.name}")
        try:
            contract = json.loads(contract_path.read_text(encoding="utf-8"))
        except ValueError as exc:
            raise RailViolation("invalid_contract", f"Malformed contract JSON: {contract_path.name}") from exc
        if not isinstance(contract, dict) or not isinstance(contract.get("oracles"), list):
            raise RailViolation("invalid_contract", f"Malformed contract: {contract_path.name}")
        amds = contract.get("amendments")
        if not isinstance(amds, list):
            raise RailViolation("amendment_not_found", f"Amendment {amendment_id} not found")
        target = next((a for a in amds if isinstance(a, dict) and a.get("amendment_id") == amendment_id), None)
        if target is None:
            raise RailViolation("amendment_not_found", f"Amendment {amendment_id} not found")
        if not target.get("needs_human_review") or target.get("reviewed_at"):
            raise RailViolation("amendment_already_resolved", f"Amendment {amendment_id} is not pending review")
        if amendment_digest(target) != expected_digest:
            raise RailViolation("amendment_changed_since_request", f"Amendment {amendment_id} changed since approval was requested.")

        act = str(target.get("action") or "").lower()
        oid = str(target.get("oracle_id") or "")
        oracles: list[dict[str, Any]] = contract["oracles"]
        live_oracle = next((o for o in oracles if isinstance(o, dict) and o.get("id") == oid), None)

        reviewed_at = now_utc()
        if dec == "approve":
            if act not in ("amend", "deprecate"):
                raise RailViolation("unsupported_amendment_action", f"Cannot approve unsupported action {act!r}; reject it instead.")
            if live_oracle is None:
                raise RailViolation("oracle_not_found", f"Target oracle {oid} missing from contract")
            raw_after = target.get("after")
            after: dict[str, Any] = raw_after if isinstance(raw_after, dict) else {}
            new_ver = int(contract.get("version") or 1) + 1
            if act == "deprecate":
                live_oracle["status"] = "deprecated"
            else:
                for key in MUTABLE_ORACLE_KEYS:
                    if key in after:
                        live_oracle[key] = after[key]
            live_oracle["last_modified_version"] = new_ver
            contract["version"] = new_ver
            target["to_version"] = new_ver
            target["status"] = "approved"
        else:
            target["status"] = "rejected"

        target["reviewed_at"] = reviewed_at
        target["reviewed_by"] = reviewer.strip()
        target["review_decision"] = dec
        target["review_note"] = note.strip()[:500]
        atomic_write_json(contract_path, contract)
        remaining = list_pending_amendments(contract)
        return {
            "ok": True, "amendment_id": amendment_id, "oracle_id": oid, "decision": dec,
            "contract_version": int(contract.get("version") or 1),
            "remaining_pending_amendments": len(remaining), "reviewed_at": reviewed_at,
        }


def proc_start_ticks(pid: int) -> int | None:
    try:
        raw = Path(f"/proc/{pid}/stat").read_text(encoding="ascii", errors="ignore")
        idx = raw.rfind(")")
        parts = raw[idx + 2 :].split() if idx >= 0 else []
        return int(parts[19]) if len(parts) > 19 and parts[0] != "Z" else None
    except (OSError, ValueError):
        return None


def owner_alive(rec: dict[str, Any]) -> bool:
    pid, expected = rec.get("owner_pid"), rec.get("owner_start_ticks")
    return isinstance(pid, int) and pid > 0 and isinstance(expected, int) and proc_start_ticks(pid) == expected
