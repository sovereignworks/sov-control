"""Deterministic event-driven routine PR handoff and check/repair dispatch over control_jobs."""
from __future__ import annotations

import dataclasses
import hashlib
import json
import re
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .models import (
    ALLOWED_BLUEPRINT_FAMILIES,
    RailViolation,
    append_audit_jsonl,
    atomic_write_json,
    file_lock,
    now_utc,
    validate_identifier,
)

VALID_EVENT_KINDS = frozenset({"pr_handoff", "check_completed", "repair_pushed", "approval_recorded", "pr_updated"})
HOLD_LABELS = frozenset({
    "hold", "do-not-merge", "wip", "needs-human-decision",
    "production-rollout", "paid-run", "policy-change", "permissions-change", "irreversible",
})
ROUTABLE_ACTIONS = frozenset({"ci_failed_routed", "changes_requested_routed", "conflict_routed", "behind_routed"})
_SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
_BRANCH_RE = re.compile(r"^[A-Za-z0-9._/-]{1,120}$")
_REPO_FULL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}/[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")


@dataclasses.dataclass(frozen=True)
class RoutinePRBinding:
    """Authorized single-PR scope bound to approved design, repo/base/head, checks, and owner."""

    binding_id: str
    design_approval_ref: str
    repo: str
    pr_number: int
    base_ref: str
    head_sha: str
    required_ci_checks: tuple[str, ...]
    author_family: str = "google"
    engineering_owner: str = "neon"
    use_merge_queue: bool = False


@dataclasses.dataclass(frozen=True)
class RoutinePREvent:
    """Normalized PR handoff, check completion, approval, or repair-push event."""

    event_id: str
    event_kind: str
    repo: str
    pr_number: int
    head_sha: str
    base_ref: str
    draft: bool = False
    hold_labels: tuple[str, ...] = ()


def _validate_target_fields(repo: str, pr_number: int, head_sha: str, base_ref: str) -> tuple[str, int, str, str]:
    clean_repo = str(repo or "").strip()
    if not _REPO_FULL_RE.fullmatch(clean_repo):
        raise RailViolation("invalid_repo_slug", f"Expected owner/repo slug, got {repo!r}")
    if not isinstance(pr_number, int) or isinstance(pr_number, bool) or pr_number < 1:
        raise RailViolation("invalid_pr_number", f"PR number must be positive int, got {pr_number!r}")
    clean_sha = str(head_sha or "").strip().lower()
    if not _SHA40_RE.fullmatch(clean_sha):
        raise RailViolation("invalid_head_sha", f"Expected 40-hex SHA, got {head_sha!r}")
    clean_base = str(base_ref or "").strip()
    if not _BRANCH_RE.fullmatch(clean_base) or ".." in clean_base:
        raise RailViolation("invalid_base_ref", f"Invalid base branch: {base_ref!r}")
    return clean_repo, pr_number, clean_sha, clean_base


def _validate_binding(binding: RoutinePRBinding) -> dict[str, Any]:
    bid = validate_identifier(binding.binding_id, "binding_id")
    design_ref = str(binding.design_approval_ref or "").strip()
    if not design_ref or len(design_ref) > 128:
        raise RailViolation("missing_design_approval_ref", "design_approval_ref is required.")
    repo, pr_num, sha, base = _validate_target_fields(binding.repo, binding.pr_number, binding.head_sha, binding.base_ref)
    fam = str(binding.author_family or "").strip().lower()
    if fam not in ALLOWED_BLUEPRINT_FAMILIES:
        raise RailViolation("invalid_author_family", f"Unsupported author_family: {binding.author_family!r}")
    checks = tuple(dict.fromkeys(str(c or "").strip() for c in binding.required_ci_checks if str(c or "").strip()))
    if not checks or len(checks) != len(binding.required_ci_checks):
        raise RailViolation("invalid_required_ci_checks", "required_ci_checks must be non-empty unique names.")
    ts = now_utc()
    return {
        "schema_version": "sov.routine_pr_binding@1", "binding_id": bid, "design_approval_ref": design_ref,
        "repo": repo, "pr_number": pr_num, "base_ref": base, "head_sha": sha,
        "required_ci_checks": list(checks), "author_family": fam,
        "engineering_owner": validate_identifier(binding.engineering_owner, "engineering_owner"),
        "use_merge_queue": bool(binding.use_merge_queue), "active": True, "revoked_reason": "",
        "seen_event_ids": [], "routed_repairs": {}, "last_reconcile": None, "event_history": [],
        "created_at": ts, "updated_at": ts,
    }


def _validate_event(ev: RoutinePREvent) -> dict[str, Any]:
    eid = validate_identifier(ev.event_id, "event_id")
    kind = str(ev.event_kind or "").strip().lower()
    if kind not in VALID_EVENT_KINDS:
        raise RailViolation("invalid_event_kind", f"Unsupported event_kind: {ev.event_kind!r}")
    repo, pr_num, sha, base = _validate_target_fields(ev.repo, ev.pr_number, ev.head_sha, ev.base_ref)
    holds = sorted({str(lb).strip().lower() for lb in ev.hold_labels if str(lb).strip().lower() in HOLD_LABELS})
    return {"event_id": eid, "event_kind": kind, "repo": repo, "pr_number": pr_num, "head_sha": sha, "base_ref": base, "draft": bool(ev.draft), "hold_labels": holds}


def routine_pr_workflow_id(binding_id: str, event_id: str, head_sha: str) -> str:
    return f"rpr_{hashlib.sha256(f'routine-pr:{binding_id}:{event_id}:{head_sha}'.encode()).hexdigest()[:24]}"


def default_sov_qa_reconciler(
    *, python_bin: str = "/opt/sovworks/workflow-venv/bin/python", github_token_file: str = "/etc/sovworks/github_token_neon",
    merge_token_file: str = "/etc/sovworks/github_token_merge", state_dir: str = "/var/lib/sovworks/qa/routine_prs", timeout_s: float = 660.0,
) -> Callable[[dict[str, Any]], dict[str, Any]]:
    """Invoke sov_qa.routine_pr for one bound target (no deploy, no bulk scan)."""

    def _run(binding: dict[str, Any]) -> dict[str, Any]:
        cmd = [
            python_bin, "-m", "sov_qa.routine_pr", "--repo", str(binding["repo"]), "--pr", str(binding["pr_number"]),
            "--base-ref", str(binding["base_ref"]), "--author-family", str(binding["author_family"]),
            "--engineering-owner", str(binding["engineering_owner"]), "--github-token-file", github_token_file,
            "--merge-token-file", merge_token_file, "--state-dir", state_dir,
            *[a for chk in binding["required_ci_checks"] for a in ("--required-ci", str(chk))],
            *(["--use-merge-queue"] if binding.get("use_merge_queue") else []),
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=timeout_s)
        try:
            parsed = json.loads((proc.stdout or "").strip() or "{}")
        except ValueError:
            parsed = {}
        if isinstance(parsed, dict) and parsed.get("action"):
            return {**parsed, "deploy_skipped": True}
        return {"ok": False, "action": "held", "reason": f"reconciler_exit_{proc.returncode}", "merged": False, "deploy_skipped": True, "stderr": (proc.stderr or "")[-500:]}

    return _run


class RoutinePREventController:
    """Deterministic event-driven dispatcher binding assigned PRs to existing control_jobs queue."""

    def __init__(
        self, *, state_dir: Path, audit_path: Path,
        reconciler: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
        repair_router: Callable[[dict[str, Any]], None] | None = None,
        enqueue_fn: Callable[[str, str, str], str] | None = None,
    ) -> None:
        self.root = state_dir / "routine_pr_bindings"
        self.root.mkdir(parents=True, exist_ok=True)
        self.audit_path, self.reconciler, self.repair_router, self.enqueue_fn = audit_path, reconciler or default_sov_qa_reconciler(), repair_router, enqueue_fn

    def _path(self, binding_id: str) -> Path:
        return self.root / f"{validate_identifier(binding_id, 'binding_id')}.json"

    def _lock(self, binding_id: str) -> Path:
        return self.root / f"{validate_identifier(binding_id, 'binding_id')}.lock"

    def _read(self, binding_id: str) -> dict[str, Any]:
        p = self._path(binding_id)
        if not p.is_file():
            raise RailViolation("routine_pr_binding_not_found", f"Unknown binding: {binding_id}")
        return json.loads(p.read_text(encoding="utf-8"))

    def _lookup_binding_id(self, repo: str, pr_number: int) -> str:
        idx = self.root / "_pr_index.json"
        data = json.loads(idx.read_text(encoding="utf-8")) if idx.is_file() else {}
        return str(data.get(f"{repo.lower()}#{int(pr_number)}") or "") if isinstance(data, dict) else ""

    def _record_event(self, rec: dict[str, Any], ev: dict[str, Any], status: str, reason: str) -> None:
        ts = now_utc()
        rec["event_history"] = [*list(rec.get("event_history") or []), {"ts": ts, "event_id": ev["event_id"], "kind": ev["event_kind"], "head_sha": ev["head_sha"], "status": status, "reason": reason}][-50:]
        rec["updated_at"] = ts
        atomic_write_json(self._path(rec["binding_id"]), rec)
        append_audit_jsonl(self.audit_path, {"event": "routine_pr_event", "binding_id": rec["binding_id"], "event_id": ev["event_id"], "status": status, "reason": reason})

    def register_assigned_pr_handoff(self, binding: RoutinePRBinding, *, event_id: str | None = None) -> dict[str, Any]:
        """Bind one authorized PR at normal handoff and dispatch initial reconciliation."""
        rec = _validate_binding(binding)
        bid = rec["binding_id"]
        with file_lock(self.root / "_index.lock"), file_lock(self._lock(bid)):
            if self._path(bid).exists():
                raise RailViolation("routine_pr_binding_exists", f"Binding {bid} already exists.")
            idx_p = self.root / "_pr_index.json"
            idx = json.loads(idx_p.read_text(encoding="utf-8")) if idx_p.is_file() else {}
            idx[f"{rec['repo'].lower()}#{int(rec['pr_number'])}"] = bid
            atomic_write_json(self._path(bid), rec)
            atomic_write_json(idx_p, idx)
            append_audit_jsonl(self.audit_path, {"event": "routine_pr_bound", "binding_id": bid, "design_approval_ref": rec["design_approval_ref"], "repo": rec["repo"], "pr_number": rec["pr_number"]})
        return self.ingest_pr_event(RoutinePREvent(event_id=event_id or f"handoff_{bid}", event_kind="pr_handoff", repo=rec["repo"], pr_number=rec["pr_number"], head_sha=rec["head_sha"], base_ref=rec["base_ref"]))

    def revoke_binding(self, binding_id: str, *, reason: str = "scope_revoked") -> dict[str, Any]:
        """Revoke scope so subsequent events fail closed without review or merge."""
        bid = validate_identifier(binding_id, "binding_id")
        with file_lock(self._lock(bid)):
            rec = self._read(bid)
            rec.update({"active": False, "revoked_reason": str(reason or "scope_revoked").strip()[:200], "updated_at": now_utc()})
            atomic_write_json(self._path(bid), rec)
            append_audit_jsonl(self.audit_path, {"event": "routine_pr_revoked", "binding_id": bid, "reason": rec["revoked_reason"]})
            return rec

    def get_target_status(self, binding_id: str) -> dict[str, Any]:
        """Authoritative readback of bound target, last reconciliation, and routed repairs."""
        rec = self._read(binding_id)
        last = rec.get("last_reconcile") or {}
        return {
            **{k: rec[k] for k in ("binding_id", "design_approval_ref", "repo", "pr_number", "base_ref", "head_sha", "author_family", "engineering_owner")},
            "active": bool(rec["active"]), "revoked_reason": str(rec.get("revoked_reason") or ""),
            "required_ci_checks": list(rec["required_ci_checks"]), "merged": bool(last.get("merged")),
            "merge_sha": str(last.get("merge_sha") or ""), "deploy_skipped": True,
            "last_reconcile": last or None, "routed_repairs": dict(rec.get("routed_repairs") or {}),
            "event_history": list(rec.get("event_history") or []),
        }

    def _event_block_reason(self, rec: dict[str, Any], ev: dict[str, Any]) -> tuple[str, str] | None:
        if not rec.get("active"):
            return "blocked", "scope_revoked"
        if ev["draft"]:
            return "held", "pr_is_draft"
        if ev["hold_labels"]:
            return "held", f"hold_label_present:{','.join(ev['hold_labels'])}"
        if ev["base_ref"] != rec["base_ref"]:
            return "held", f"base_ref_mismatch:{ev['base_ref']}!={rec['base_ref']}"
        return None

    def ingest_pr_event(self, event: RoutinePREvent) -> dict[str, Any]:
        """Validate event against bound scope, deduplicate, and dispatch via control_jobs queue."""
        ev = _validate_event(event)
        if not (bid := self._lookup_binding_id(ev["repo"], ev["pr_number"])):
            return {"dispatched": False, "reason": "unbound_pr", "repo": ev["repo"], "pr_number": ev["pr_number"], "deploy_skipped": True}
        with file_lock(self._lock(bid)):
            rec = self._read(bid)
            if ev["event_id"] in rec.get("seen_event_ids", []):
                return {"dispatched": False, "binding_id": bid, "reason": "duplicate_event", "event_id": ev["event_id"], "deploy_skipped": True}
            rec["seen_event_ids"] = [*list(rec.get("seen_event_ids") or []), ev["event_id"]][-200:]
            if (blk := self._event_block_reason(rec, ev)) is not None:
                self._record_event(rec, ev, blk[0], blk[1])
                return {"dispatched": False, "binding_id": bid, "reason": blk[1], "deploy_skipped": True}
            rev_changed = ev["head_sha"] != rec["head_sha"]
            rec["head_sha"] = ev["head_sha"]
            self._record_event(rec, ev, "dispatched", "revision_changed" if rev_changed else ev["event_kind"])
        if self.enqueue_fn is not None:
            wf_id = self.enqueue_fn(bid, ev["event_id"], ev["head_sha"])
            return {"dispatched": True, "queued": True, "binding_id": bid, "workflow_id": wf_id, "head_sha": ev["head_sha"], "revision_changed": rev_changed, "deploy_skipped": True}
        res = self.process_queued_event(bid, ev["event_id"], ev["head_sha"])
        return {"dispatched": True, "queued": False, "binding_id": bid, "head_sha": ev["head_sha"], "revision_changed": rev_changed, "reconcile": res, "deploy_skipped": True}

    def process_queued_event(self, binding_id: str, event_id: str, expected_head_sha: str) -> dict[str, Any]:
        """Worker step executed on control_jobs queue: re-verify scope, reconcile, route repairs."""
        bid = validate_identifier(binding_id, "binding_id")
        with file_lock(self._lock(bid)):
            rec = self._read(bid)
            if not rec.get("active"):
                return {"ok": False, "action": "held", "reason": "scope_revoked", "merged": False, "deploy_skipped": True}
            if rec["head_sha"] != expected_head_sha:
                return {"ok": True, "action": "superseded", "reason": "newer_head_sha_bound", "merged": False, "deploy_skipped": True}
            snapshot = dict(rec)
        raw = {**dict(self.reconciler(snapshot)), "deploy_skipped": True}
        with file_lock(self._lock(bid)):
            rec = self._read(bid)
            rec["last_reconcile"], action = raw, str(raw.get("action") or "")
            if action in ROUTABLE_ACTIONS:
                rkey, rmap = f"{expected_head_sha}:{raw.get('reason', action)}", dict(rec.get("routed_repairs") or {})
                if not rmap.get(rkey):
                    if self.repair_router is not None:
                        self.repair_router({"binding_id": bid, "design_approval_ref": rec["design_approval_ref"], "repo": rec["repo"], "pr_number": rec["pr_number"], "head_sha": expected_head_sha, "engineering_owner": rec["engineering_owner"], "action": action, "reason": str(raw.get("reason") or action), "event_id": event_id})
                    rmap[rkey] = now_utc()
                    rec["routed_repairs"] = dict(list(rmap.items())[-20:])
            rec["updated_at"] = now_utc()
            atomic_write_json(self._path(bid), rec)
            append_audit_jsonl(self.audit_path, {"event": "routine_pr_reconciled", "binding_id": bid, "event_id": event_id, "head_sha": expected_head_sha, "action": action, "merged": bool(raw.get("merged"))})
            return raw


def enqueue_routine_pr_on_queue(wf_rt: Any, lock: Any, workflow_fn: Any, queue_name: str, binding_id: str, event_id: str, expected_head_sha: str) -> str:
    """Enqueue a deduplicated routine-PR reconcile step onto the existing DBOS queue."""
    bid, eid = validate_identifier(binding_id, "binding_id"), validate_identifier(event_id, "event_id")
    sha = str(expected_head_sha or "").strip().lower()
    if not _SHA40_RE.fullmatch(sha):
        raise RailViolation("invalid_expected_head_sha", f"Expected 40-hex SHA, got {expected_head_sha!r}")
    wf_id = routine_pr_workflow_id(bid, eid, sha)
    with lock:
        wf_rt.enqueue_partitioned(queue_name, workflow_fn, bid, eid, sha, partition_key=f"rpr:{bid}", workflow_id=wf_id)
    return wf_id


def attach_routine_pr_controller(backend: Any, controller: RoutinePREventController, *, queue_name: str = "control_jobs") -> None:
    """Bind a RoutinePREventController to an existing DBOSControlBackend queue."""
    backend.routine_pr_controller = controller
    controller.enqueue_fn = lambda bid, eid, sha: enqueue_routine_pr_on_queue(backend._wf_rt, backend._enqueue_lock, backend._workflows["routine_pr"], queue_name, bid, eid, sha)


def register_routine_pr_workflow(dbos_cls: Any, require_backend: Callable[[], Any], sanitize_fn: Callable[[Any], Any]) -> Any:
    """Register routine PR reconciliation workflow on the existing sov-control DBOS runtime."""

    @dbos_cls.step(name="sov_control_reconcile_routine_pr")
    def reconcile_step(binding_id: str, event_id: str, expected_head_sha: str) -> dict[str, Any]:
        if (ctrl := getattr(require_backend(), "routine_pr_controller", None)) is None:
            raise RailViolation("routine_pr_controller_unconfigured", "No RoutinePREventController attached.")
        return dict(sanitize_fn(ctrl.process_queued_event(binding_id, event_id, expected_head_sha)))

    @dbos_cls.workflow(name="sov_control_routine_pr_workflow")
    def routine_pr_workflow(binding_id: str, event_id: str, expected_head_sha: str) -> dict[str, Any]:
        res = reconcile_step(binding_id, event_id, expected_head_sha)
        return {"status": "succeeded" if res.get("ok") else "failed", "kind": "routine_pr", "binding_id": binding_id, "event_id": event_id, "head_sha": expected_head_sha, "reconcile": res, "deploy_skipped": True}

    return routine_pr_workflow
