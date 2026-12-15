"""Deterministic event-driven routine PR handoff and check/repair dispatch over control_jobs."""
from __future__ import annotations

import dataclasses
import hashlib
import json
import re
import subprocess
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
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

HOLD_LABELS, ROUTABLE_ACTIONS, _BINDING_MATCH_KEYS = (
    frozenset({"hold", "do-not-merge", "wip", "needs-human-decision", "production-rollout", "paid-run", "policy-change", "permissions-change", "irreversible"}),
    frozenset({"ci_failed_routed", "changes_requested_routed", "conflict_routed", "behind_routed"}),
    ("design_approval_ref", "repo", "pr_number", "base_ref", "head_sha", "required_ci_checks", "author_family", "engineering_owner", "use_merge_queue", "initial_event_id"),
)
_SHA40_RE, _BRANCH_RE, _REPO_FULL_RE = re.compile(r"^[0-9a-f]{40}$"), re.compile(r"^[A-Za-z0-9._/-]{1,120}$"), re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}/[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")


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
    pr_state_authoritative: bool | None = None


def _validate_target_fields(repo: str, pr_number: int, head_sha: str, base_ref: str) -> tuple[str, int, str, str]:
    clean_repo, clean_sha, clean_base = str(repo or "").strip(), str(head_sha or "").strip().lower(), str(base_ref or "").strip()
    if not _REPO_FULL_RE.fullmatch(clean_repo) or not _SHA40_RE.fullmatch(clean_sha) or not _BRANCH_RE.fullmatch(clean_base) or ".." in clean_base:
        raise RailViolation("invalid_target_fields", f"Invalid repo/sha/base: {repo!r}/{head_sha!r}/{base_ref!r}")
    if not isinstance(pr_number, int) or isinstance(pr_number, bool) or pr_number < 1:
        raise RailViolation("invalid_pr_number", f"PR number must be positive int, got {pr_number!r}")
    return clean_repo, pr_number, clean_sha, clean_base


def _validate_binding(b: RoutinePRBinding, *, initial_event_id: str | None = None) -> dict[str, Any]:
    bid, design_ref = validate_identifier(b.binding_id, "binding_id"), str(b.design_approval_ref or "").strip()
    if not design_ref or len(design_ref) > 128:
        raise RailViolation("missing_design_approval_ref", "design_approval_ref is required.")
    repo, pr_num, sha, base = _validate_target_fields(b.repo, b.pr_number, b.head_sha, b.base_ref)
    if (fam := str(b.author_family or "").strip().lower()) not in ALLOWED_BLUEPRINT_FAMILIES:
        raise RailViolation("invalid_author_family", f"Unsupported author_family: {b.author_family!r}")
    checks = tuple(dict.fromkeys(str(c or "").strip() for c in b.required_ci_checks if str(c or "").strip()))
    if not checks or len(checks) != len(b.required_ci_checks):
        raise RailViolation("invalid_required_ci_checks", "required_ci_checks must be non-empty unique names.")
    return {
        "schema_version": "sov.routine_pr_binding@1", "binding_id": bid, "design_approval_ref": design_ref,
        "repo": repo, "pr_number": pr_num, "base_ref": base, "head_sha": sha, "prior_head_shas": [],
        "required_ci_checks": list(checks), "author_family": fam,
        "engineering_owner": validate_identifier(b.engineering_owner, "engineering_owner"),
        "use_merge_queue": bool(b.use_merge_queue), "initial_event_id": validate_identifier(initial_event_id or f"handoff_{bid}", "event_id"),
        "active": True, "revoked_reason": "", "hold_reason": "", "pending_repairs": {},
        "seen_event_ids": [], "routed_repairs": {}, "last_reconcile": None, "event_history": [], "created_at": (ts := now_utc()), "updated_at": ts,
    }


def _validate_event(ev: RoutinePREvent) -> dict[str, Any]:
    eid, kind = validate_identifier(ev.event_id, "event_id"), str(ev.event_kind or "").strip().lower()
    if kind not in ("pr_handoff", "check_completed", "repair_pushed", "approval_recorded", "pr_updated"):
        raise RailViolation("invalid_event_kind", f"Unsupported event_kind: {ev.event_kind!r}")
    repo, pr_num, sha, base = _validate_target_fields(ev.repo, ev.pr_number, ev.head_sha, ev.base_ref)
    auth = (kind in ("pr_handoff", "pr_updated")) if ev.pr_state_authoritative is None else bool(ev.pr_state_authoritative)
    return {"event_id": eid, "event_kind": kind, "repo": repo, "pr_number": pr_num, "head_sha": sha, "base_ref": base, "draft": bool(ev.draft), "hold_labels": sorted({str(lb).strip().lower() for lb in ev.hold_labels if str(lb).strip().lower() in HOLD_LABELS}), "pr_state_authoritative": auth}


def default_sov_qa_reconciler(
    *, python_bin: str = "/opt/sovworks/workflow-venv/bin/python", github_token_file: str = "/etc/sovworks/github_token_neon",
    merge_token_file: str = "/etc/sovworks/github_token_merge", state_dir: str = "/var/lib/sovworks/qa/routine_prs", timeout_s: float = 660.0,
) -> Callable[[dict[str, Any]], dict[str, Any]]:
    """Invoke sov_qa.routine_pr for one bound target (no deploy, no bulk scan)."""

    def _run(binding: dict[str, Any]) -> dict[str, Any]:
        proc = subprocess.run(
            [
                python_bin, "-m", "sov_qa.routine_pr", "--repo", str(binding["repo"]), "--pr", str(binding["pr_number"]),
                "--base-ref", str(binding["base_ref"]), "--author-family", str(binding["author_family"]),
                "--engineering-owner", str(binding["engineering_owner"]), "--github-token-file", github_token_file,
                "--merge-token-file", merge_token_file, "--state-dir", state_dir,
                *[a for chk in binding["required_ci_checks"] for a in ("--required-ci", str(chk))],
                *(["--use-merge-queue"] if binding.get("use_merge_queue") else []),
            ],
            capture_output=True, text=True, check=False, timeout=timeout_s,
        )
        try:
            parsed = json.loads((proc.stdout or "").strip() or "{}")
        except ValueError:
            parsed = {}
        return {**parsed, "deploy_skipped": True} if (isinstance(parsed, dict) and parsed.get("action")) else {"ok": False, "action": "held", "reason": f"reconciler_exit_{proc.returncode}", "merged": False, "deploy_skipped": True, "stderr": (proc.stderr or "")[-500:]}

    return _run


def default_agile_repair_router(agile: Any) -> Callable[[dict[str, Any]], dict[str, Any]]:
    """Idempotent Agile Inbox repair handoff (pending engineering only; never starts a worker or grants approval)."""

    def _route(payload: dict[str, Any]) -> dict[str, Any]:
        owner, op_key = str(payload["engineering_owner"]), str(payload.get("idempotency_key") or f"{payload['binding_id']}:{payload['head_sha']}:{payload['reason']}")
        ref_id = f"rpr:{hashlib.sha256(op_key.encode()).hexdigest()[:24]}"
        if not isinstance((existing := agile.rpc("list_handoffs", recipient=owner, ref_id=ref_id, limit=1)), list) or (existing and (not isinstance(existing[0], dict) or not isinstance(existing[0].get("id"), str) or not existing[0]["id"].strip())):
            raise RailViolation("agile_handoff_check_failed", f"Invalid list_handoffs result: {existing!r}")
        if existing:
            return {"delivery_kind": "pending_engineering_handoff", "deduplicated": True, "ref_id": ref_id, "handoff_id": existing[0]["id"].strip()}
        if not isinstance((posted := agile.rpc(
            "post_handoff", recipient=owner, ref_id=ref_id, needs_human_approval=False,
            topic=f"Routine PR repair pending engineering: {payload['repo']}#{payload['pr_number']}",
            body=f"Pending engineering repair handoff only (no worker started, no approval granted). repo={payload['repo']} pr=#{payload['pr_number']} head={payload['head_sha']} reason={payload['reason']} action={payload['action']} binding={payload['binding_id']} design_ref={payload['design_approval_ref']} op_key={op_key}",
        )), dict) or not isinstance((pid := posted.get("id")), str) or not pid.strip():
            raise RailViolation("agile_handoff_post_failed", f"Unexpected post_handoff result: {posted!r}")
        return {"delivery_kind": "pending_engineering_handoff", "deduplicated": False, "ref_id": ref_id, "handoff_id": pid.strip()}

    return _route


class RoutinePREventController:
    """Deterministic event-driven dispatcher binding assigned PRs to existing control_jobs queue."""

    def __init__(
        self, *, state_dir: Path, audit_path: Path,
        reconciler: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
        repair_router: Callable[[dict[str, Any]], Any] | None = None,
        enqueue_fn: Callable[[str, str, str], str] | None = None,
    ) -> None:
        self.root, self.audit_path, self.reconciler, self.repair_router, self.enqueue_fn = state_dir / "routine_pr_bindings", audit_path, reconciler or default_sov_qa_reconciler(), repair_router, enqueue_fn
        self.root.mkdir(parents=True, exist_ok=True)

    def _paths(self, binding_id: str) -> tuple[Path, Path]:
        return self.root / f"{(bid := validate_identifier(binding_id, 'binding_id'))}.json", self.root / f"{bid}.lock"

    def _read(self, path: Path, binding_id: str) -> dict[str, Any]:
        if not path.is_file():
            raise RailViolation("routine_pr_binding_not_found", f"Unknown binding: {binding_id}")
        return json.loads(path.read_text(encoding="utf-8"))

    def _record_event(self, path: Path, rec: dict[str, Any], ev: dict[str, Any], status: str, reason: str, *, audit: bool = True) -> None:
        rec.update({"event_history": [*list(rec.get("event_history") or []), {"ts": (ts := now_utc()), "event_id": ev["event_id"], "kind": ev["event_kind"], "head_sha": ev["head_sha"], "status": status, "reason": reason}][-50:], "updated_at": ts})
        atomic_write_json(path, rec)
        if audit:
            append_audit_jsonl(self.audit_path, {"event": "routine_pr_event", "binding_id": rec["binding_id"], "event_id": ev["event_id"], "status": status, "reason": reason})

    def register_assigned_pr_handoff(self, binding: RoutinePRBinding, *, event_id: str | None = None) -> dict[str, Any]:
        """Bind one authorized PR at normal handoff and dispatch initial reconciliation (safe retry after enqueue failure)."""
        rec = _validate_binding(binding, initial_event_id=event_id)
        bid, (bpath, lock), idx_p, pr_key = rec["binding_id"], self._paths(rec["binding_id"]), self.root / "_pr_index.json", f"{rec['repo'].lower()}#{int(rec['pr_number'])}"
        with file_lock(self.root / "_index.lock"), file_lock(lock):
            idx = json.loads(idx_p.read_text(encoding="utf-8")) if idx_p.is_file() else {}
            if bpath.exists():
                if not ((ex := self._read(bpath, bid)).get("active") and not ex.get("seen_event_ids") and idx.get(pr_key) == bid and all(ex.get(k) == rec[k] for k in _BINDING_MATCH_KEYS)):
                    raise RailViolation("routine_pr_binding_exists", f"Binding {bid} already exists.")
            else:
                if (prev_bid := str(idx.get(pr_key) or "")) and prev_bid != bid and (prev_p := self._paths(prev_bid)[0]).is_file() and (prev_rec := self._read(prev_p, prev_bid)).get("active") and not (prev_rec.get("last_reconcile") or {}).get("merged"):
                    raise RailViolation("routine_pr_binding_exists", f"PR {pr_key} already has active binding {prev_bid}.")
                atomic_write_json(bpath, rec)
                atomic_write_json(idx_p, {**idx, pr_key: bid})
                append_audit_jsonl(self.audit_path, {"event": "routine_pr_bound", "binding_id": bid, "design_approval_ref": rec["design_approval_ref"], "repo": rec["repo"], "pr_number": rec["pr_number"]})
        return self.ingest_pr_event(RoutinePREvent(event_id=rec["initial_event_id"], event_kind="pr_handoff", repo=rec["repo"], pr_number=rec["pr_number"], head_sha=rec["head_sha"], base_ref=rec["base_ref"]), binding_id=bid)

    def revoke_binding(self, binding_id: str, *, reason: str = "scope_revoked") -> dict[str, Any]:
        """Revoke scope so subsequent events fail closed without review or merge."""
        bpath, lock = self._paths(binding_id)
        with file_lock(lock):
            (rec := self._read(bpath, binding_id)).update({"active": False, "revoked_reason": str(reason or "scope_revoked").strip()[:200], "updated_at": now_utc()})
            atomic_write_json(bpath, rec)
            append_audit_jsonl(self.audit_path, {"event": "routine_pr_revoked", "binding_id": rec["binding_id"], "reason": rec["revoked_reason"]})
            return rec

    def get_target_status(self, binding_id: str) -> dict[str, Any]:
        """Authoritative readback of bound target, last reconciliation, and routed repairs."""
        return {
            **{k: (rec := self._read(self._paths(binding_id)[0], binding_id))[k] for k in ("binding_id", "design_approval_ref", "repo", "pr_number", "base_ref", "head_sha", "author_family", "engineering_owner")},
            "active": bool(rec["active"]), "revoked_reason": str(rec.get("revoked_reason") or ""), "hold_reason": str(rec.get("hold_reason") or ""),
            "required_ci_checks": list(rec["required_ci_checks"]), "merged": bool((last := rec.get("last_reconcile") or {}).get("merged")), "merge_sha": str(last.get("merge_sha") or ""),
            "deploy_skipped": True, "last_reconcile": last or None, "pending_repairs": dict(rec.get("pending_repairs") or {}), "routed_repairs": dict(rec.get("routed_repairs") or {}), "event_history": list(rec.get("event_history") or []),
        }

    def dispatch_rpc(self, args: dict[str, Any]) -> dict[str, Any]:
        """Production MCP entrypoint for handoff, event, revoke, and status readback."""
        op, ek = str(args.get("op", "")).strip().lower(), str(args.get("event_kind", "")).strip().lower()
        ops: dict[str, Callable[[], dict[str, Any]]] = {
            "handoff": lambda: self.register_assigned_pr_handoff(
                RoutinePRBinding(
                    binding_id=str(args.get("binding_id", "")), design_approval_ref=str(args.get("design_approval_ref", "")),
                    repo=str(args.get("repo", "")), pr_number=int(args.get("pr_number", 0)), base_ref=str(args.get("base_ref", "main")),
                    head_sha=str(args.get("head_sha", "")), required_ci_checks=tuple(str(c) for c in (args.get("required_ci_checks") or ())),
                    author_family=str(args.get("author_family", "google")), engineering_owner=str(args.get("engineering_owner", "neon")),
                    use_merge_queue=bool(args.get("use_merge_queue", False)),
                ),
                event_id=(str(args["event_id"]) if args.get("event_id") else None),
            ),
            "event": lambda: self.ingest_pr_event(RoutinePREvent(
                event_id=str(args.get("event_id", "")), event_kind=ek, repo=str(args.get("repo", "")),
                pr_number=int(args.get("pr_number", 0)), head_sha=str(args.get("head_sha", "")), base_ref=str(args.get("base_ref", "")),
                draft=(args["draft"] if isinstance(args.get("draft"), bool) else False),
                hold_labels=(tuple(str(x) for x in args["hold_labels"]) if isinstance(args.get("hold_labels"), (list, tuple)) else ()),
                pr_state_authoritative=(ek in ("pr_handoff", "pr_updated") and isinstance(args.get("draft"), bool) and isinstance(args.get("hold_labels"), (list, tuple))),
            )),
            "revoke": lambda: self.revoke_binding(str(args.get("binding_id", "")), reason=str(args.get("reason", "scope_revoked"))),
            "status": lambda: self.get_target_status(str(args.get("binding_id", ""))),
        }
        if (fn := ops.get(op)) is None:
            raise RailViolation("invalid_routine_pr_op", f"Unsupported routine PR op: {op!r}")
        return fn()

    def _event_block_reason(self, rec: dict[str, Any], ev: dict[str, Any]) -> tuple[str, str, bool] | None:
        if not rec.get("active"):
            return "blocked", "scope_revoked", False
        if ev["head_sha"] in (rec.get("prior_head_shas") or []) or (ev["event_kind"] not in ("pr_handoff", "repair_pushed", "pr_updated") and ev["head_sha"] != rec["head_sha"]):
            return "ignored", "stale_head_sha", False
        if ev["draft"] or ev["hold_labels"]:
            return "held", ("pr_is_draft" if ev["draft"] else f"hold_label_present:{','.join(ev['hold_labels'])}"), True
        if ev["base_ref"] != rec["base_ref"]:
            return "held", f"base_ref_mismatch:{ev['base_ref']}!={rec['base_ref']}", True
        return ("held", hr, True) if ((hr := str(rec.get("hold_reason") or "")) and not hr.startswith("repair_router_unconfigured:") and not ev["pr_state_authoritative"]) else None

    def ingest_pr_event(self, event: RoutinePREvent, *, binding_id: str | None = None) -> dict[str, Any]:
        """Validate event against bound scope, deduplicate, and dispatch via control_jobs queue."""
        ev, idx = _validate_event(event), (json.loads(idx_p.read_text(encoding="utf-8")) if (idx_p := self.root / "_pr_index.json").is_file() else {})
        if not (bid := binding_id or str(idx.get(f"{ev['repo'].lower()}#{int(ev['pr_number'])}") or "")):
            return {"dispatched": False, "reason": "unbound_pr", "repo": ev["repo"], "pr_number": ev["pr_number"], "deploy_skipped": True}
        bpath, lock = self._paths(bid)
        with file_lock(lock):
            if ev["event_id"] in (rec := self._read(bpath, bid)).get("seen_event_ids", []):
                return {"dispatched": False, "binding_id": bid, "reason": "duplicate_event", "event_id": ev["event_id"], "deploy_skipped": True}
            prev, rec["seen_event_ids"] = json.loads(json.dumps(rec)), [*list(rec.get("seen_event_ids") or []), ev["event_id"]][-200:]
            if (blk := self._event_block_reason(rec, ev)) is not None:
                rec["hold_reason"] = blk[1] if blk[2] else rec.get("hold_reason", "")
                self._record_event(bpath, rec, ev, blk[0], blk[1])
                return {"dispatched": False, "binding_id": bid, "reason": blk[1], "deploy_skipped": True}
            if (rev_changed := ev["head_sha"] != rec["head_sha"]):
                rec["prior_head_shas"], rec["pending_repairs"] = [*list(rec.get("prior_head_shas") or []), rec["head_sha"]][-50:], {}
            rec["head_sha"], rec["hold_reason"] = ev["head_sha"], ""
            try:
                self._record_event(bpath, rec, ev, "dispatched", (reason := "revision_changed" if rev_changed else ev["event_kind"]), audit=False)
                wf_id = self.enqueue_fn(bid, ev["event_id"], ev["head_sha"]) if self.enqueue_fn is not None else ""
            except Exception:
                atomic_write_json(bpath, prev)
                raise
            append_audit_jsonl(self.audit_path, {"event": "routine_pr_event", "binding_id": bid, "event_id": ev["event_id"], "status": "dispatched", "reason": reason})
        return {"dispatched": True, "binding_id": bid, "head_sha": ev["head_sha"], "revision_changed": rev_changed, "deploy_skipped": True, **({"queued": True, "workflow_id": wf_id} if wf_id else {"queued": False, "reconcile": self.process_queued_event(bid, ev["event_id"], ev["head_sha"])})}

    def _stale_worker_reason(self, rec: dict[str, Any], expected_head_sha: str, *, allow_unrouted_hold: bool = False) -> tuple[str, str] | None:
        if not rec.get("active") or ((hr := str(rec.get("hold_reason") or "")) and not (allow_unrouted_hold and hr.startswith("repair_router_unconfigured:"))):
            return "held", ("scope_revoked" if not rec.get("active") else str(rec.get("hold_reason") or ""))
        return ("superseded", "newer_head_sha_bound") if rec["head_sha"] != expected_head_sha else None

    def dispatch_pending_repair(self, pending: dict[str, Any]) -> bool:
        """Workflow-level repair dispatch under binding lock with visible unrouted hold, op key, and dedup."""
        bid, sha, rkey = str(pending["binding_id"]), str(pending["head_sha"]), f"{pending['head_sha']}:{pending['reason']}"
        payload, (bpath, lock) = {**pending, "idempotency_key": f"{bid}:{rkey}"}, self._paths(bid)
        with file_lock(lock):
            if self._stale_worker_reason((rec := self._read(bpath, bid)), sha, allow_unrouted_hold=self.repair_router is not None) is not None or (rec.get("routed_repairs") or {}).get(rkey):
                return False
            is_retry, pmap = (rkey in (pmap0 := dict(rec.get("pending_repairs") or {}))), {**pmap0, rkey: payload}
            rec.update({"pending_repairs": pmap, "hold_reason": (f"repair_router_unconfigured:{rkey}" if self.repair_router is None else ""), "updated_at": now_utc()})
            atomic_write_json(bpath, rec)
            if self.repair_router is None:
                append_audit_jsonl(self.audit_path, {"event": "routine_pr_repair_unrouted", "binding_id": bid, "head_sha": sha, "reason": str(pending["reason"]), "idempotency_key": payload["idempotency_key"]})
                return False
            with ThreadPoolExecutor(max_workers=1) as pool:
                rres = pool.submit(self.repair_router, {**payload, "reconcile_retry": is_retry}).result()
            rec.update({"pending_repairs": {k: v for k, v in pmap.items() if k != rkey}, "routed_repairs": dict([*list((rec.get("routed_repairs") or {}).items()), (rkey, {"ts": now_utc(), **(rres if isinstance(rres, dict) else {"delivery_kind": "custom_router"})})][-20:]), "updated_at": now_utc()})
            atomic_write_json(bpath, rec)
        return True

    def process_queued_event(self, binding_id: str, event_id: str, expected_head_sha: str, *, invoke_router: bool = True) -> dict[str, Any]:
        """Worker step executed on control_jobs queue: re-verify scope before/after reconcile."""
        bpath, lock = self._paths(binding_id)
        with file_lock(lock):
            if (blk := self._stale_worker_reason((rec := self._read(bpath, binding_id)), expected_head_sha)) is not None:
                return {"ok": blk[0] == "superseded", "action": blk[0], "reason": blk[1], "merged": False, "deploy_skipped": True}
            snapshot = dict(rec)
        raw, pending = {**dict(self.reconciler(snapshot)), "deploy_skipped": True}, None
        with file_lock(lock):
            if (blk := self._stale_worker_reason((rec := self._read(bpath, binding_id)), expected_head_sha)) is not None:
                return {"ok": False, "action": "superseded", "reason": blk[1], "merged": False, "deploy_skipped": True}
            if (action := str(raw.get("action") or "")) in ROUTABLE_ACTIONS and not (rec.get("routed_repairs") or {}).get(f"{expected_head_sha}:{raw.get('reason', action)}"):
                pending = {"binding_id": rec["binding_id"], "design_approval_ref": rec["design_approval_ref"], "repo": rec["repo"], "pr_number": rec["pr_number"], "head_sha": expected_head_sha, "engineering_owner": rec["engineering_owner"], "action": action, "reason": str(raw.get("reason") or action), "event_id": event_id}
            rec.update({"last_reconcile": raw, "updated_at": now_utc()})
            atomic_write_json(bpath, rec)
            append_audit_jsonl(self.audit_path, {"event": "routine_pr_reconciled", "binding_id": rec["binding_id"], "event_id": event_id, "head_sha": expected_head_sha, "action": action, "merged": bool(raw.get("merged"))})
        if pending is not None and invoke_router:
            self.dispatch_pending_repair(pending)
            return raw
        return {**raw, **({"_pending_repair": pending} if pending is not None else {})}


def enqueue_routine_pr_on_queue(wf_rt: Any, lock: Any, workflow_fn: Any, queue_name: str, binding_id: str, event_id: str, expected_head_sha: str) -> str:
    """Enqueue a deduplicated routine-PR reconcile step onto the existing DBOS queue."""
    bid, eid, sha = validate_identifier(binding_id, "binding_id"), validate_identifier(event_id, "event_id"), str(expected_head_sha or "").strip().lower()
    if not _SHA40_RE.fullmatch(sha):
        raise RailViolation("invalid_expected_head_sha", f"Expected 40-hex SHA, got {expected_head_sha!r}")
    with lock:
        wf_rt.enqueue_partitioned(queue_name, workflow_fn, bid, eid, sha, partition_key=f"rpr:{bid}", workflow_id=(wf_id := f"rpr_{hashlib.sha256(f'routine-pr:{bid}:{eid}:{sha}'.encode()).hexdigest()[:24]}"))
    return wf_id


def attach_routine_pr_controller(backend: Any, controller: RoutinePREventController | None = None, *, queue_name: str = "control_jobs") -> RoutinePREventController:
    """Bind a RoutinePREventController (with default idempotent Agile engineering handoff) to DBOSControlBackend."""
    ctrl = controller or RoutinePREventController(state_dir=backend.control.state_dir, audit_path=backend.control.audit_path, repair_router=(default_agile_repair_router(agile) if (agile := getattr(backend.control, "agile", None)) is not None else None))
    backend.routine_pr_controller, ctrl.enqueue_fn = ctrl, (lambda bid, eid, sha: enqueue_routine_pr_on_queue(backend._wf_rt, backend._enqueue_lock, backend._workflows["routine_pr"], queue_name, bid, eid, sha))
    return ctrl


def register_routine_pr_workflow(dbos_cls: Any, require_backend: Callable[[], Any], sanitize_fn: Callable[[Any], Any]) -> Any:
    """Register routine PR reconciliation workflow on the existing sov-control DBOS runtime."""

    @dbos_cls.step(name="sov_control_reconcile_routine_pr")
    def reconcile_step(binding_id: str, event_id: str, expected_head_sha: str) -> dict[str, Any]:
        if (ctrl := getattr(require_backend(), "routine_pr_controller", None)) is None:
            raise RailViolation("routine_pr_controller_unconfigured", "No RoutinePREventController attached.")
        return dict(sanitize_fn(ctrl.process_queued_event(binding_id, event_id, expected_head_sha, invoke_router=False)))

    @dbos_cls.workflow(name="sov_control_routine_pr_workflow")
    def routine_pr_workflow(binding_id: str, event_id: str, expected_head_sha: str) -> dict[str, Any]:
        res, dispatched = reconcile_step(binding_id, event_id, expected_head_sha), None
        if isinstance((pending := res.pop("_pending_repair", None)), dict) and (ctrl := getattr(require_backend(), "routine_pr_controller", None)) is not None:
            dispatched = ctrl.dispatch_pending_repair(pending)
        return {"status": "succeeded" if res.get("ok") else "failed", "kind": "routine_pr", "binding_id": binding_id, "event_id": event_id, "head_sha": expected_head_sha, "reconcile": res, **({} if dispatched is None else {"repair_dispatched": dispatched}), "deploy_skipped": True}

    return routine_pr_workflow
