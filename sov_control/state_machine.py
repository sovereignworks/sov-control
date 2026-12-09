"""Deterministic 7-phase SovWorks state-machine-on-rails with role-separated human trust gates."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .clients import AgileRPCClient, BundleGallery, ContractInspector
from .hooks import (
    AfterActionHook,
    ApprovalStore,
    InitOracleHook,
    SprintStartHook,
    default_after_action,
    default_init_oracle,
)
from .models import (
    APPROVAL_PILLARS,
    BLUEPRINT_ALLOWED_PHASES,
    PHASE_AFTER_ACTION,
    PHASE_ALLOWED_ACTIONS,
    PHASE_CHUNGUS,
    PHASE_INIT,
    PHASE_PRE_SPRINT,
    PHASE_REEVAL_DONE,
    PHASE_RUNNING,
    PHASE_VISION,
    PILLAR_SIGNOFF_PHASES,
    AuthError,
    RailViolation,
    append_audit_jsonl,
    atomic_write_json,
    canonical_sha256,
    file_lock,
    is_sha256_hex,
    now_utc,
    require_positive_int,
    resolve_oracle_amendment_in_file,
    validate_bundle_name,
    validate_identifier,
    validate_loop_instance,
    validate_pillars,
    validate_program_code,
    validate_repo_slug,
    validate_uat_url,
)

DEFAULT_ALLOWED_UAT_HOSTS = ("sov-apps",)


class ControlPlane:
    """Authoritative on-rails lifecycle controller for SovereignWorks programs."""

    def __init__(
        self, *, state_dir: Path, agile: AgileRPCClient, contracts: ContractInspector, gallery: BundleGallery,
        agile_human: AgileRPCClient | None = None, allowed_uat_hosts: tuple[str, ...] = DEFAULT_ALLOWED_UAT_HOSTS,
        init_oracle_hook: InitOracleHook | None = None, after_action_hook: AfterActionHook | None = None,
        sprint_start_hook: SprintStartHook | None = None, allow_cockpit_confirm: bool = False,
    ) -> None:
        self.state_dir = state_dir.resolve()
        self.programs_dir = self.state_dir / "programs"
        self.approvals = ApprovalStore(self.state_dir / "approvals")
        self.audit_path = self.state_dir / "audit.jsonl"
        self.agile = agile
        self.agile_human = agile_human or agile
        self.contracts = contracts
        self.gallery = gallery
        self.allowed_uat_hosts = allowed_uat_hosts
        self.init_oracle_hook = init_oracle_hook or default_init_oracle
        self.after_action_hook = after_action_hook or default_after_action
        self.sprint_start_hook = sprint_start_hook
        self.allow_cockpit_confirm = bool(allow_cockpit_confirm)

    def _can_confirm(self, scope: str) -> bool:
        return scope == "human" or (self.allow_cockpit_confirm and scope == "cockpit")

    def _prog_path(self, code: str) -> Path:
        return self.programs_dir / f"{validate_program_code(code)}.json"

    def _load_program(self, code: str) -> dict[str, Any] | None:
        p = self._prog_path(code)
        if not p.is_file():
            return None
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except ValueError as exc:
            raise RailViolation("corrupt_program_state", f"Program state file for {code} is corrupt.") from exc
        if not isinstance(data, dict) or "phase" not in data:
            raise RailViolation("corrupt_program_state", f"Program state file for {code} is invalid.")
        return data

    def _require_program(self, code: str) -> dict[str, Any]:
        prog = self._load_program(code)
        if prog is None:
            raise RailViolation("program_not_registered", f"Program {code} is not registered in sov-control.", current_phase=PHASE_INIT, allowed_next_actions=PHASE_ALLOWED_ACTIONS[PHASE_INIT])
        return prog

    def _assert_phase(self, prog: dict[str, Any], allowed: tuple[str, ...], action: str) -> None:
        cur = str(prog.get("phase") or PHASE_INIT)
        if cur not in allowed:
            raise RailViolation("invalid_phase_transition", f"Action '{action}' is blocked in phase '{cur}'. Required phase: {' or '.join(allowed)}.", current_phase=cur, allowed_next_actions=PHASE_ALLOWED_ACTIONS.get(cur, ()))

    def _require_program_sprint(self, code: str, sprint_id: str, *, required_status: str | None = None) -> dict[str, Any]:
        sprints = self.agile.rpc("list_sprints", program_code=code) or []
        sprint = next((s for s in sprints if isinstance(s, dict) and str(s.get("id")) == sprint_id), None)
        if sprint is None:
            raise RailViolation("sprint_not_in_program", f"Sprint {sprint_id} does not belong to program {code}.")
        st = str(sprint.get("status") or "").lower()
        if required_status and st != required_status:
            raise RailViolation("invalid_sprint_status", f"Sprint {sprint_id} must be '{required_status}' (is '{st}').")
        return sprint

    def _story_set_digest(self, stories: list[dict[str, Any]]) -> str:
        ordered = sorted(stories, key=lambda s: str(s.get("id") or ""))
        return canonical_sha256(ordered)

    def _check_sprint_lint(self, sprint_id: str) -> list[dict[str, Any]]:
        stories = self.agile.rpc("list_sprint_stories", sprint_id=sprint_id) or []
        if not stories:
            raise RailViolation("empty_sprint", f"Sprint {sprint_id} has zero stories.")
        failures: list[dict[str, Any]] = []
        for s in stories:
            sid = str(s.get("id") or "")
            res = self.agile.rpc("lint_story", story_id=sid)
            if not isinstance(res, dict) or not res.get("ok"):
                failures.append({"story_id": sid, "title": s.get("title"), "lint": res})
        if failures:
            raise RailViolation("sprint_lint_failed", f"{len(failures)} sprint stories failed deterministic lint_story.", details={"lint_failures": failures})
        return stories

    def _safe_bundle_url(self, name: str) -> str | None:
        return self.gallery.url_for(name) if name and self.gallery.exists_regular(name) else None

    def get_approval(self, approval_id: str) -> dict[str, Any]:
        return self.approvals.get(approval_id)

    def list_programs(self) -> list[dict[str, Any]]:
        if not self.programs_dir.is_dir():
            return []
        items: list[dict[str, Any]] = []
        for p in sorted(self.programs_dir.glob("*.json")):
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
                items.append({"program": data["program"], "phase": data["phase"], "repo_slug": data.get("repo_slug"), "current_sprint_id": data.get("current_sprint_id")})
            except (OSError, ValueError, KeyError):
                continue
        return items

    def get_program_state(self, code: str) -> dict[str, Any]:
        prog_code = validate_program_code(code)
        prog = self._load_program(prog_code)
        if prog is None:
            return {
                "ok": True, "registered": False, "program": prog_code, "phase": PHASE_INIT,
                "allowed_next_actions": list(PHASE_ALLOWED_ACTIONS[PHASE_INIT]),
                "bundle_urls": {}, "pending_oracle_amendments": [], "pending_approvals": [],
            }
        contract_info = self.contracts.read_summary(prog["oracle_contract_path"]) if prog.get("oracle_contract_path") else None
        bundle_urls = {"gallery_index": f"{self.gallery.gallery_base_url}/"}
        if u := self._safe_bundle_url(str(prog.get("blueprint_html") or "")):
            bundle_urls["blueprint"] = u
        if u := self._safe_bundle_url(str(prog.get("pre_sprint_html") or "")):
            bundle_urls["pre_sprint"] = u
        if u := self._safe_bundle_url(str(prog.get("after_action_html") or "")):
            bundle_urls["after_action"] = u
        phase = str(prog["phase"])
        raw_bp_ver = prog.get("blueprint_version")
        bp_ver = raw_bp_ver if (isinstance(raw_bp_ver, int) and not isinstance(raw_bp_ver, bool) and raw_bp_ver >= 1) else None
        pillar_status = self._evaluate_pillar_status(prog_code, prog, strict=False)
        return {
            "ok": True, "registered": True, "program": prog_code, "repo_slug": prog.get("repo_slug"),
            "uat_url": prog.get("uat_url"), "phase": phase, "current_sprint_id": prog.get("current_sprint_id"),
            "blueprint_version": bp_ver,
            "blueprint_sha256": prog.get("blueprint_sha256"),
            "pillar_approvals": pillar_status["pillars"],
            "all_pillars_approved": pillar_status["all_approved"],
            "pillar_approval_required": pillar_status["required"],
            "allowed_next_actions": list(PHASE_ALLOWED_ACTIONS.get(phase, ())), "bundle_urls": bundle_urls,
            "oracle_contract": contract_info, "updated_at": prog.get("updated_at"),
            "pending_oracle_amendments": (contract_info or {}).get("pending_amendments", []),
            "pending_approvals": [
                {"approval_id": a["approval_id"], "kind": a["kind"], "summary": a.get("summary"),
                 "confirm_url": f"{self.gallery.gallery_base_url}/confirm/{a['approval_id']}", "expires_at": a.get("expires_at")}
                for a in self.approvals.list_pending(prog_code)
            ],
        }

    def register_program(self, *, program: str, repo_slug: str, uat_url: str = "", uat_auth_file: str = "", loop_instance: str = "") -> dict[str, Any]:
        del loop_instance
        code = validate_program_code(program)
        slug = validate_repo_slug(repo_slug)
        safe_url = validate_uat_url(uat_url, self.allowed_uat_hosts)
        safe_auth = self.contracts.resolve_uat_auth_file(uat_auth_file)
        safe_loop = validate_loop_instance(code.lower())
        p = self._prog_path(code)
        with file_lock(p):
            if p.is_file():
                cur = json.loads(p.read_text(encoding="utf-8"))
                raise RailViolation("program_already_registered", f"Program {code} is already registered in phase {cur['phase']}.", current_phase=cur["phase"], allowed_next_actions=PHASE_ALLOWED_ACTIONS.get(cur["phase"], ()))
            atomic_write_json(p, {
                "program": code, "repo_slug": slug, "uat_url": safe_url, "uat_auth_file": safe_auth,
                "loop_instance": safe_loop, "phase": PHASE_VISION, "current_sprint_id": "",
                "oracle_contract_path": "", "pre_sprint_html": "", "after_action_html": "",
                "created_at": now_utc(), "updated_at": now_utc(),
            })
        append_audit_jsonl(self.audit_path, {"event": "register_program", "program": code, "repo_slug": slug})
        return self.get_program_state(code)

    def sync_program_state(
        self, *, scope: str, program: str, repo_slug: str, uat_url: str, sprint_id: str,
        oracle_contract_path: str, pre_sprint_html: str, after_action_html: str = "",
        uat_auth_file: str = "", loop_instance: str = "",
    ) -> dict[str, Any]:
        """HUMAN-ONLY, INIT-ONLY onboarding for an existing program; verifies sov-agile + bound artifacts."""
        if scope != "human":
            raise AuthError("human_scope_required: sync_program_state requires human scope")
        code, sid = validate_program_code(program), validate_identifier(sprint_id, "sprint_id")
        slug = validate_repo_slug(repo_slug)
        safe_url = validate_uat_url(uat_url, self.allowed_uat_hosts)
        safe_auth = self.contracts.resolve_uat_auth_file(uat_auth_file)
        safe_loop = validate_loop_instance(loop_instance or code.lower())
        if not (self.agile.rpc("list_visions", program_code=code) or []) or not (self.agile.rpc("list_mvps", program_code=code) or []):
            raise RailViolation("missing_vision_or_mvp", f"{code} must have an existing Vision and MVP in sov-agile before sync.")
        sprint = self._require_program_sprint(code, sid)
        sp_status = str(sprint.get("status") or "").lower()
        if sp_status not in ("planned", "active", "closed"):
            raise RailViolation("unsupported_sprint_status", f"Sprint {sid} has unsupported status {sp_status!r}.")
        cpath = self.contracts.resolve_path(oracle_contract_path)
        csum = self.contracts.read_summary(str(cpath))
        if not csum["exists"] or csum["active_oracles"] < 1:
            raise RailViolation("missing_oracle_contract", f"Valid Living Oracle contract with >=1 active oracle required at {cpath.name}.")
        if csum.get("program") != code or csum.get("sprint_id") != sid:
            raise RailViolation("contract_program_sprint_mismatch", f"Contract {cpath.name} does not belong to {code}/{sid}.")
        pre_name = validate_bundle_name(pre_sprint_html)
        if not self.gallery.exists_regular(pre_name):
            raise RailViolation("missing_pre_sprint_html", f"Pre-Sprint HTML5 bundle {pre_name} not found in gallery.")
        aa_name = validate_bundle_name(after_action_html) if after_action_html else ""
        if aa_name and not self.gallery.exists_regular(aa_name):
            raise RailViolation("missing_after_action_html", f"After-Action HTML5 bundle {aa_name} not found.")
        if sp_status == "closed" and not aa_name:
            raise RailViolation("missing_after_action_html", "Syncing a closed sprint requires an existing after_action_html.")
        phase = PHASE_PRE_SPRINT if sp_status == "planned" else (PHASE_RUNNING if sp_status == "active" else PHASE_AFTER_ACTION)
        p = self._prog_path(code)
        with file_lock(p):
            if p.is_file():
                cur = json.loads(p.read_text(encoding="utf-8"))
                raise RailViolation("program_already_registered", f"sync_program_state is INIT-only; {code} is already in {cur['phase']}.", current_phase=cur["phase"], allowed_next_actions=PHASE_ALLOWED_ACTIONS.get(cur["phase"], ()))
            atomic_write_json(p, {
                "program": code, "repo_slug": slug, "uat_url": safe_url, "uat_auth_file": safe_auth,
                "loop_instance": safe_loop, "phase": phase, "current_sprint_id": sid,
                "oracle_contract_path": str(cpath), "pre_sprint_html": pre_name, "after_action_html": aa_name,
                "created_at": now_utc(), "updated_at": now_utc(),
            })
        append_audit_jsonl(self.audit_path, {"event": "sync_program_state", "program": code, "phase": phase, "sprint_id": sid})
        return self.get_program_state(code)

    def lock_vision(self, *, program: str, note: str) -> dict[str, Any]:
        code = validate_program_code(program)
        if not note.strip():
            raise RailViolation("missing_note", "A brief confirmation note is required to lock the vision.")
        p = self._prog_path(code)
        with file_lock(p):
            prog = self._require_program(code)
            self._assert_phase(prog, (PHASE_VISION,), "lock_vision")
            if not (self.agile.rpc("list_visions", program_code=code) or []) or not (self.agile.rpc("list_mvps", program_code=code) or []):
                raise RailViolation("vision_or_mvp_missing", "Create at least one Vision and one MVP in sov-agile first.", current_phase=PHASE_VISION, allowed_next_actions=PHASE_ALLOWED_ACTIONS[PHASE_VISION])
            prog["phase"] = PHASE_CHUNGUS
            prog["updated_at"] = now_utc()
            atomic_write_json(p, prog)
        append_audit_jsonl(self.audit_path, {"event": "lock_vision", "program": code, "note": note.strip()[:300]})
        return self.get_program_state(code)

    def complete_chungus(self, *, program: str, sprint_id: str) -> dict[str, Any]:
        code, sid = validate_program_code(program), validate_identifier(sprint_id, "sprint_id")
        self._require_program_sprint(code, sid, required_status="planned")
        self._check_sprint_lint(sid)
        p = self._prog_path(code)
        with file_lock(p):
            prog = self._require_program(code)
            self._assert_phase(prog, (PHASE_CHUNGUS,), "complete_chungus")
            prog["phase"] = PHASE_PRE_SPRINT
            prog["current_sprint_id"] = sid
            prog["updated_at"] = now_utc()
            atomic_write_json(p, prog)
        append_audit_jsonl(self.audit_path, {"event": "complete_chungus", "program": code, "sprint_id": sid})
        return self.get_program_state(code)

    def generate_pre_sprint_preview(self, *, program: str, sprint_id: str, seed: dict[str, Any]) -> dict[str, Any]:
        code, sid = validate_program_code(program), validate_identifier(sprint_id, "sprint_id")
        if not isinstance(seed, dict) or not isinstance(seed.get("oracles"), list) or not seed["oracles"]:
            raise RailViolation("invalid_seed", "Seed JSON must include at least one expected Living Oracle.")
        p = self._prog_path(code)
        with file_lock(p):
            prog = self._require_program(code)
            self._assert_phase(prog, (PHASE_PRE_SPRINT, PHASE_REEVAL_DONE), "generate_pre_sprint_preview")
            if prog["phase"] == PHASE_REEVAL_DONE and sid == prog.get("current_sprint_id"):
                raise RailViolation("cannot_reuse_completed_sprint", f"Sprint {sid} was already executed; select a new planned sprint.")
            self._require_program_sprint(code, sid, required_status="planned")
            self._check_sprint_lint(sid)

            slug = f"{code.lower()}__{sid}"
            contract_out = self.contracts.resolve_path(f"{slug}.json")
            existing_c = self.contracts.read_summary(str(contract_out))
            if existing_c["exists"] and existing_c["has_history"]:
                raise RailViolation("contract_already_live", f"Refusing to overwrite {contract_out.name}: contract already has evaluations or amendments.")
            html_name = validate_bundle_name(f"{slug}-pre.html")
            html_out = self.gallery.bundles_dir / html_name
            enriched = {**seed, "program": code, "sprint_id": sid, "uat_url": prog.get("uat_url", "")}
            self.init_oracle_hook(enriched, contract_out, html_out)
            prog["phase"] = PHASE_PRE_SPRINT
            prog["current_sprint_id"] = sid
            prog["oracle_contract_path"] = str(contract_out)
            prog["pre_sprint_html"] = html_name
            prog["after_action_html"] = ""
            prog["updated_at"] = now_utc()
            atomic_write_json(p, prog)
        append_audit_jsonl(self.audit_path, {"event": "generate_pre_sprint_preview", "program": code, "sprint_id": sid, "html": html_name})
        return self.get_program_state(code)

    def request_sprint_approval(self, *, program: str, sprint_id: str, summary: str = "") -> dict[str, Any]:
        """Cockpit-scoped proposal pinning HTML, contract, and story-set SHA-256 digests."""
        code, sid = validate_program_code(program), validate_identifier(sprint_id, "sprint_id")
        prog = self._require_program(code)
        self._assert_phase(prog, (PHASE_PRE_SPRINT,), "request_sprint_approval")
        if prog.get("current_sprint_id") != sid:
            raise RailViolation("sprint_id_mismatch", f"Requested sprint {sid} does not match previewed sprint {prog.get('current_sprint_id')!r}.", current_phase=PHASE_PRE_SPRINT, allowed_next_actions=PHASE_ALLOWED_ACTIONS[PHASE_PRE_SPRINT])
        self._require_program_sprint(code, sid, required_status="planned")
        pre_name = str(prog.get("pre_sprint_html") or "")
        if not pre_name or not self.gallery.exists_regular(pre_name):
            raise RailViolation("missing_pre_sprint_html", "Generate the Pre-Sprint HTML5 Explainer before requesting approval.")
        pre_sha = self.gallery.sha256_of(pre_name)
        csum = self.contracts.read_summary(str(prog.get("oracle_contract_path") or ""))
        if not csum["exists"] or csum["active_oracles"] < 1:
            raise RailViolation("missing_oracle_contract", "Living Oracle contract v1 with >=1 active oracle is required.")
        if csum.get("program") != code or csum.get("sprint_id") != sid:
            raise RailViolation("contract_program_sprint_mismatch", "Active contract does not match program and sprint.")
        if csum["pending_amendments"]:
            raise RailViolation("unresolved_oracle_amendments", "Resolve all pending Living Oracle amendments first.")
        stories = self._check_sprint_lint(sid)
        story_digest = self._story_set_digest(stories)
        pillar_status = self._evaluate_pillar_status(code, prog, strict=True)
        if pillar_status["required"] and not pillar_status["all_approved"]:
            missing = pillar_status["missing_or_stale"]
            raise RailViolation(
                "missing_pillar_approvals",
                f"Whole-App 3-pillar sign-off required before sprint approval; missing or stale: {', '.join(missing)}.",
                current_phase=PHASE_PRE_SPRINT,
                allowed_next_actions=PHASE_ALLOWED_ACTIONS[PHASE_PRE_SPRINT],
                details={"missing_or_stale_pillars": missing, "pillar_approvals": pillar_status["pillars"]},
            )

        approval_payload: dict[str, Any] = {
            "kind": "sprint_start", "program": code, "sprint_id": sid,
            "summary": summary.strip()[:300] or f"Approve and start {code} sprint {sid} ({len(stories)} stories)",
            "pre_sprint_html": pre_name, "pre_sprint_url": self.gallery.url_for(pre_name),
            "pre_sprint_html_sha256": pre_sha, "oracle_contract_path": csum["path"],
            "oracle_contract_sha256": csum["sha256"], "contract_version": csum["version"],
            "story_count": len(stories), "story_set_sha256": story_digest,
        }
        if pillar_status["required"]:
            approval_payload["pillar_digests"] = {p: info["current_digest"] for p, info in pillar_status["pillars"].items()}
            approval_payload["blueprint_version"] = prog.get("blueprint_version")
        rec = self.approvals.create(approval_payload)
        aid = str(rec["approval_id"])
        append_audit_jsonl(self.audit_path, {"event": "request_sprint_approval", "approval_id": aid, "program": code, "sprint_id": sid})
        return {
            "ok": True, "approval_id": aid, "kind": "sprint_start", "status": "pending_human_confirmation",
            "confirm_url": f"{self.gallery.gallery_base_url}/confirm/{aid}", "pre_sprint_url": rec["pre_sprint_url"],
            "expires_at": rec["expires_at"], "human_command": f"sudo sov-control-approve {aid} --decision approve --note 'LGTM'",
        }

    def request_oracle_resolution(self, *, program: str, amendment_id: str, proposed_decision: str, rationale: str) -> dict[str, Any]:
        """Cockpit-scoped proposal pinning contract path, sprint, and exact amendment digest."""
        code, aid = validate_program_code(program), validate_identifier(amendment_id, "amendment_id")
        dec = proposed_decision.strip().lower()
        if dec not in ("approve", "reject"):
            raise RailViolation("invalid_decision", "proposed_decision must be 'approve' or 'reject'.")
        if not rationale.strip():
            raise RailViolation("missing_rationale", "Provide the user's rationale for this resolution.")
        prog = self._require_program(code)
        self._assert_phase(prog, (PHASE_RUNNING, PHASE_AFTER_ACTION), "request_oracle_resolution")
        csum = self.contracts.read_summary(str(prog.get("oracle_contract_path") or ""))
        amd = next((a for a in csum["pending_amendments"] if a["amendment_id"] == aid), None)
        if amd is None:
            raise RailViolation("amendment_not_pending", f"Amendment {aid} is not pending review on {code}.")
        rec = self.approvals.create({
            "kind": "oracle_resolution", "program": code, "sprint_id": str(prog.get("current_sprint_id") or ""),
            "oracle_contract_path": csum["path"], "amendment_id": aid, "amendment_sha256": amd["digest"],
            "oracle_id": amd["oracle_id"], "proposed_decision": dec,
            "summary": f"{dec.upper()} {aid} ({amd['oracle_id']}): {rationale.strip()[:220]}",
            "amendment": amd, "rationale": rationale.strip()[:500],
        })
        ap_id = str(rec["approval_id"])
        append_audit_jsonl(self.audit_path, {"event": "request_oracle_resolution", "approval_id": ap_id, "program": code, "amendment_id": aid})
        return {
            "ok": True, "approval_id": ap_id, "kind": "oracle_resolution", "status": "pending_human_confirmation",
            "amendment": amd, "confirm_url": f"{self.gallery.gallery_base_url}/confirm/{ap_id}",
            "expires_at": rec["expires_at"], "human_command": f"sudo sov-control-approve {ap_id} --decision {dec} --note '<your note>'",
        }

    def confirm_approval(self, *, scope: str, principal: str, approval_id: str, decision: str, reviewer: str, note: str) -> dict[str, Any]:
        """Confirm or reject a pending approval after re-verifying every pinned SHA-256 digest."""
        if not self._can_confirm(scope):
            raise AuthError("human_scope_required: cockpit tokens cannot confirm approvals (enable --allow-cockpit-confirm for solo-operator chat mode)")
        mode = "human_direct" if scope == "human" else "cockpit_delegated"
        dec = decision.strip().lower()
        if dec not in ("approve", "reject"):
            raise RailViolation("invalid_decision", "Decision must be 'approve' or 'reject'.")
        if not reviewer.strip() or not note.strip():
            raise RailViolation("missing_reviewer_or_note", "Reviewer name and note are required.")
        effective_note = note.strip() if scope == "human" else f"[cockpit_delegated:{principal}] {note.strip()}"

        ap = self.approvals.path_for(approval_id)
        with file_lock(ap):
            rec = self.approvals.get(approval_id)
            if rec.get("status") != "pending":
                raise RailViolation("approval_already_resolved", f"Approval {approval_id} is already {rec.get('status')}.")
            if datetime.fromisoformat(str(rec["expires_at"])) < datetime.now(UTC):
                rec["status"] = "expired"
                atomic_write_json(ap, rec, mode=0o600)
                raise RailViolation("approval_expired", f"Approval {approval_id} has expired; request a new one.")

            code, kind = str(rec["program"]), str(rec["kind"])
            if kind == "sprint_start":
                if dec == "reject":
                    rec["status"] = "rejected"
                    result: dict[str, Any] = {"ok": True, "approval_id": approval_id, "kind": kind, "decision": "reject", "program": code}
                else:
                    result = self._execute_sprint_start(rec, reviewer=reviewer.strip(), note=effective_note)
                    rec["status"] = "approved"
            elif kind == "oracle_resolution":
                prog = self._require_program(code)
                self._assert_phase(prog, (PHASE_RUNNING, PHASE_AFTER_ACTION), "confirm_oracle_resolution")
                if str(prog.get("current_sprint_id") or "") != str(rec.get("sprint_id") or ""):
                    raise RailViolation("sprint_changed_since_request", "Active sprint changed since approval request.")
                cpath = self.contracts.resolve_path(str(rec["oracle_contract_path"]))
                if str(cpath) != str(prog.get("oracle_contract_path") or ""):
                    raise RailViolation("oracle_contract_changed", "Program contract path changed since approval request.")
                result = resolve_oracle_amendment_in_file(
                    cpath, amendment_id=str(rec["amendment_id"]), expected_digest=str(rec["amendment_sha256"]),
                    decision=dec, reviewer=reviewer.strip(), note=effective_note,
                )
                rec["status"] = "approved" if dec == "approve" else "rejected"
            elif kind == "pillar_signoff":
                result = self._execute_pillar_signoff(rec, decision=dec, reviewer=reviewer.strip(), note=effective_note)
                rec["status"] = "approved" if dec == "approve" else "rejected"
            else:
                raise RailViolation("unknown_approval_kind", f"Unknown approval kind: {kind}")

            rec.update({"resolved_at": now_utc(), "resolved_by": reviewer.strip(), "authenticated_principal": principal, "confirmation_mode": mode, "resolution_decision": dec, "resolution_note": effective_note[:500]})
            atomic_write_json(ap, rec, mode=0o600)
        append_audit_jsonl(self.audit_path, {"event": "confirm_approval", "approval_id": approval_id, "kind": kind, "decision": dec, "reviewer": reviewer.strip(), "authenticated_principal": principal, "confirmation_mode": mode, "program": code})
        return result

    def _execute_sprint_start(self, rec: dict[str, Any], *, reviewer: str, note: str) -> dict[str, Any]:
        code, sid = str(rec["program"]), str(rec["sprint_id"])
        p = self._prog_path(code)
        with file_lock(p):
            prog = self._require_program(code)
            self._assert_phase(prog, (PHASE_PRE_SPRINT,), "confirm_sprint_start")
            if prog.get("current_sprint_id") != sid:
                raise RailViolation("sprint_changed_since_request", "Active preview sprint changed; re-request approval.")
            self._require_program_sprint(code, sid, required_status="planned")
            if self.gallery.sha256_of(str(rec["pre_sprint_html"])) != rec["pre_sprint_html_sha256"]:
                raise RailViolation("pre_sprint_html_tampered", "Pre-Sprint HTML5 Explainer changed since approval was requested.")
            csum = self.contracts.read_summary(str(prog.get("oracle_contract_path") or ""))
            if csum["path"] != rec["oracle_contract_path"] or csum["sha256"] != rec["oracle_contract_sha256"] or csum["version"] != rec["contract_version"] or csum["pending_amendments"]:
                raise RailViolation("oracle_contract_changed", "Living Oracle contract changed since approval request.")
            stories = self._check_sprint_lint(sid)
            if self._story_set_digest(stories) != rec["story_set_sha256"]:
                raise RailViolation("story_set_changed", "Sprint stories changed since approval was requested; re-review required.")
            pillar_status = self._evaluate_pillar_status(code, prog, strict=True)
            if pillar_status["required"]:
                if not pillar_status["all_approved"]:
                    raise RailViolation(
                        "missing_pillar_approvals",
                        f"Whole-App pillar sign-off is missing or stale: {', '.join(pillar_status['missing_or_stale'])}.",
                    )
                pinned_pillars = rec.get("pillar_digests")
                live_pillars = {pk: info["current_digest"] for pk, info in pillar_status["pillars"].items()}
                if not isinstance(pinned_pillars, dict) or pinned_pillars != live_pillars:
                    raise RailViolation("pillar_approvals_changed", "Whole-App blueprint/functionality/architecture changed since sprint approval was requested.")
            self.agile_human.rpc("sign_approval", program_code=code, artifact_kind="sprint", artifact_id=sid, outcome="approved", verbatim_quote=note[:300])
            self.agile_human.rpc("start_sprint", sprint_id=sid)
            prog["phase"] = PHASE_RUNNING
            prog["updated_at"] = now_utc()
            atomic_write_json(p, prog)
            loop_inst = str(prog.get("loop_instance") or code.lower())
            cpath = Path(str(prog["oracle_contract_path"]))

        loop_warning = ""
        if self.sprint_start_hook is not None:
            try:
                self.sprint_start_hook(loop_inst, sid, cpath)
            except Exception as exc:  # noqa: BLE001
                loop_warning = str(exc)[:300]
        return {"ok": True, "program": code, "sprint_id": sid, "phase": PHASE_RUNNING, "approved_by": reviewer, "loop_trigger_warning": loop_warning}

    def resume_paused_sprint(self, *, scope: str, principal: str, program: str, reason: str) -> dict[str, Any]:
        """Resume a paused active sprint in SPRINT_RUNNING (or retry a failed loop trigger) after verifying contract state."""
        if not self._can_confirm(scope):
            raise AuthError("human_scope_required: cockpit tokens cannot resume paused sprints (enable --allow-cockpit-confirm for solo-operator chat mode)")
        mode = "human_direct" if scope == "human" else "cockpit_delegated"
        code = validate_program_code(program)
        clean_reason = reason.strip()[:260]
        if not clean_reason:
            raise RailViolation("missing_reason", "Provide a non-empty reason explaining what was fixed before resuming.")
        delegated_reason = clean_reason if scope == "human" else f"[cockpit_delegated:{principal}] {clean_reason}"
        p = self._prog_path(code)
        with file_lock(p):
            prog = self._require_program(code)
            self._assert_phase(prog, (PHASE_RUNNING,), "resume_paused_sprint")
            sid = str(prog.get("current_sprint_id") or "")
            if not sid:
                raise RailViolation("missing_current_sprint", "No active sprint recorded on program.")
            csum = self.contracts.read_summary(str(prog.get("oracle_contract_path") or ""))
            if not csum["exists"] or csum.get("program") != code or csum.get("sprint_id") != sid:
                raise RailViolation("oracle_contract_mismatch", "Active Living Oracle contract is missing or does not match program/sprint.")
            if csum["pending_amendments"]:
                raise RailViolation("unresolved_oracle_amendments", "Resolve pending Living Oracle amendments before resuming the sprint.")
            sprint = self._require_program_sprint(code, sid)
            cur_status = str(sprint.get("status") or "")
            retrying_trigger = cur_status == "active" and bool(prog.get("last_loop_trigger_warning"))
            if cur_status != "paused" and not retrying_trigger:
                raise RailViolation("invalid_sprint_status", f"Sprint {sid} is {cur_status!r}, expected 'paused'.")
            if cur_status == "paused":
                self.agile_human.rpc("resume_sprint", sprint_id=sid, reason=delegated_reason[:300])
            loop_inst = str(prog.get("loop_instance") or code.lower())
            cpath = Path(str(csum["path"]))

        loop_warning = ""
        if self.sprint_start_hook is not None:
            try:
                self.sprint_start_hook(loop_inst, sid, cpath)
            except Exception as exc:  # noqa: BLE001
                loop_warning = str(exc)[:300]
        with file_lock(p):
            prog2 = self._require_program(code)
            prog2["last_loop_trigger_warning"] = loop_warning
            prog2["updated_at"] = now_utc()
            atomic_write_json(p, prog2)
        append_audit_jsonl(self.audit_path, {"event": "resume_paused_sprint", "program": code, "sprint_id": sid, "reason": delegated_reason[:300], "authenticated_principal": principal, "confirmation_mode": mode, "retrying_trigger": retrying_trigger, "loop_trigger_warning": loop_warning})
        return {"ok": True, "program": code, "sprint_id": sid, "phase": PHASE_RUNNING, "resumed": True, "retrying_trigger": retrying_trigger, "loop_trigger_warning": loop_warning}

    def get_sprint_status(self, code: str) -> dict[str, Any]:
        prog_code = validate_program_code(code)
        state = self.get_program_state(prog_code)
        sid = str(state.get("current_sprint_id") or "")
        stories = self.agile.rpc("list_sprint_stories", sprint_id=sid) if sid else []
        counts: dict[str, int] = {}
        for s in stories or []:
            st = str(s.get("status") or "unknown")
            counts[st] = counts.get(st, 0) + 1
        all_done = bool(stories) and all(str(s.get("status") or "") in ("verified", "done") for s in stories)
        return {**state, "story_counts": counts, "total_stories": len(stories or []), "all_stories_verified": all_done}

    def build_after_action(self, *, scope: str, program: str, evidence_json_path: str = "", finalize: bool = False) -> dict[str, Any]:
        code = validate_program_code(program)
        if finalize and scope != "human":
            raise AuthError("human_scope_required: finalize=true requires human scope")
        ev_path = self.contracts.resolve_evidence_path(evidence_json_path)
        p = self._prog_path(code)
        with file_lock(p):
            prog = self._require_program(code)
            self._assert_phase(prog, (PHASE_RUNNING, PHASE_AFTER_ACTION), "build_after_action")
            sid = str(prog.get("current_sprint_id") or "")
            cpath = self.contracts.resolve_path(str(prog.get("oracle_contract_path") or ""))
            html_name = validate_bundle_name(f"{code.lower()}__{sid}-after-action.html")
            html_out = self.gallery.bundles_dir / html_name
            uat_auth = Path(prog["uat_auth_file"]) if prog.get("uat_auth_file") else None
            hook_res = self.after_action_hook(cpath, str(prog.get("uat_url") or ""), uat_auth, html_out, ev_path)
            stories = self.agile.rpc("list_sprint_stories", sprint_id=sid) if sid else []
            all_done = bool(stories) and all(str(s.get("status") or "") in ("verified", "done") for s in stories)
            prog["after_action_html"] = html_name
            if prog["phase"] == PHASE_RUNNING and (all_done or finalize):
                prog["phase"] = PHASE_AFTER_ACTION
            prog["updated_at"] = now_utc()
            atomic_write_json(p, prog)
            new_phase = prog["phase"]
        append_audit_jsonl(self.audit_path, {"event": "build_after_action", "program": code, "sprint_id": sid, "phase": new_phase, "html": html_name})
        return {**self.get_program_state(code), "after_action_result": hook_res}

    def assert_ready_for_sprint_review(self, *, program: str, human_feedback: str) -> dict[str, Any]:
        code = validate_program_code(program)
        if len(human_feedback.strip()) < 10:
            raise RailViolation("missing_human_feedback", "Provide at least 10 characters of real human feedback before sprint review.")
        prog = self._require_program(code)
        self._assert_phase(prog, (PHASE_AFTER_ACTION,), "submit_sprint_review")
        aa_name = str(prog.get("after_action_html") or "")
        if not aa_name or not self.gallery.exists_regular(aa_name):
            raise RailViolation("missing_after_action_report", "Build the After-Action HTML5 Report before submitting sprint review.")
        csum = self.contracts.read_summary(str(prog.get("oracle_contract_path") or ""))
        if csum["pending_amendments"]:
            raise RailViolation("unresolved_oracle_amendments", f"{len(csum['pending_amendments'])} Living Oracle amendment(s) still NEED SIGN-OFF.", current_phase=PHASE_AFTER_ACTION, allowed_next_actions=PHASE_ALLOWED_ACTIONS[PHASE_AFTER_ACTION], details={"pending_amendments": csum["pending_amendments"]})
        return prog

    def complete_sprint_review(self, *, program: str, expected_sprint_id: str, next_sprint_id: str = "") -> dict[str, Any]:
        code = validate_program_code(program)
        p = self._prog_path(code)
        with file_lock(p):
            prog = self._require_program(code)
            self._assert_phase(prog, (PHASE_AFTER_ACTION,), "complete_sprint_review")
            if str(prog.get("current_sprint_id") or "") != expected_sprint_id:
                raise RailViolation("sprint_changed_during_review", "Current sprint changed while Stage 8 was running.")
            csum = self.contracts.read_summary(str(prog.get("oracle_contract_path") or ""))
            if csum["pending_amendments"]:
                raise RailViolation("unresolved_oracle_amendments", "New pending Oracle amendments appeared before Stage 8 completed.")
            prog["phase"] = PHASE_REEVAL_DONE
            if next_sprint_id.strip():
                prog["next_sprint_id"] = validate_identifier(next_sprint_id, "sprint_id")
            prog["updated_at"] = now_utc()
            atomic_write_json(p, prog)
        append_audit_jsonl(self.audit_path, {"event": "complete_sprint_review", "program": code, "next_sprint_id": next_sprint_id})
        return self.get_program_state(code)

    def blueprint_paths(self, program: str, *, job_id: str | None = None) -> dict[str, Path]:
        code = validate_program_code(program)
        slug = code.lower()
        blueprints_dir = (self.contracts.oracles_dir.parent / "blueprints").resolve()
        out: dict[str, Path] = {
            "blueprints_dir": blueprints_dir,
            "live_json": blueprints_dir / f"{slug}-blueprint.json",
            "alias_html": self.gallery.bundles_dir / f"{slug}-blueprint.html",
        }
        if job_id is not None:
            jid = validate_identifier(job_id, "job_id")
            staging_dir = (self.state_dir / "staging" / jid).resolve()
            out["staging_dir"] = staging_dir
            out["staged_json"] = staging_dir / f"{slug}-blueprint.json"
            out["staged_html"] = staging_dir / f"{slug}-blueprint.html"
        return out

    def assert_ready_for_blueprint(self, *, program: str) -> dict[str, Any]:
        code = validate_program_code(program)
        prog = self._require_program(code)
        self._assert_phase(prog, BLUEPRINT_ALLOWED_PHASES, "run_blueprint")
        return prog

    def prepare_blueprint_target(self, *, program: str, job_id: str) -> dict[str, Any]:
        """Validate phase, allocate monotonic target_version, and prepare job-scoped staging paths outside bundles/."""
        code = validate_program_code(program)
        jid = validate_identifier(job_id, "job_id")
        p = self._prog_path(code)
        with file_lock(p):
            prog = self._require_program(code)
            self._assert_phase(prog, BLUEPRINT_ALLOWED_PHASES, "run_blueprint")
            raw_ver = prog.get("blueprint_version")
            prev_ver = raw_ver if (isinstance(raw_ver, int) and not isinstance(raw_ver, bool) and raw_ver >= 1) else 0
            target_version = prev_ver + 1
        paths = self.blueprint_paths(code, job_id=jid)
        paths["staging_dir"].mkdir(parents=True, exist_ok=True)
        return {
            "target_version": target_version,
            "staged_json": str(paths["staged_json"]),
            "staged_html": str(paths["staged_html"]),
            "prior_json": str(paths["live_json"]) if paths["live_json"].is_file() else "",
        }

    @staticmethod
    def _atomic_write_bytes(dest: Path, raw: bytes, *, mode: int = 0o644) -> None:
        dest.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=f".{dest.name}.", suffix=".tmp", dir=str(dest.parent))
        tmp_path = Path(tmp_name)
        try:
            os.fchmod(fd, mode)
            with os.fdopen(fd, "wb") as handle:
                handle.write(raw)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_path, dest)
        except BaseException:
            tmp_path.unlink(missing_ok=True)
            raise

    def record_blueprint(
        self,
        *,
        program: str,
        job_id: str,
        staged_html: Path | str,
        staged_json: Path | str,
        version: int,
        expected_version: int,
    ) -> dict[str, Any]:
        """Atomically validate and publish staged Blueprint artifacts into gallery and blueprints_dir."""
        code = validate_program_code(program)
        jid = validate_identifier(job_id, "job_id")
        ver = require_positive_int(version, "blueprint_version")
        exp_ver = require_positive_int(expected_version, "expected_blueprint_version")
        p = self._prog_path(code)
        paths = self.blueprint_paths(code, job_id=jid)
        staging_root = paths["staging_dir"]
        html_src = Path(staged_html).resolve()
        json_src = Path(staged_json).resolve()
        if not html_src.is_relative_to(staging_root) or not json_src.is_relative_to(staging_root):
            raise RailViolation("invalid_staging_path", "Staged blueprint paths must reside inside job staging directory.")
        with file_lock(p):
            prog = self._require_program(code)
            if str(prog.get("last_blueprint_job_id") or "") == jid and prog.get("blueprint_html"):
                return self.get_program_state(code)
            self._assert_phase(prog, BLUEPRINT_ALLOWED_PHASES, "record_blueprint")
            raw_prev = prog.get("blueprint_version")
            prev_ver = raw_prev if (isinstance(raw_prev, int) and not isinstance(raw_prev, bool) and raw_prev >= 1) else 0
            if ver != exp_ver or exp_ver != prev_ver + 1:
                raise RailViolation(
                    "blueprint_version_mismatch",
                    f"Blueprint version {ver} must match allocated version {exp_ver} (expected {prev_ver + 1}).",
                )
            if html_src.is_symlink() or not html_src.is_file():
                raise RailViolation("missing_blueprint_html", f"Staged blueprint HTML not found: {html_src.name}.")
            html_bytes = html_src.read_bytes()
            if not html_bytes:
                raise RailViolation("empty_blueprint_html", "Staged blueprint HTML file is empty.")
            if json_src.is_symlink() or not json_src.is_file():
                raise RailViolation("missing_blueprint_json", f"Staged blueprint JSON not found: {json_src.name}.")
            try:
                parsed_json = json.loads(json_src.read_text(encoding="utf-8"))
            except ValueError as exc:
                raise RailViolation("corrupt_blueprint_json", "Staged blueprint JSON is malformed.") from exc
            if not isinstance(parsed_json, dict):
                raise RailViolation("corrupt_blueprint_json", "Staged blueprint JSON must be an object.")
            json_ver = parsed_json.get("version")
            if isinstance(json_ver, bool) or json_ver != ver:
                raise RailViolation(
                    "blueprint_json_version_mismatch",
                    f"Staged blueprint JSON version {json_ver!r} does not match allocated version {ver}.",
                )
            ver_html_name = validate_bundle_name(f"{code.lower()}-blueprint-v{ver}.html")
            alias_html_name = validate_bundle_name(f"{code.lower()}-blueprint.html")
            ver_html_dest = self.gallery.bundles_dir / ver_html_name
            alias_html_dest = self.gallery.bundles_dir / alias_html_name
            json_bytes = json_src.read_bytes()
            self._atomic_write_bytes(ver_html_dest, html_bytes, mode=0o644)
            self._atomic_write_bytes(alias_html_dest, html_bytes, mode=0o644)
            self._atomic_write_bytes(paths["live_json"], json_bytes, mode=0o644)
            html_sha = hashlib.sha256(html_bytes).hexdigest()
            json_sha = hashlib.sha256(json_bytes).hexdigest()
            prog["blueprint_html"] = ver_html_name
            prog["blueprint_version"] = ver
            prog["blueprint_sha256"] = html_sha
            prog["blueprint_json_sha256"] = json_sha
            prog["last_blueprint_job_id"] = jid
            prog["updated_at"] = now_utc()
            atomic_write_json(p, prog)
        shutil.rmtree(staging_root, ignore_errors=True)
        append_audit_jsonl(
            self.audit_path,
            {"event": "record_blueprint", "program": code, "job_id": jid, "html": ver_html_name, "version": ver, "sha256": html_sha[:16]},
        )
        return self.get_program_state(code)

    @staticmethod
    def _validate_agile_list(raw: Any, label: str) -> list[dict[str, Any]]:
        if not isinstance(raw, list) or not raw:
            raise RailViolation("invalid_agile_response", f"Expected non-empty list from sov-agile for {label}.")
        validated: list[dict[str, Any]] = []
        for idx, item in enumerate(raw):
            if not isinstance(item, dict):
                raise RailViolation("invalid_agile_response", f"Malformed {label}[{idx}] entry from sov-agile.")
            item_id = item.get("id")
            if not isinstance(item_id, str) or not item_id.strip():
                raise RailViolation("invalid_agile_response", f"Missing id in {label}[{idx}] from sov-agile.")
            validated.append(item)
        return sorted(validated, key=lambda x: str(x["id"]))

    def _compute_pillar_digests(self, code: str, prog: dict[str, Any]) -> tuple[dict[str, str], dict[str, str]]:
        bp_html = str(prog.get("blueprint_html") or "")
        if not bp_html or not self.gallery.exists_regular(bp_html):
            raise RailViolation("missing_blueprint_html", "Run Whole-App Blueprint before requesting 3-pillar sign-off.")
        recorded_bp_sha = prog.get("blueprint_sha256")
        if not is_sha256_hex(recorded_bp_sha):
            raise RailViolation("missing_blueprint_digest", f"Program {code} is missing a valid recorded blueprint_sha256.")
        live_bp_sha = self.gallery.sha256_of(bp_html)
        if live_bp_sha != recorded_bp_sha:
            raise RailViolation("blueprint_html_tampered", f"Live Blueprint {bp_html} digest does not match recorded SHA-256.")

        paths = self.blueprint_paths(code)
        live_json_path = paths["live_json"]
        if live_json_path.is_symlink() or not live_json_path.is_file():
            raise RailViolation("missing_blueprint_json", f"Live Blueprint JSON {live_json_path.name} not found.")
        recorded_json_sha = prog.get("blueprint_json_sha256")
        if not is_sha256_hex(recorded_json_sha):
            raise RailViolation("missing_blueprint_digest", f"Program {code} is missing a valid recorded blueprint_json_sha256.")
        json_bytes = live_json_path.read_bytes()
        live_json_sha = hashlib.sha256(json_bytes).hexdigest()
        if live_json_sha != recorded_json_sha:
            raise RailViolation("blueprint_json_tampered", f"Live Blueprint JSON {live_json_path.name} digest does not match recorded SHA-256.")
        try:
            bp_record = json.loads(json_bytes.decode("utf-8"))
        except ValueError as exc:
            raise RailViolation("corrupt_blueprint_json", "Live Blueprint JSON is malformed.") from exc
        if not isinstance(bp_record, dict) or not isinstance(bp_record.get("blueprint"), dict):
            raise RailViolation("corrupt_blueprint_json", "Live Blueprint JSON missing blueprint payload.")
        bp_payload = bp_record["blueprint"]

        visions = self._validate_agile_list(self.agile.rpc("list_visions", program_code=code), "visions")
        mvps = self._validate_agile_list(self.agile.rpc("list_mvps", program_code=code), "mvps")
        bp_ver = prog.get("blueprint_version")
        raw_cov = bp_record.get("coverage")
        coverage: dict[str, Any] = raw_cov if isinstance(raw_cov, dict) else {}
        screens = bp_payload.get("screens") if isinstance(bp_payload.get("screens"), list) else []
        invariants = bp_payload.get("ui_invariants") if isinstance(bp_payload.get("ui_invariants"), list) else []
        navigation = bp_payload.get("navigation") if isinstance(bp_payload.get("navigation"), list) else []
        csum = self.contracts.read_summary(str(prog.get("oracle_contract_path") or "")) if prog.get("oracle_contract_path") else None
        contract_sha = str(csum.get("sha256") or "") if (isinstance(csum, dict) and csum.get("exists")) else ""

        digests = {
            "functionality": canonical_sha256({
                "program": code,
                "visions": visions,
                "mvps": mvps,
                "coverage": coverage,
                "blueprint_version": bp_ver,
            }),
            "gui": canonical_sha256({
                "blueprint_html_sha256": live_bp_sha,
                "design_system": bp_payload.get("design_system"),
                "shell": bp_payload.get("shell"),
                "screens": screens,
            }),
            "architecture": canonical_sha256({
                "program": code,
                "repo_slug": str(prog.get("repo_slug") or ""),
                "blueprint_json_sha256": live_json_sha,
                "ui_invariants": invariants,
                "navigation": navigation,
                "oracle_contract_sha256": contract_sha,
            }),
        }
        cov_pct = coverage.get("coverage_pct")
        inventory = {
            "functionality": f"{len(visions)} vision(s), {len(mvps)} MVP(s), Blueprint v{bp_ver} epic coverage={cov_pct if cov_pct is not None else 'n/a'}%",
            "gui": f"Blueprint v{bp_ver} HTML ({live_bp_sha[:12]}…), {len(screens)} Desktop+Phone screen(s)",
            "architecture": f"Repo {prog.get('repo_slug')}, Blueprint JSON ({live_json_sha[:12]}…), {len(invariants)} UI invariant(s), {len(navigation)} nav target(s), contract={contract_sha[:12] or 'none'}",
        }
        return digests, inventory

    def _evaluate_pillar_status(self, code: str, prog: dict[str, Any], *, strict: bool) -> dict[str, Any]:
        bp_html = str(prog.get("blueprint_html") or "")
        if not bp_html:
            return {"required": False, "all_approved": True, "missing_or_stale": [], "pillars": {}, "inventory": {}}
        try:
            current, inventory = self._compute_pillar_digests(code, prog)
        except Exception as exc:  # noqa: BLE001
            if strict:
                if isinstance(exc, RailViolation):
                    raise
                raise RailViolation("pillar_digest_unavailable", f"Failed to verify pillar digests: {type(exc).__name__}") from exc
            err_code = exc.code if isinstance(exc, RailViolation) else type(exc).__name__
            return {
                "required": True,
                "all_approved": False,
                "missing_or_stale": list(APPROVAL_PILLARS),
                "pillars": {p: {"status": "error", "error": err_code} for p in APPROVAL_PILLARS},
                "inventory": {},
            }
        saved_map = prog.get("pillar_approvals")
        saved = saved_map if isinstance(saved_map, dict) else {}
        pillars_out: dict[str, dict[str, Any]] = {}
        missing_or_stale: list[str] = []
        for p in APPROVAL_PILLARS:
            rec = saved.get(p) if isinstance(saved.get(p), dict) else None
            cur_d = current[p]
            if rec is None:
                st = "pending"
            elif str(rec.get("digest") or "") != cur_d:
                st = "stale"
            elif rec.get("decision") == "approve":
                st = "approved"
            elif rec.get("decision") == "reject":
                st = "rejected"
            else:
                st = "stale"
            if st != "approved":
                missing_or_stale.append(p)
            pillars_out[p] = {
                "status": st,
                "current_digest": cur_d,
                "approved_digest": str(rec.get("digest") or "") if rec else "",
                "inventory": inventory[p],
                "reviewer": str(rec.get("reviewer") or "") if rec else "",
                "resolved_at": str(rec.get("resolved_at") or "") if rec else "",
                "blueprint_version": rec.get("blueprint_version") if rec else None,
            }
        return {
            "required": True,
            "all_approved": len(missing_or_stale) == 0,
            "missing_or_stale": missing_or_stale,
            "pillars": pillars_out,
            "inventory": inventory,
        }

    def request_pillar_approval(
        self,
        *,
        program: str,
        pillars: list[str] | None = None,
        summary: str = "",
    ) -> dict[str, Any]:
        """Create a pinned human confirmation request for functionality, gui, and/or architecture sign-off."""
        code = validate_program_code(program)
        target_pillars = validate_pillars(pillars, allow_none=True)
        if len(summary) > 300:
            raise RailViolation("invalid_summary", "summary must not exceed 300 characters.")
        prog = self._require_program(code)
        self._assert_phase(prog, PILLAR_SIGNOFF_PHASES, "request_pillar_approval")
        digests, inventory = self._compute_pillar_digests(code, prog)
        pinned = {p: digests[p] for p in target_pillars}
        pinned_inv = {p: inventory[p] for p in target_pillars}
        bp_html = str(prog["blueprint_html"])
        bp_url = self.gallery.url_for(bp_html)
        bp_ver = prog.get("blueprint_version")
        rec = self.approvals.create({
            "kind": "pillar_signoff",
            "program": code,
            "sprint_id": str(prog.get("current_sprint_id") or ""),
            "pillars": list(target_pillars),
            "pillar_digests": pinned,
            "pillar_inventory": pinned_inv,
            "blueprint_html": bp_html,
            "blueprint_url": bp_url,
            "blueprint_version": bp_ver,
            "blueprint_sha256": str(prog["blueprint_sha256"]),
            "summary": summary.strip() or f"Approve {', '.join(target_pillars)} for {code} (Blueprint v{bp_ver})",
        })
        aid = str(rec["approval_id"])
        append_audit_jsonl(
            self.audit_path,
            {"event": "request_pillar_approval", "approval_id": aid, "program": code, "pillars": list(target_pillars), "blueprint_version": bp_ver},
        )
        return {
            "ok": True,
            "approval_id": aid,
            "kind": "pillar_signoff",
            "status": "pending_human_confirmation",
            "pillars": list(target_pillars),
            "pillar_digests": pinned,
            "pillar_inventory": pinned_inv,
            "blueprint_url": bp_url,
            "confirm_url": f"{self.gallery.gallery_base_url}/confirm/{aid}",
            "expires_at": rec["expires_at"],
            "human_command": f"sudo sov-control-approve {aid} --decision approve --note 'Approved {', '.join(target_pillars)}'",
        }

    def _execute_pillar_signoff(self, rec: dict[str, Any], *, decision: str, reviewer: str, note: str) -> dict[str, Any]:
        code = str(rec["program"])
        raw_pillars = rec.get("pillars")
        if not isinstance(raw_pillars, list) or not raw_pillars:
            raise RailViolation("corrupt_pillar_approval", "Approval record missing explicit pillars list.")
        try:
            target_pillars = validate_pillars(raw_pillars, allow_none=False)
        except RailViolation as exc:
            raise RailViolation("corrupt_pillar_approval", f"Approval record has invalid pillars: {exc.message}") from exc
        pinned = rec.get("pillar_digests")
        if not isinstance(pinned, dict) or set(pinned.keys()) != set(target_pillars):
            raise RailViolation("corrupt_pillar_approval", "Approval record pillar_digests keys do not match pillars.")
        for pillar in target_pillars:
            if not is_sha256_hex(pinned.get(pillar)):
                raise RailViolation("corrupt_pillar_approval", f"Approval record has invalid SHA-256 digest for pillar {pillar!r}.")
        p = self._prog_path(code)
        with file_lock(p):
            prog = self._require_program(code)
            self._assert_phase(prog, PILLAR_SIGNOFF_PHASES, "confirm_pillar_signoff")
            live, _ = self._compute_pillar_digests(code, prog)
            for pillar in target_pillars:
                if pinned[pillar] != live[pillar]:
                    raise RailViolation(
                        "pillar_digest_drifted",
                        f"Pillar {pillar!r} artifact changed since approval was requested; re-request approval.",
                    )
            approvals_map = prog.get("pillar_approvals")
            if not isinstance(approvals_map, dict):
                approvals_map = {}
            now = now_utc()
            for pillar in target_pillars:
                approvals_map[pillar] = {
                    "decision": decision,
                    "digest": live[pillar],
                    "reviewer": reviewer,
                    "note": note[:300],
                    "resolved_at": now,
                    "approval_id": str(rec["approval_id"]),
                    "blueprint_version": prog.get("blueprint_version"),
                }
            prog["pillar_approvals"] = approvals_map
            prog["updated_at"] = now
            atomic_write_json(p, prog)
        state = self.get_program_state(code)
        return {
            "ok": True,
            "approval_id": str(rec["approval_id"]),
            "kind": "pillar_signoff",
            "decision": decision,
            "program": code,
            "pillars": list(target_pillars),
            "pillar_approvals": state["pillar_approvals"],
            "all_pillars_approved": state["all_pillars_approved"],
        }
