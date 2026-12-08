"""Deterministic 7-phase SovWorks state-machine-on-rails with role-separated human trust gates."""
from __future__ import annotations

import json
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
    PHASE_AFTER_ACTION,
    PHASE_ALLOWED_ACTIONS,
    PHASE_CHUNGUS,
    PHASE_INIT,
    PHASE_PRE_SPRINT,
    PHASE_REEVAL_DONE,
    PHASE_RUNNING,
    PHASE_VISION,
    AuthError,
    RailViolation,
    append_audit_jsonl,
    atomic_write_json,
    file_lock,
    now_utc,
    resolve_oracle_amendment_in_file,
    validate_bundle_name,
    validate_identifier,
    validate_program_code,
)


class ControlPlane:
    """Authoritative on-rails lifecycle controller for SovereignWorks programs."""

    def __init__(
        self,
        *,
        state_dir: Path,
        agile: AgileRPCClient,
        contracts: ContractInspector,
        gallery: BundleGallery,
        init_oracle_hook: InitOracleHook | None = None,
        after_action_hook: AfterActionHook | None = None,
        sprint_start_hook: SprintStartHook | None = None,
    ) -> None:
        self.state_dir = state_dir.resolve()
        self.programs_dir = self.state_dir / "programs"
        self.approvals = ApprovalStore(self.state_dir / "approvals")
        self.audit_path = self.state_dir / "audit.jsonl"
        self.agile = agile
        self.contracts = contracts
        self.gallery = gallery
        self.init_oracle_hook = init_oracle_hook or default_init_oracle
        self.after_action_hook = after_action_hook or default_after_action
        self.sprint_start_hook = sprint_start_hook

    def _prog_path(self, code: str) -> Path:
        return self.programs_dir / f"{validate_program_code(code)}.json"

    def _load_program(self, code: str) -> dict[str, Any] | None:
        p = self._prog_path(code)
        if not p.is_file():
            return None
        return json.loads(p.read_text(encoding="utf-8"))

    def _require_program(self, code: str) -> dict[str, Any]:
        prog = self._load_program(code)
        if prog is None:
            raise RailViolation(
                "program_not_registered",
                f"Program {code} is not registered in sov-control.",
                current_phase=PHASE_INIT,
                allowed_next_actions=PHASE_ALLOWED_ACTIONS[PHASE_INIT],
            )
        return prog

    def _assert_phase(self, prog: dict[str, Any], allowed: tuple[str, ...], action: str) -> None:
        cur = str(prog.get("phase") or PHASE_INIT)
        if cur not in allowed:
            raise RailViolation(
                "invalid_phase_transition",
                f"Action '{action}' is blocked in phase '{cur}'. Required phase: {' or '.join(allowed)}.",
                current_phase=cur,
                allowed_next_actions=PHASE_ALLOWED_ACTIONS.get(cur, ()),
            )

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
            raise RailViolation(
                "sprint_lint_failed",
                f"{len(failures)} sprint stories failed deterministic lint_story.",
                details={"lint_failures": failures},
            )
        return stories

    def get_approval(self, approval_id: str) -> dict[str, Any]:
        return self.approvals.get(approval_id)

    def list_programs(self) -> list[dict[str, Any]]:
        if not self.programs_dir.is_dir():
            return []
        items = []
        for p in sorted(self.programs_dir.glob("*.json")):
            data = json.loads(p.read_text(encoding="utf-8"))
            items.append({"program": data["program"], "phase": data["phase"], "repo_slug": data.get("repo_slug"), "current_sprint_id": data.get("current_sprint_id")})
        return items

    def _safe_bundle_url(self, name: str) -> str | None:
        if not name:
            return None
        try:
            self.gallery.read_bytes(name)
            return self.gallery.url_for(name)
        except (FileNotFoundError, RailViolation):
            return None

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
        if u := self._safe_bundle_url(str(prog.get("pre_sprint_html") or "")):
            bundle_urls["pre_sprint"] = u
        if u := self._safe_bundle_url(str(prog.get("after_action_html") or "")):
            bundle_urls["after_action"] = u
        phase = str(prog["phase"])
        return {
            "ok": True, "registered": True, "program": prog_code, "repo_slug": prog.get("repo_slug"),
            "uat_url": prog.get("uat_url"), "phase": phase, "current_sprint_id": prog.get("current_sprint_id"),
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
        code = validate_program_code(program)
        p = self._prog_path(code)
        with file_lock(p):
            if p.is_file():
                cur = json.loads(p.read_text(encoding="utf-8"))
                raise RailViolation("program_already_registered", f"Program {code} is already registered in phase {cur['phase']}.", current_phase=cur["phase"], allowed_next_actions=PHASE_ALLOWED_ACTIONS.get(cur["phase"], ()))
            atomic_write_json(p, {
                "program": code, "repo_slug": repo_slug.strip(), "uat_url": uat_url.strip(),
                "uat_auth_file": uat_auth_file.strip(), "loop_instance": loop_instance.strip() or code.lower(),
                "phase": PHASE_VISION, "current_sprint_id": "", "oracle_contract_path": "",
                "pre_sprint_html": "", "after_action_html": "", "created_at": now_utc(), "updated_at": now_utc(),
            })
        append_audit_jsonl(self.audit_path, {"event": "register_program", "program": code, "repo_slug": repo_slug})
        return self.get_program_state(code)

    def sync_program_state(
        self, *, program: str, repo_slug: str, uat_url: str, sprint_id: str,
        oracle_contract_path: str, pre_sprint_html: str, after_action_html: str = "",
        uat_auth_file: str = "", loop_instance: str = "",
    ) -> dict[str, Any]:
        """Verified onboarding for an already-in-flight program; checks real sov-agile + disk artifacts."""
        code, sid = validate_program_code(program), validate_identifier(sprint_id, "sprint_id")
        if not (self.agile.rpc("list_visions", program_code=code) or []) or not (self.agile.rpc("list_mvps", program_code=code) or []):
            raise RailViolation("missing_vision_or_mvp", f"{code} must have an existing Vision and MVP in sov-agile before sync.")
        sprint = next((s for s in (self.agile.rpc("list_sprints", program_code=code) or []) if str(s.get("id")) == sid), None)
        if sprint is None:
            raise RailViolation("sprint_not_found", f"Sprint {sid} not found in sov-agile for {code}.")
        cpath = self.contracts.resolve_path(oracle_contract_path)
        csum = self.contracts.read_summary(str(cpath))
        if not csum["exists"] or csum["active_oracles"] < 1:
            raise RailViolation("missing_oracle_contract", f"Valid Living Oracle contract with >=1 active oracle required at {cpath.name}.")
        pre_name = validate_bundle_name(pre_sprint_html)
        if not self._safe_bundle_url(pre_name):
            raise RailViolation("missing_pre_sprint_html", f"Pre-Sprint HTML5 bundle {pre_name} not found in gallery.")
        aa_name = validate_bundle_name(after_action_html) if after_action_html else ""
        if aa_name and not self._safe_bundle_url(aa_name):
            raise RailViolation("missing_after_action_html", f"After-Action HTML5 bundle {aa_name} not found.")
        sp_status = str(sprint.get("status") or "planned").lower()
        phase = PHASE_RUNNING if sp_status == "active" else (PHASE_AFTER_ACTION if sp_status == "closed" and aa_name else PHASE_PRE_SPRINT)
        p = self._prog_path(code)
        with file_lock(p):
            atomic_write_json(p, {
                "program": code, "repo_slug": repo_slug.strip(), "uat_url": uat_url.strip(),
                "uat_auth_file": uat_auth_file.strip(), "loop_instance": loop_instance.strip() or code.lower(),
                "phase": phase, "current_sprint_id": sid, "oracle_contract_path": str(cpath),
                "pre_sprint_html": pre_name, "after_action_html": aa_name,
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
            visions = self.agile.rpc("list_visions", program_code=code) or []
            mvps = self.agile.rpc("list_mvps", program_code=code) or []
            if not visions or not mvps:
                raise RailViolation(
                    "vision_or_mvp_missing",
                    "Cannot lock vision: create at least one Vision and one MVP in sov-agile first.",
                    current_phase=PHASE_VISION, allowed_next_actions=PHASE_ALLOWED_ACTIONS[PHASE_VISION],
                )
            prog["phase"] = PHASE_CHUNGUS
            prog["updated_at"] = now_utc()
            atomic_write_json(p, prog)
        append_audit_jsonl(self.audit_path, {"event": "lock_vision", "program": code, "note": note.strip()[:300]})
        return self.get_program_state(code)

    def complete_chungus(self, *, program: str, sprint_id: str) -> dict[str, Any]:
        code = validate_program_code(program)
        sid = validate_identifier(sprint_id, "sprint_id")
        p = self._prog_path(code)
        with file_lock(p):
            prog = self._require_program(code)
            self._assert_phase(prog, (PHASE_CHUNGUS,), "complete_chungus")
            self._check_sprint_lint(sid)
            prog["phase"] = PHASE_PRE_SPRINT
            prog["current_sprint_id"] = sid
            prog["updated_at"] = now_utc()
            atomic_write_json(p, prog)
        append_audit_jsonl(self.audit_path, {"event": "complete_chungus", "program": code, "sprint_id": sid})
        return self.get_program_state(code)

    def generate_pre_sprint_preview(
        self,
        *,
        program: str,
        sprint_id: str,
        seed: dict[str, Any],
    ) -> dict[str, Any]:
        code = validate_program_code(program)
        sid = validate_identifier(sprint_id, "sprint_id")
        if not isinstance(seed, dict) or not isinstance(seed.get("oracles"), list) or not seed["oracles"]:
            raise RailViolation("invalid_seed", "Seed JSON must include at least one expected Living Oracle.")
        p = self._prog_path(code)
        with file_lock(p):
            prog = self._require_program(code)
            self._assert_phase(prog, (PHASE_PRE_SPRINT, PHASE_REEVAL_DONE), "generate_pre_sprint_preview")
            self._check_sprint_lint(sid)
            slug = f"{code.lower()}-{sid[:8]}"
            contract_out = self.contracts.resolve_path(f"{slug}.json")
            html_name = validate_bundle_name(f"{slug}-pre.html")
            html_out = self.gallery.bundles_dir / html_name
            enriched = {**seed, "program": code, "sprint_id": sid, "uat_url": seed.get("uat_url") or prog.get("uat_url", "")}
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
        """Cockpit-scoped proposal: validates all 5 sprint-start rails and returns a human-only confirm URL."""
        code = validate_program_code(program)
        sid = validate_identifier(sprint_id, "sprint_id")
        prog = self._require_program(code)
        self._assert_phase(prog, (PHASE_PRE_SPRINT,), "request_sprint_approval")
        if prog.get("current_sprint_id") != sid:
            raise RailViolation(
                "sprint_id_mismatch",
                f"Requested sprint {sid} does not match previewed sprint {prog.get('current_sprint_id')!r}.",
                current_phase=PHASE_PRE_SPRINT, allowed_next_actions=PHASE_ALLOWED_ACTIONS[PHASE_PRE_SPRINT],
            )
        pre_name = str(prog.get("pre_sprint_html") or "")
        if not pre_name:
            raise RailViolation("missing_pre_sprint_html", "Generate the Pre-Sprint HTML5 Explainer before requesting approval.")
        pre_sha = self.gallery.sha256_of(pre_name)
        csum = self.contracts.read_summary(str(prog.get("oracle_contract_path") or ""))
        if not csum["exists"] or csum["active_oracles"] < 1:
            raise RailViolation("missing_oracle_contract", "Living Oracle contract v1 with >=1 active oracle is required.")
        if csum["pending_amendments"]:
            raise RailViolation("unresolved_oracle_amendments", "Resolve all pending Living Oracle amendments first.")
        stories = self._check_sprint_lint(sid)

        rec = self.approvals.create({
            "kind": "sprint_start", "program": code, "sprint_id": sid,
            "summary": summary.strip()[:300] or f"Approve and start {code} sprint {sid[:8]} ({len(stories)} stories)",
            "pre_sprint_html": pre_name, "pre_sprint_url": self.gallery.url_for(pre_name),
            "pre_sprint_html_sha256": pre_sha, "contract_version": csum["version"], "story_count": len(stories),
        })
        approval_id = str(rec["approval_id"])
        append_audit_jsonl(self.audit_path, {"event": "request_sprint_approval", "approval_id": approval_id, "program": code, "sprint_id": sid})
        return {
            "ok": True, "approval_id": approval_id, "kind": "sprint_start", "status": "pending_human_confirmation",
            "confirm_url": f"{self.gallery.gallery_base_url}/confirm/{approval_id}", "pre_sprint_url": rec["pre_sprint_url"],
            "expires_at": rec["expires_at"], "human_command": f"sudo sov-control-approve {approval_id} --decision approve --note 'LGTM'",
        }

    def request_oracle_resolution(self, *, program: str, amendment_id: str, proposed_decision: str, rationale: str) -> dict[str, Any]:
        """Cockpit-scoped proposal for human sign-off on a NEEDS SIGN-OFF Living Oracle amendment."""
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
            "kind": "oracle_resolution", "program": code, "sprint_id": prog.get("current_sprint_id"),
            "amendment_id": aid, "oracle_id": amd["oracle_id"], "proposed_decision": dec,
            "summary": f"{dec.upper()} {aid} ({amd['oracle_id']}): {rationale.strip()[:220]}",
            "amendment": amd, "rationale": rationale.strip()[:500],
        })
        approval_id = str(rec["approval_id"])
        append_audit_jsonl(self.audit_path, {"event": "request_oracle_resolution", "approval_id": approval_id, "program": code, "amendment_id": aid})
        return {
            "ok": True, "approval_id": approval_id, "kind": "oracle_resolution", "status": "pending_human_confirmation",
            "amendment": amd, "confirm_url": f"{self.gallery.gallery_base_url}/confirm/{approval_id}",
            "expires_at": rec["expires_at"], "human_command": f"sudo sov-control-approve {approval_id} --decision {dec} --note '<your note>'",
        }

    def confirm_approval(
        self,
        *,
        scope: str,
        approval_id: str,
        decision: str,
        reviewer: str,
        note: str,
    ) -> dict[str, Any]:
        """HUMAN-ONLY confirmation endpoint. Mechanically rejects cockpit/non-human tokens."""
        if scope != "human":
            raise AuthError("human_scope_required: cockpit tokens cannot confirm approvals")
        dec = decision.strip().lower()
        if dec not in ("approve", "reject"):
            raise RailViolation("invalid_decision", "Decision must be 'approve' or 'reject'.")
        if not reviewer.strip() or not note.strip():
            raise RailViolation("missing_reviewer_or_note", "Reviewer name and note are required.")

        ap = self.approvals.path_for(approval_id)
        with file_lock(ap):
            if not ap.is_file():
                raise RailViolation("approval_not_found", f"Approval {approval_id} not found.")
            rec = json.loads(ap.read_text(encoding="utf-8"))
            if rec.get("status") != "pending":
                raise RailViolation("approval_already_resolved", f"Approval {approval_id} is already {rec.get('status')}.")
            if datetime.fromisoformat(str(rec["expires_at"])) < datetime.now(UTC):
                rec["status"] = "expired"
                atomic_write_json(ap, rec, mode=0o600)
                raise RailViolation("approval_expired", f"Approval {approval_id} has expired; request a new one.")

            code = str(rec["program"])
            kind = str(rec["kind"])
            result: dict[str, Any]
            if kind == "sprint_start":
                if dec == "reject":
                    rec["status"] = "rejected"
                    result = {"ok": True, "approval_id": approval_id, "kind": kind, "decision": "reject", "program": code}
                else:
                    result = self._execute_sprint_start(rec, reviewer=reviewer.strip(), note=note.strip())
                    rec["status"] = "approved"
            elif kind == "oracle_resolution":
                prog = self._require_program(code)
                cpath = self.contracts.resolve_path(str(prog.get("oracle_contract_path") or ""))
                result = resolve_oracle_amendment_in_file(
                    cpath,
                    amendment_id=str(rec["amendment_id"]),
                    decision=dec,
                    reviewer=reviewer.strip(),
                    note=note.strip(),
                )
                rec["status"] = "approved" if dec == "approve" else "rejected"
            else:
                raise RailViolation("unknown_approval_kind", f"Unknown approval kind: {kind}")

            rec["resolved_at"] = now_utc()
            rec["resolved_by"] = reviewer.strip()
            rec["resolution_decision"] = dec
            rec["resolution_note"] = note.strip()[:500]
            atomic_write_json(ap, rec, mode=0o600)
        append_audit_jsonl(self.audit_path, {"event": "confirm_approval", "approval_id": approval_id, "kind": kind, "decision": dec, "reviewer": reviewer.strip(), "program": code})
        return result

    def _execute_sprint_start(self, rec: dict[str, Any], *, reviewer: str, note: str) -> dict[str, Any]:
        code = str(rec["program"])
        sid = str(rec["sprint_id"])
        p = self._prog_path(code)
        with file_lock(p):
            prog = self._require_program(code)
            self._assert_phase(prog, (PHASE_PRE_SPRINT,), "confirm_sprint_start")
            if prog.get("current_sprint_id") != sid:
                raise RailViolation("sprint_changed_since_request", "Active preview sprint changed; re-request approval.")
            if self.gallery.sha256_of(str(rec["pre_sprint_html"])) != rec["pre_sprint_html_sha256"]:
                raise RailViolation("pre_sprint_html_tampered", "Pre-Sprint HTML5 Explainer changed since approval was requested; re-review required.")
            csum = self.contracts.read_summary(str(prog.get("oracle_contract_path") or ""))
            if csum["version"] != rec["contract_version"] or csum["pending_amendments"]:
                raise RailViolation("oracle_contract_changed", "Living Oracle contract changed since approval request; re-review required.")
            self._check_sprint_lint(sid)
            self.agile.rpc("sign_approval", scope_type="sprint", scope_id=sid, signer=reviewer, rationale=note[:300])
            self.agile.rpc("start_sprint", sprint_id=sid)
            prog["phase"] = PHASE_RUNNING
            prog["updated_at"] = now_utc()
            atomic_write_json(p, prog)
        if self.sprint_start_hook is not None:
            self.sprint_start_hook(code, sid, Path(str(prog["oracle_contract_path"])))
        return {"ok": True, "program": code, "sprint_id": sid, "phase": PHASE_RUNNING, "approved_by": reviewer}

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

    def build_after_action(
        self,
        *,
        program: str,
        evidence_json_path: str = "",
        finalize: bool = False,
    ) -> dict[str, Any]:
        code = validate_program_code(program)
        p = self._prog_path(code)
        with file_lock(p):
            prog = self._require_program(code)
            self._assert_phase(prog, (PHASE_RUNNING, PHASE_AFTER_ACTION), "build_after_action")
            sid = str(prog.get("current_sprint_id") or "")
            cpath = self.contracts.resolve_path(str(prog.get("oracle_contract_path") or ""))
            html_name = validate_bundle_name(f"{code.lower()}-{sid[:8]}-after-action.html")
            html_out = self.gallery.bundles_dir / html_name
            uat_auth = Path(prog["uat_auth_file"]) if prog.get("uat_auth_file") else None
            ev_path = Path(evidence_json_path) if evidence_json_path.strip() else None
            hook_res = self.after_action_hook(cpath, str(prog.get("uat_url") or ""), uat_auth, html_out, ev_path)

            stories = self.agile.rpc("list_sprint_stories", sprint_id=sid) if sid else []
            all_done = bool(stories) and all(str(s.get("status") or "") in ("verified", "done") for s in stories)
            prog["after_action_html"] = html_name
            if prog["phase"] == PHASE_RUNNING and (all_done or finalize):
                prog["phase"] = PHASE_AFTER_ACTION
            prog["updated_at"] = now_utc()
            atomic_write_json(p, prog)
        append_audit_jsonl(self.audit_path, {"event": "build_after_action", "program": code, "sprint_id": sid, "phase": prog["phase"], "html": html_name})
        return {**self.get_program_state(code), "after_action_result": hook_res}

    def assert_ready_for_sprint_review(self, *, program: str, human_feedback: str) -> dict[str, Any]:
        code = validate_program_code(program)
        if len(human_feedback.strip()) < 10:
            raise RailViolation("missing_human_feedback", "Provide at least 10 characters of real human feedback before sprint review.")
        prog = self._require_program(code)
        self._assert_phase(prog, (PHASE_AFTER_ACTION,), "submit_sprint_review")
        aa_name = str(prog.get("after_action_html") or "")
        if not aa_name:
            raise RailViolation("missing_after_action_report", "Build the After-Action HTML5 Report before submitting sprint review.")
        try:
            self.gallery.read_bytes(aa_name)
        except FileNotFoundError as exc:
            raise RailViolation("missing_after_action_report", f"After-Action HTML5 bundle {aa_name} is missing.") from exc
        csum = self.contracts.read_summary(str(prog.get("oracle_contract_path") or ""))
        if csum["pending_amendments"]:
            raise RailViolation(
                "unresolved_oracle_amendments",
                f"{len(csum['pending_amendments'])} Living Oracle amendment(s) still NEED SIGN-OFF. Resolve them via human confirmation first.",
                current_phase=PHASE_AFTER_ACTION,
                allowed_next_actions=PHASE_ALLOWED_ACTIONS[PHASE_AFTER_ACTION],
                details={"pending_amendments": csum["pending_amendments"]},
            )
        return prog

    def complete_sprint_review(self, *, program: str, next_sprint_id: str = "") -> dict[str, Any]:
        code = validate_program_code(program)
        p = self._prog_path(code)
        with file_lock(p):
            prog = self._require_program(code)
            self._assert_phase(prog, (PHASE_AFTER_ACTION,), "complete_sprint_review")
            prog["phase"] = PHASE_REEVAL_DONE
            if next_sprint_id.strip():
                prog["next_sprint_id"] = validate_identifier(next_sprint_id, "sprint_id")
            prog["updated_at"] = now_utc()
            atomic_write_json(p, prog)
        append_audit_jsonl(self.audit_path, {"event": "complete_sprint_review", "program": code, "next_sprint_id": next_sprint_id})
        return self.get_program_state(code)
