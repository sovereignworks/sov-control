"""Blueprint staging/publishing and 3-Pillar Whole-App Sign-Off mixin for ControlPlane."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .models import (
    APPROVAL_PILLARS,
    BLUEPRINT_ALLOWED_PHASES,
    PILLAR_SIGNOFF_PHASES,
    RailViolation,
    append_audit_jsonl,
    atomic_write_json,
    canonical_sha256,
    file_lock,
    is_sha256_hex,
    now_utc,
    require_positive_int,
    validate_bundle_name,
    validate_identifier,
    validate_pillars,
    validate_program_code,
)

if TYPE_CHECKING:
    from .clients import AgileRPCClient, BundleGallery, ContractInspector
    from .hooks import ApprovalStore


class BlueprintPillarMixin:
    """Cohesive Blueprint lifecycle and 3-Pillar Sign-Off methods mixed into ControlPlane."""

    if TYPE_CHECKING:
        state_dir: Path
        audit_path: Path
        agile: AgileRPCClient
        contracts: ContractInspector
        gallery: BundleGallery
        approvals: ApprovalStore

        def _prog_path(self, code: str) -> Path:
            ...

        def _require_program(self, code: str) -> dict[str, Any]:
            ...

        def _assert_phase(
            self, prog: dict[str, Any], allowed: tuple[str, ...], action: str
        ) -> None:
            ...

        def _safe_bundle_url(self, name: str) -> str | None:
            ...

        def _can_confirm(self, scope: str) -> bool:
            ...

        def get_program_state(self, code: str) -> dict[str, Any]:
            ...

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
