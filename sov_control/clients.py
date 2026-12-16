"""Bounded HTTP client for sov-agile and safe filesystem views for contracts, auth/evidence & HTML5 bundles."""
from __future__ import annotations

import hashlib
import importlib
import json
import os
import re
import stat
import urllib.error
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .models import AuthError, RailViolation, amendment_digest, file_lock, list_pending_amendments, validate_bundle_name

_MAX_BUNDLE_BYTES = 10 * 1024 * 1024
_UAT_AUTH_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,40}_uat_[a-z0-9_-]{1,40}\.json$")
_EVIDENCE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,119}\.json$")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        del msg, newurl
        raise urllib.error.HTTPError(req.full_url, code, "redirect_blocked", headers, fp)


class AgileRPCClient:
    """Minimal stdlib client for sov-agile /v1/rpc (fail-closed, no redirects)."""

    def __init__(self, base_url: str, token: str, *, timeout_s: float = 20.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.token = token.strip()
        self.timeout_s = timeout_s
        self._opener = urllib.request.build_opener(_NoRedirect())

    def rpc(self, op: str, **args: Any) -> Any:
        body = json.dumps({"schema_version": 1, "op": op, "args": args}).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}/v1/rpc", data=body,
            headers={"Authorization": f"Bearer {self.token}", "Content-Type": "application/json"},
            method="POST",
        )
        try:
            with self._opener.open(req, timeout=self.timeout_s) as resp:
                data = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")[:300]
            raise RailViolation("agile_rpc_http_error", f"sov-agile {op} HTTP {exc.code}: {detail}") from exc
        except (OSError, ValueError) as exc:
            raise RailViolation("agile_rpc_error", f"sov-agile {op} failed: {exc}") from exc
        if not isinstance(data, dict) or not data.get("ok"):
            raise RailViolation("agile_rpc_rejected", f"sov-agile {op} rejected: {data}")
        return data.get("result")


class ContractInspector:
    """Safe reader & path confiner for Living Oracle contracts, UAT auth files, and evidence JSON."""

    def __init__(
        self,
        oracles_dir: Path,
        *,
        auth_dir: Path = Path("/etc/sovworks"),
        evidence_dir: Path = Path("/var/lib/sovworks/qa/evidence"),
    ) -> None:
        self.oracles_dir = oracles_dir.resolve()
        self.auth_dir = auth_dir.resolve()
        self.evidence_dir = evidence_dir.resolve()

    def resolve_path(self, filename_or_path: str) -> Path:
        raw = str(filename_or_path or "").strip()
        if not raw or ".." in Path(raw).parts:
            raise RailViolation("missing_contract_path", "Oracle contract path is invalid or empty")
        cand = Path(raw)
        if not cand.is_absolute():
            cand = self.oracles_dir / cand
        if cand.parent.resolve() != self.oracles_dir or cand.suffix != ".json":
            raise RailViolation("contract_outside_root", f"Oracle contract must live directly under {self.oracles_dir}")
        if cand.is_symlink():
            raise RailViolation("contract_symlink_forbidden", "Oracle contract cannot be a symlink")
        return self.oracles_dir / cand.name

    def resolve_uat_auth_file(self, path_str: str) -> str:
        raw = str(path_str or "").strip()
        if not raw:
            return ""
        cand = Path(raw)
        if not cand.is_absolute():
            cand = self.auth_dir / cand
        if cand.parent.resolve() != self.auth_dir or not _UAT_AUTH_RE.match(cand.name) or cand.is_symlink():
            raise RailViolation("invalid_uat_auth_file", f"uat_auth_file must match *_uat_*.json directly inside {self.auth_dir}")
        return str(self.auth_dir / cand.name)

    def resolve_evidence_path(self, path_str: str) -> Path | None:
        raw = str(path_str or "").strip()
        if not raw:
            return None
        cand = Path(raw)
        if not cand.is_absolute():
            cand = self.evidence_dir / cand
        if cand.parent.resolve() != self.evidence_dir or not _EVIDENCE_RE.match(cand.name) or cand.is_symlink():
            raise RailViolation("invalid_evidence_path", f"evidence_json_path must be a non-symlink .json inside {self.evidence_dir}")
        return self.evidence_dir / cand.name

    def read_summary(self, path_str: str) -> dict[str, Any]:
        cpath = self.resolve_path(path_str)
        if not cpath.is_file():
            return {"exists": False, "path": str(cpath), "sha256": "", "version": 0, "active_oracles": 0, "has_history": False, "pending_amendments": []}
        with file_lock(cpath):
            raw_bytes = cpath.read_bytes()
        try:
            data = json.loads(raw_bytes.decode("utf-8"))
        except ValueError as exc:
            raise RailViolation("invalid_contract", f"Malformed contract JSON: {cpath.name}") from exc
        if not isinstance(data, dict) or not isinstance(data.get("oracles"), list):
            raise RailViolation("invalid_contract", f"Malformed contract: {cpath.name}")
        active = [o for o in data["oracles"] if isinstance(o, dict) and str(o.get("status") or "").lower() == "active"]
        pending = list_pending_amendments(data)
        evals = data.get("evaluations") if isinstance(data.get("evaluations"), list) else []
        amds = data.get("amendments") if isinstance(data.get("amendments"), list) else []
        latest_eval = evals[-1] if evals and isinstance(evals[-1], dict) else None
        try:
            ver = int(data.get("version") or 1)
        except (TypeError, ValueError) as exc:
            raise RailViolation("invalid_contract", f"Non-numeric version in {cpath.name}") from exc
        return {
            "exists": True, "path": str(cpath), "sha256": hashlib.sha256(raw_bytes).hexdigest(),
            "version": ver, "program": str(data.get("program") or ""),
            "sprint_id": str(data.get("sprint_id") or ""), "active_oracles": len(active),
            "has_history": bool(evals or amds or ver > 1),
            "pending_amendments": [
                {
                    "amendment_id": str(a.get("amendment_id") or ""), "oracle_id": str(a.get("oracle_id") or ""),
                    "action": str(a.get("action") or ""), "direction": str(a.get("direction") or ""),
                    "reason": str(a.get("reason") or "")[:300], "evidence": str(a.get("evidence") or "")[:300],
                    "before": a.get("before"), "after": a.get("after"), "digest": amendment_digest(a),
                }
                for a in pending
            ],
            "latest_evaluation_ok": (bool(latest_eval.get("ok")) if latest_eval is not None else None),
        }


class BundleGallery:
    """Read-only safe catalog & file reader for self-contained HTML5 sprint bundles (strict O_NOFOLLOW)."""

    def __init__(self, bundles_dir: Path, gallery_base_url: str) -> None:
        self.bundles_dir = bundles_dir.resolve()
        self.gallery_base_url = gallery_base_url.rstrip("/")

    def url_for(self, filename: str) -> str:
        return f"{self.gallery_base_url}/bundles/{validate_bundle_name(filename)}"

    def _open_nofollow(self, filename: str) -> tuple[int, os.stat_result]:
        safe = validate_bundle_name(filename)
        target = self.bundles_dir / safe
        try:
            fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except OSError as exc:
            raise FileNotFoundError(safe) from exc
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_size <= 0 or st.st_size > _MAX_BUNDLE_BYTES:
                raise FileNotFoundError(safe)
            return fd, st
        except BaseException:
            os.close(fd)
            raise

    def exists_regular(self, filename: str) -> bool:
        try:
            fd, _ = self._open_nofollow(filename)
            os.close(fd)
            return True
        except (FileNotFoundError, RailViolation):
            return False

    def read_bytes(self, filename: str) -> bytes:
        fd, _ = self._open_nofollow(filename)
        with os.fdopen(fd, "rb") as handle:
            raw = handle.read(_MAX_BUNDLE_BYTES + 1)
        if len(raw) > _MAX_BUNDLE_BYTES:
            raise FileNotFoundError(filename)
        return raw

    def sha256_of(self, filename: str) -> str:
        return hashlib.sha256(self.read_bytes(filename)).hexdigest()

    def list_bundles(self) -> list[dict[str, Any]]:
        if not self.bundles_dir.is_dir():
            return []
        items: list[dict[str, Any]] = []
        for entry in self.bundles_dir.iterdir():
            try:
                safe = validate_bundle_name(entry.name)
                fd, st = self._open_nofollow(safe)
                os.close(fd)
            except (FileNotFoundError, RailViolation, OSError):
                continue
            items.append({"name": safe, "url": self.url_for(safe), "size_bytes": st.st_size, "mtime": st.st_mtime})
        return sorted(items, key=lambda i: i["mtime"], reverse=True)


SPECIALIST_SCOPE = "specialist_code_auditor"
HQ_OPS_SCOPE = "specialist_hq_ops"
HQ_AULE_SCOPE = "specialist_hq_aule"
_HQ_OPS_SCOPES = frozenset({HQ_OPS_SCOPE, HQ_AULE_SCOPE})
SPECIALIST_TOOL_CATALOG: list[dict[str, Any]] = [
    {
        "name": "invoke_specialist_code_auditor",
        "description": "Invoke host-pinned tool-free read-only code_auditor role with portable durable follow-up.",
        "inputSchema": {
            "type": "object",
            "required": ["request_id", "task"],
            "properties": {
                "request_id": {"type": "string"},
                "task": {"type": "string"},
                "evidence_refs": {"type": "array", "items": {"type": "string"}},
                "alias": {"type": "string"},
                "continue_workflow_id": {"type": "string"},
            },
        },
    },
    {
        "name": "get_specialist_result",
        "description": "Fetch persisted specialist workflow result by durable workflow_id for the authenticated caller.",
        "inputSchema": {"type": "object", "required": ["workflow_id"], "properties": {"workflow_id": {"type": "string"}}},
    },
]
HQ_OPS_TOOL_CATALOG: list[dict[str, Any]] = [
    {
        "name": "invoke_specialist_hq_ops",
        "description": "Invoke opt-in host-pinned read-only HQ Operations (hq_ops / ops_triage.v1) role using approved persistent memory snapshot.",
        "inputSchema": {
            "type": "object",
            "required": ["request_id", "job_id", "owner"],
            "properties": {
                "request_id": {"type": "string"},
                "job_id": {"type": "string"},
                "owner": {"type": "string"},
                "heartbeat_age_s": {},
                "progress_age_s": {},
                "stall_after_s": {"type": "number"},
                "wait": {"type": "boolean"},
                "include_explanation": {"type": "boolean"},
            },
        },
    },
    SPECIALIST_TOOL_CATALOG[1],
]
HQ_AULE_TOOL_CATALOG: list[dict[str, Any]] = [
    {**HQ_OPS_TOOL_CATALOG[0], "name": "invoke_specialist_hq_aule"},
    SPECIALIST_TOOL_CATALOG[1],
]
SPECIALIST_TOOLS = frozenset(t["name"] for t in SPECIALIST_TOOL_CATALOG)
HQ_OPS_TOOLS = frozenset(t["name"] for t in HQ_OPS_TOOL_CATALOG)
HQ_AULE_TOOLS = frozenset(t["name"] for t in HQ_AULE_TOOL_CATALOG)
_SCOPE_TOOL_SETS: dict[str, frozenset[str]] = {
    SPECIALIST_SCOPE: SPECIALIST_TOOLS,
    HQ_OPS_SCOPE: HQ_OPS_TOOLS,
    HQ_AULE_SCOPE: HQ_AULE_TOOLS,
}
_INVOKE_KEYS = frozenset({"request_id", "task", "evidence_refs", "alias", "continue_workflow_id"})
_HQ_AULE_INVOKE_KEYS = frozenset({"request_id", "job_id", "owner", "heartbeat_age_s", "progress_age_s", "stall_after_s", "wait", "include_explanation"})


def specialist_catalog_for(scope: str, default_catalog: list[dict[str, Any]]) -> list[dict[str, Any]]:
    if scope == SPECIALIST_SCOPE:
        return SPECIALIST_TOOL_CATALOG
    if scope == HQ_OPS_SCOPE:
        return HQ_OPS_TOOL_CATALOG
    if scope == HQ_AULE_SCOPE:
        return HQ_AULE_TOOL_CATALOG
    return default_catalog


def dispatch_specialist_scope(
    bridge: SpecialistControlBridge | None, *, scope: str, principal: str, name: str, args: dict[str, Any],
) -> dict[str, Any]:
    allowed = _SCOPE_TOOL_SETS.get(scope, frozenset())
    if bridge is None or name not in allowed:
        raise AuthError(f"tool_forbidden_for_scope:{name}:{scope}")
    if scope == SPECIALIST_SCOPE and not bridge.has_code_auditor:
        raise AuthError(f"tool_forbidden_for_scope:{name}:{scope}")
    if scope in _HQ_OPS_SCOPES and not bridge.has_hq_aule:
        raise AuthError(f"tool_forbidden_for_scope:{name}:{scope}")
    return bridge.dispatch(principal=principal, name=name, args=args)


class SpecialistControlBridge:
    """Opt-in host-pinned bridge for tool-free code_auditor and hq_aule/ops_triage.v1 invocation & lookup."""

    def __init__(
        self,
        *,
        invoke_fn: Callable[..., dict[str, Any]] | None = None,
        result_fn: Callable[..., dict[str, Any]],
        evidence_catalog: dict[str, dict[str, str]] | None = None,
        hq_aule_invoke_fn: Callable[..., dict[str, Any]] | None = None,
        hq_aule_pack_path: Path | None = None,
    ) -> None:
        self._invoke_fn = invoke_fn
        self._result_fn = result_fn
        self._evidence_catalog = {k: dict(v) for k, v in (evidence_catalog or {}).items()}
        self._hq_aule_invoke_fn = hq_aule_invoke_fn
        self._hq_aule_pack_path = Path(hq_aule_pack_path) if hq_aule_pack_path is not None else None

    @property
    def has_code_auditor(self) -> bool:
        return self._invoke_fn is not None

    @property
    def has_hq_aule(self) -> bool:
        return self._hq_aule_invoke_fn is not None and self._hq_aule_pack_path is not None

    def _resolve_evidence(self, raw_refs: Any) -> list[dict[str, str]]:
        if raw_refs is None:
            return []
        if not isinstance(raw_refs, list) or not all(isinstance(r, str) for r in raw_refs):
            raise RailViolation("invalid_evidence_refs", "evidence_refs must be a list of strings")
        out: list[dict[str, str]] = []
        for ref in raw_refs:
            if ref not in self._evidence_catalog:
                raise RailViolation("unknown_evidence_ref", f"Unpinned evidence_ref: {ref}")
            out.append(dict(self._evidence_catalog[ref]))
        return out

    def _dispatch_code_auditor(self, principal: str, args: dict[str, Any]) -> dict[str, Any]:
        if self._invoke_fn is None:
            raise AuthError("tool_forbidden_for_scope:invoke_specialist_code_auditor:disabled")
        if extra := sorted(set(args) - _INVOKE_KEYS):
            raise RailViolation("unexpected_arguments", f"Unexpected arguments: {', '.join(extra)}")
        return self._invoke_fn(
            caller=principal,
            role_id="code_auditor",
            request_id=str(args.get("request_id") or ""),
            task=str(args.get("task") or ""),
            host_evidence=self._resolve_evidence(args.get("evidence_refs")),
            requested_alias=str(args["alias"]) if args.get("alias") is not None else None,
            continue_workflow_id=str(args["continue_workflow_id"]) if args.get("continue_workflow_id") is not None else None,
        )

    def _dispatch_hq_aule(self, principal: str, args: dict[str, Any]) -> dict[str, Any]:
        if self._hq_aule_invoke_fn is None or self._hq_aule_pack_path is None:
            raise AuthError("tool_forbidden_for_scope:invoke_specialist_hq_aule:disabled")
        if extra := sorted(set(args) - _HQ_AULE_INVOKE_KEYS):
            raise RailViolation("unexpected_arguments", f"Unexpected arguments: {', '.join(extra)}")
        wait_raw = args.get("wait", True)
        if not isinstance(wait_raw, bool):
            raise RailViolation("invalid_argument", "wait must be a boolean")
        inc_exp = args.get("include_explanation", False)
        if not isinstance(inc_exp, bool):
            raise RailViolation("invalid_argument", "include_explanation must be a boolean")
        triage_input = {k: args[k] for k in ("job_id", "owner", "heartbeat_age_s", "progress_age_s", "stall_after_s") if k in args}
        return self._hq_aule_invoke_fn(
            caller=principal,
            request_id=str(args.get("request_id") or ""),
            triage_input=triage_input,
            pack_path=self._hq_aule_pack_path,
            wait=wait_raw,
            include_explanation=inc_exp,
        )

    def dispatch(self, *, principal: str, name: str, args: dict[str, Any]) -> dict[str, Any]:
        try:
            if name == "get_specialist_result":
                if extra := sorted(set(args) - {"workflow_id"}):
                    raise RailViolation("unexpected_arguments", f"Unexpected arguments: {', '.join(extra)}")
                return self._result_fn(str(args.get("workflow_id") or ""), caller=principal)
            if name == "invoke_specialist_code_auditor":
                return self._dispatch_code_auditor(principal, args)
            if name in ("invoke_specialist_hq_ops", "invoke_specialist_hq_aule"):
                return self._dispatch_hq_aule(principal, args)
            raise RailViolation("unknown_tool", f"Unknown specialist tool: {name}")
        except PermissionError as exc:
            raise AuthError(str(exc)) from None
        except (ValueError, RuntimeError, LookupError) as exc:
            raise RailViolation("specialist_call_rejected", str(exc)) from None


def load_specialist_evidence_catalog(path: Path) -> dict[str, dict[str, str]]:
    """Read and validate host-pinned evidence catalog JSON ({ref_id: {path, revision, content}})."""
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise RailViolation("invalid_specialist_catalog", f"Cannot read specialist evidence catalog: {exc}") from exc
    if not isinstance(raw, dict):
        raise RailViolation("invalid_specialist_catalog", "Specialist evidence catalog must be a JSON object")
    out: dict[str, dict[str, str]] = {}
    for ref_id, entry in raw.items():
        if not (isinstance(ref_id, str) and ref_id.strip() and isinstance(entry, dict) and all(isinstance(entry.get(k), str) for k in ("path", "revision", "content"))):
            raise RailViolation("invalid_specialist_catalog", f"Malformed specialist evidence entry: {ref_id!r}")
        out[ref_id.strip()] = {k: entry[k] for k in ("path", "revision", "content")}
    return out


def _specialist_http_json(opener: urllib.request.OpenerDirector, url: str, token: str, body: dict[str, Any] | None = None) -> tuple[int, dict[str, Any]]:
    req = urllib.request.Request(
        url, data=json.dumps(body).encode("utf-8") if body is not None else None,
        method="POST" if body is not None else "GET",
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
    )
    try:
        with opener.open(req, timeout=180.0) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, {"error": exc.read().decode("utf-8", errors="replace")[:300]}
    except (OSError, ValueError) as exc:
        return 0, {"error": str(exc)[:300]}


def _make_specialist_broker_caller(agent_url: str, agent_token: str) -> Callable[[dict[str, Any]], dict[str, Any]]:
    base, token, opener = agent_url.rstrip("/"), agent_token.strip(), urllib.request.build_opener(_NoRedirect())

    def _call(req: dict[str, Any]) -> dict[str, Any]:
        st, run = _specialist_http_json(opener, f"{base}/v1/calls", token, {
            "prompt": req["prompt"], "select": req["select"], "idempotency_key": req["idempotency_key"],
            "wait_s": float(req.get("wait_s") or 60.0), "deadline_s": int(req.get("timeout_s") or 120),
            "writable_workspace": False,
        })
        if st not in (200, 202) or not isinstance(run, dict):
            return {"state": "error", "error": f"http_{st}:{run.get('error', '') if isinstance(run, dict) else ''}"}
        _, att = _specialist_http_json(opener, f"{base}/v1/calls/{run['id']}/attestation", token)
        return {**run, "call_id": run["id"], "attestation": att}

    return _call


def build_specialist_bridge(
    *,
    catalog_path: Path | None = None,
    hq_aule_pack_path: Path | None = None,
    agent_url: str,
    agent_token: str,
) -> SpecialistControlBridge:
    """Opt-in builder wiring sov_workflow.specialist_roles over HTTP to sov-agent (default disabled)."""
    if catalog_path is None and hq_aule_pack_path is None:
        raise RailViolation("invalid_specialist_config", "At least one of catalog_path or hq_aule_pack_path is required")
    catalog = load_specialist_evidence_catalog(catalog_path) if catalog_path is not None else None
    try:
        mod = importlib.import_module("sov_workflow.specialist_roles")
    except ImportError as exc:
        raise RailViolation("specialist_workflow_unavailable", f"sov_workflow.specialist_roles unavailable: {exc}") from exc
    if hq_aule_pack_path is not None:
        try:
            mod.load_hq_aule_pack(hq_aule_pack_path)
        except (OSError, ValueError) as exc:
            raise RailViolation("invalid_hq_aule_pack", f"Cannot load hq_aule pack: {exc}") from exc
    mod.configure_specialist_caller(_make_specialist_broker_caller(agent_url, agent_token), adapter_enforces_tool_subset=False)
    return SpecialistControlBridge(
        invoke_fn=mod.invoke_specialist_role if catalog is not None else None,
        result_fn=mod.get_specialist_result,
        evidence_catalog=catalog,
        hq_aule_invoke_fn=mod.invoke_hq_aule_triage if hq_aule_pack_path is not None else None,
        hq_aule_pack_path=hq_aule_pack_path,
    )
