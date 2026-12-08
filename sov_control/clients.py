"""Bounded HTTP client for sov-agile and safe filesystem views for contracts, auth/evidence & HTML5 bundles."""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from .models import RailViolation, amendment_digest, file_lock, list_pending_amendments, validate_bundle_name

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
