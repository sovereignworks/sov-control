"""Bounded HTTP client for sov-agile and safe filesystem views for contracts & HTML5 bundles."""
from __future__ import annotations

import hashlib
import json
import os
import stat
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from .models import RailViolation, file_lock, list_pending_amendments, validate_bundle_name

_MAX_BUNDLE_BYTES = 10 * 1024 * 1024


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
            f"{self.base_url}/v1/rpc",
            data=body,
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
    """Safe reader for Living Oracle contract files confined to oracles_dir."""

    def __init__(self, oracles_dir: Path) -> None:
        self.oracles_dir = oracles_dir.resolve()

    def resolve_path(self, filename_or_path: str) -> Path:
        raw = str(filename_or_path or "").strip()
        if not raw:
            raise RailViolation("missing_contract_path", "Oracle contract path is empty")
        cand = Path(raw)
        if not cand.is_absolute():
            cand = self.oracles_dir / cand
        resolved = cand.resolve()
        if not resolved.is_relative_to(self.oracles_dir) or resolved.suffix != ".json":
            raise RailViolation("contract_outside_root", f"Oracle contract must live under {self.oracles_dir}")
        return resolved

    def read_summary(self, path_str: str) -> dict[str, Any]:
        cpath = self.resolve_path(path_str)
        if not cpath.is_file():
            return {"exists": False, "path": str(cpath), "version": 0, "active_oracles": 0, "pending_amendments": []}
        with file_lock(cpath):
            data = json.loads(cpath.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not isinstance(data.get("oracles"), list):
            raise RailViolation("invalid_contract", f"Malformed contract: {cpath.name}")
        active = [o for o in data["oracles"] if isinstance(o, dict) and str(o.get("status") or "").lower() == "active"]
        pending = list_pending_amendments(data)
        evals = data.get("evaluations") if isinstance(data.get("evaluations"), list) else []
        latest_eval = evals[-1] if evals and isinstance(evals[-1], dict) else None
        return {
            "exists": True,
            "path": str(cpath),
            "version": int(data.get("version") or 1),
            "sprint_id": str(data.get("sprint_id") or ""),
            "active_oracles": len(active),
            "pending_amendments": [
                {
                    "amendment_id": str(a.get("amendment_id") or ""),
                    "oracle_id": str(a.get("oracle_id") or ""),
                    "action": str(a.get("action") or ""),
                    "direction": str(a.get("direction") or ""),
                    "reason": str(a.get("reason") or "")[:300],
                    "evidence": str(a.get("evidence") or "")[:300],
                    "before": a.get("before"),
                    "after": a.get("after"),
                }
                for a in pending
            ],
            "latest_evaluation_ok": (bool(latest_eval.get("ok")) if latest_eval is not None else None),
        }


class BundleGallery:
    """Read-only safe catalog & file reader for self-contained HTML5 sprint bundles."""

    def __init__(self, bundles_dir: Path, gallery_base_url: str) -> None:
        self.bundles_dir = bundles_dir.resolve()
        self.gallery_base_url = gallery_base_url.rstrip("/")

    def url_for(self, filename: str) -> str:
        safe = validate_bundle_name(filename)
        return f"{self.gallery_base_url}/bundles/{safe}"

    def read_bytes(self, filename: str) -> bytes:
        safe = validate_bundle_name(filename)
        target = (self.bundles_dir / safe).resolve()
        if not target.is_relative_to(self.bundles_dir):
            raise RailViolation("bundle_outside_root", "Bundle path escapes root")
        try:
            fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except OSError as exc:
            raise FileNotFoundError(safe) from exc
        with os.fdopen(fd, "rb") as handle:
            st = os.fstat(handle.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_size <= 0 or st.st_size > _MAX_BUNDLE_BYTES:
                raise FileNotFoundError(safe)
            raw = handle.read(_MAX_BUNDLE_BYTES + 1)
        if len(raw) > _MAX_BUNDLE_BYTES:
            raise FileNotFoundError(safe)
        return raw

    def sha256_of(self, filename: str) -> str:
        return hashlib.sha256(self.read_bytes(filename)).hexdigest()

    def list_bundles(self) -> list[dict[str, Any]]:
        if not self.bundles_dir.is_dir():
            return []
        items: list[dict[str, Any]] = []
        for entry in sorted(self.bundles_dir.iterdir(), key=lambda p: p.stat().st_mtime if p.is_file() else 0, reverse=True):
            if entry.is_symlink() or not entry.is_file():
                continue
            try:
                safe = validate_bundle_name(entry.name)
            except RailViolation:
                continue
            st = entry.stat()
            items.append({
                "name": safe,
                "url": self.url_for(safe),
                "size_bytes": st.st_size,
                "mtime": st.st_mtime,
            })
        return items
