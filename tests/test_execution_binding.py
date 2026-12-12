"""Tests proving sov-control persists an immutable approved sprint execution binding on sprint start/resume."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from sov_control.hooks import trigger_systemd_loop, write_execution_binding
from sov_control.models import atomic_write_json
from tests.test_rails_and_mcp import build_test_env


class ExecutionBindingTests(unittest.TestCase):
    def test_write_execution_binding_persists_immutable_schema(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cpath = root / "contract.json"
            cpath.write_text('{"version":1}\n', encoding="utf-8")
            bpath = write_execution_binding(
                root / "bindings",
                "codex",
                program="CODEX",
                sprint_id="sp-123",
                contract_path=cpath,
                contract_sha256="a" * 64,
                story_set_sha256="b" * 64,
                approved_by="mark",
            )
            self.assertEqual(bpath, (root / "bindings" / "codex.json").resolve())
            data = json.loads(bpath.read_text(encoding="utf-8"))
            self.assertEqual(data["schema_version"], "sov.sprint.binding@1")
            self.assertEqual(data["program"], "CODEX")
            self.assertEqual(data["sprint_id"], "sp-123")
            self.assertEqual(data["oracle_contract_path"], str(cpath.resolve()))
            self.assertEqual(data["oracle_contract_sha256"], "a" * 64)
            self.assertEqual(data["story_set_sha256"], "b" * 64)
            self.assertEqual(data["approved_by"], "mark")

    def test_trigger_systemd_loop_overwrites_stale_binding_before_systemctl_start(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cpath = root / "contract.json"
            cpath.write_text('{"version":1}\n', encoding="utf-8")
            bdir = root / "bindings"
            # Plant a stale binding from an earlier sprint -> hook must refresh it before systemctl start
            write_execution_binding(bdir, "codex", program="CODEX", sprint_id="sp-old", contract_path=cpath)
            observed: dict[str, object] = {}

            def fake_run(cmd, **_kw):
                bfile = bdir / "codex.json"
                observed["cmd"] = list(cmd)
                observed["binding_data"] = json.loads(bfile.read_text(encoding="utf-8"))
                return mock.Mock(returncode=0, stdout="", stderr="")

            with mock.patch("sov_control.hooks.subprocess.run", side_effect=fake_run):
                trigger_systemd_loop("codex", "sp-999", cpath, bindings_dir=bdir)

            self.assertEqual(observed["cmd"], ["systemctl", "start", "--no-block", "sovworks-loop@codex.service"])
            bdata = observed["binding_data"]
            assert isinstance(bdata, dict)
            self.assertEqual(bdata["sprint_id"], "sp-999")
            self.assertEqual(bdata["oracle_contract_path"], str(cpath.resolve()))

    def test_control_plane_start_and_resume_persist_approved_binding_before_hook(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            agile, control, _jobs, _hooks, _cu, _gu, odir, bdir, *_ = build_test_env(self, td)
            agile.visions.append({"id": "v1"})
            agile.mvps.append({"id": "m1"})
            agile.sprints.append({"id": "sp-bind", "program_code": "BIND", "status": "planned"})
            agile.stories["sp-bind"] = [{"id": "s1", "title": "Story 1", "body": "AC", "status": "backlog"}]
            cpath = odir / "bind__sp-bind.json"
            atomic_write_json(
                cpath,
                {"version": 1, "program": "BIND", "sprint_id": "sp-bind", "oracles": [{"id": "O1", "status": "active"}], "amendments": [], "evaluations": []},
            )
            (bdir / "bind__sp-bind-pre.html").write_text("<h1>Pre</h1>", encoding="utf-8")
            control.sync_program_state(
                scope="human", program="BIND", repo_slug="demo", uat_url="http://127.0.0.1:9",
                sprint_id="sp-bind", oracle_contract_path=str(cpath), pre_sprint_html="bind__sp-bind-pre.html",
            )
            req = control.request_sprint_approval(program="BIND", sprint_id="sp-bind")
            hook_snapshots: list[dict[str, object]] = []

            def spy_hook(inst: str, sid: str, cp: Path) -> None:
                bfile = control.state_dir / "bindings" / f"{inst}.json"
                self.assertTrue(bfile.is_file(), "binding must exist on disk BEFORE sprint_start_hook runs")
                hook_snapshots.append(json.loads(bfile.read_text(encoding="utf-8")))

            control.sprint_start_hook = spy_hook
            res = control.confirm_approval(
                scope="human", principal="mark", approval_id=req["approval_id"],
                decision="approve", reviewer="mark", note="ship it",
            )
            self.assertTrue(res["ok"])
            self.assertEqual(len(hook_snapshots), 1)
            snap = hook_snapshots[0]
            self.assertEqual(snap["schema_version"], "sov.sprint.binding@1")
            self.assertEqual(snap["program"], "BIND")
            self.assertEqual(snap["sprint_id"], "sp-bind")
            self.assertEqual(snap["approved_by"], "mark")
            self.assertTrue(str(snap["oracle_contract_sha256"]))
            self.assertTrue(str(snap["story_set_sha256"]))
            prog = json.loads((control.state_dir / "programs" / "BIND.json").read_text(encoding="utf-8"))
            self.assertEqual(prog["execution_binding_path"], res["execution_binding_path"])
            self.assertEqual(prog["approved_story_set_sha256"], snap["story_set_sha256"])

            # Pause sprint, update contract, and resume -> binding refreshed BEFORE hook fires!
            agile.sprints[0]["status"] = "paused"
            orig_rpc = agile.rpc

            def rpc_with_resume(op: str, **kw):
                if op == "resume_sprint":
                    agile.sprints[0]["status"] = "active"
                    return {"ok": True}
                return orig_rpc(op, **kw)

            agile.rpc = rpc_with_resume  # type: ignore[method-assign]
            atomic_write_json(
                cpath,
                {"version": 2, "program": "BIND", "sprint_id": "sp-bind", "oracles": [{"id": "O1", "status": "active"}], "amendments": [], "evaluations": []},
            )
            res2 = control.resume_paused_sprint(scope="human", principal="mark", program="BIND", reason="fixed issue")
            self.assertTrue(res2["ok"])
            self.assertEqual(len(hook_snapshots), 2)
            self.assertNotEqual(hook_snapshots[1]["oracle_contract_sha256"], snap["oracle_contract_sha256"])
            self.assertEqual(hook_snapshots[1]["story_set_sha256"], snap["story_set_sha256"])


if __name__ == "__main__":
    unittest.main()
