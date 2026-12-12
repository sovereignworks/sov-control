"""Tests proving sov-control persists an immutable approved sprint execution binding on sprint start/resume."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from sov_control.hooks import trigger_systemd_loop, write_execution_binding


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

    def test_trigger_systemd_loop_writes_binding_before_systemctl_start(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cpath = root / "contract.json"
            cpath.write_text('{"version":1}\n', encoding="utf-8")
            bdir = root / "bindings"
            observed: dict[str, object] = {}

            def fake_run(cmd, **_kw):
                bfile = bdir / "codex.json"
                observed["cmd"] = list(cmd)
                observed["binding_existed_before_start"] = bfile.is_file()
                observed["binding_data"] = json.loads(bfile.read_text(encoding="utf-8"))
                return mock.Mock(returncode=0, stdout="", stderr="")

            with mock.patch("sov_control.hooks.subprocess.run", side_effect=fake_run):
                trigger_systemd_loop("codex", "sp-999", cpath, bindings_dir=bdir)

            self.assertEqual(observed["cmd"], ["systemctl", "start", "--no-block", "sovworks-loop@codex.service"])
            self.assertTrue(observed["binding_existed_before_start"])
            bdata = observed["binding_data"]
            assert isinstance(bdata, dict)
            self.assertEqual(bdata["sprint_id"], "sp-999")
            self.assertEqual(bdata["oracle_contract_path"], str(cpath.resolve()))


if __name__ == "__main__":
    unittest.main()
