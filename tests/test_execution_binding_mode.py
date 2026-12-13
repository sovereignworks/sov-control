"""Unit tests for opt-in execution_mode and stop_before_merge in sov-control execution bindings."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from sov_control.hooks import persist_program_binding, write_execution_binding
from sov_control.models import RailViolation, validate_execution_mode


class TestExecutionBindingMode(unittest.TestCase):
    def test_validate_execution_mode_default_and_invalid(self) -> None:
        self.assertEqual(validate_execution_mode(None), "autonomous_sprint")
        self.assertEqual(validate_execution_mode("autonomous_sprint"), "autonomous_sprint")
        self.assertEqual(validate_execution_mode("architect_direct"), "architect_direct")
        with self.assertRaises(RailViolation) as ctx:
            validate_execution_mode("unsafe")
        self.assertEqual(ctx.exception.code, "invalid_execution_mode")

    def test_write_and_persist_execution_binding_preserves_defaults_and_opt_in(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sov-ctrl-bind-") as td:
            root = Path(td)
            cpath = root / "contract.json"
            cpath.write_text("{}\n", encoding="utf-8")

            b_default = write_execution_binding(
                root / "bindings", "codex", program="CODEX", sprint_id="spr-1", contract_path=cpath,
            )
            rec_default = json.loads(b_default.read_text(encoding="utf-8"))
            self.assertEqual(rec_default["execution_mode"], "autonomous_sprint")
            self.assertIs(rec_default["stop_before_merge"], False)

            prog_path = root / "programs" / "CANARY.json"
            prog = {"program": "CANARY", "loop_instance": "canary"}
            inst, b_canary = persist_program_binding(
                root, prog_path, prog, code="CANARY", sid="spr-can-1", cpath=cpath,
                contract_sha256="a" * 64, story_set_sha256="b" * 64, approved_by="mark",
                execution_mode="architect_direct", stop_before_merge=True,
            )
            self.assertEqual(inst, "canary")
            rec_can = json.loads(b_canary.read_text(encoding="utf-8"))
            self.assertEqual(rec_can["execution_mode"], "architect_direct")
            self.assertIs(rec_can["stop_before_merge"], True)
            saved_prog = json.loads(prog_path.read_text(encoding="utf-8"))
            self.assertEqual(saved_prog["execution_mode"], "architect_direct")
            self.assertIs(saved_prog["stop_before_merge"], True)


if __name__ == "__main__":
    unittest.main()
