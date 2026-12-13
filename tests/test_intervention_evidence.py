"""Phase 3 tests: manual sprint resume records story-linked intervention evidence in Agile."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from sov_control.clients import BundleGallery, ContractInspector
from sov_control.hooks import record_intervention_evidence
from sov_control.state_machine import PHASE_RUNNING, ControlPlane


class _FakeAgile:
    def __init__(self, stories: list[dict[str, Any]], *, pause_reason: str = "") -> None:
        self.stories = stories
        self.pause_reason = pause_reason
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def rpc(self, op: str, **kw: Any) -> Any:
        self.calls.append((op, dict(kw)))
        if op == "list_sprints":
            return [{"id": "sp-1", "status": "paused", "pause_reason": self.pause_reason}]
        if op == "list_sprint_stories":
            return list(self.stories)
        if op == "resume_sprint":
            return {"ok": True}
        if op == "record_evidence":
            return {"id": "ev-int-1"}
        return {"ok": True}


class TestInterventionEvidence(unittest.TestCase):
    def test_record_intervention_evidence_exact_token_match_and_rpc_failure_returns_none(self) -> None:
        agile = _FakeAgile(
            [{"id": "st-1", "status": "verified"}, {"id": "st-10", "status": "in_review"}],
            pause_reason="oracle_failed:st-10",
        )
        sid = record_intervention_evidence(
            agile,
            sprint={"id": "sp-1", "pause_reason": "oracle_failed:st-10"},
            sprint_id="sp-1",
            actor_id="markcromwell",
            mode="human_direct",
            reason="Fixed UAT config and resuming",
        )
        self.assertEqual(sid, "st-10")
        ev_calls = [kw for op, kw in agile.calls if op == "record_evidence"]
        self.assertEqual(len(ev_calls), 1)
        self.assertEqual(ev_calls[0]["kind"], "intervention")
        self.assertEqual(ev_calls[0]["story_id"], "st-10")
        payload = json.loads(ev_calls[0]["summary"])
        self.assertEqual(payload["sprint_id"], "sp-1")
        self.assertEqual(payload["actor_id"], "markcromwell")
        self.assertEqual(payload["mode"], "human_direct")

        class _FailingAgile(_FakeAgile):
            def rpc(self, op: str, **kw: Any) -> Any:
                if op == "record_evidence":
                    raise RuntimeError("agile_down")
                return super().rpc(op, **kw)

        self.assertIsNone(
            record_intervention_evidence(
                _FailingAgile([{"id": "st-10", "status": "in_review"}], pause_reason="oracle_failed:st-10"),
                sprint={"id": "sp-1", "pause_reason": "oracle_failed:st-10"},
                sprint_id="sp-1",
                actor_id="markcromwell",
                mode="human_direct",
                reason="retry",
            )
        )

    def test_resume_paused_sprint_persists_intervention_evidence_and_audit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            contract = root / "contract.json"
            contract.write_text(json.dumps({"program": "DEMO", "sprint_id": "sp-1", "version": 1, "oracles": [], "amendments": []}), encoding="utf-8")
            agile = _FakeAgile(
                [{"id": "st-1", "status": "verified"}, {"id": "st-2", "status": "in_review"}],
                pause_reason="merge_conflict:st-2",
            )
            ctrl = ControlPlane(
                state_dir=root / "state",
                agile=agile,  # type: ignore[arg-type]
                agile_human=agile,  # type: ignore[arg-type]
                contracts=ContractInspector(root),
                gallery=BundleGallery(root / "gallery", "http://127.0.0.1:8080"),
                sprint_start_hook=lambda inst, sid, cp: None,
            )
            prog_path = ctrl._prog_path("DEMO")
            prog_path.parent.mkdir(parents=True, exist_ok=True)
            prog_path.write_text(
                json.dumps({
                    "program": "DEMO", "phase": PHASE_RUNNING, "current_sprint_id": "sp-1",
                    "oracle_contract_path": str(contract), "loop_instance": "demo",
                }),
                encoding="utf-8",
            )
            res = ctrl.resume_paused_sprint(scope="human", principal="markcromwell", program="DEMO", reason="Resolved manual issue")
            self.assertTrue(res["ok"])
            self.assertEqual(res["intervention_story_id"], "st-2")
            ev_calls = [kw for op, kw in agile.calls if op == "record_evidence"]
            self.assertEqual(len(ev_calls), 1)
            self.assertEqual(ev_calls[0]["kind"], "intervention")
            self.assertEqual(ev_calls[0]["story_id"], "st-2")


if __name__ == "__main__":
    unittest.main()
