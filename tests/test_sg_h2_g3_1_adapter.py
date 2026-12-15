"""Isolated contract tests for SG-H2 -> HQ G3.1 rev 5a56dccd health adapter."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path
from typing import Any

from sov_control.health_adapter import ADAPTER_SCHEMA_VERSION, adapt_sg_h2_telemetry_to_g3_1

_HQ_EVAL_PATH = Path("/var/tmp/sg-h2-run/hq_g3_1_5a56dccd_evaluator.py")
_HQ_EVAL_EXPECTED_SHA256 = "f13f927d71e10f345075e283ed6538fab92278394bb25fa3b98c8801c32de80e"
_PRESERVED_TELEMETRY_PATH = Path("/var/tmp/sg-h2-run/telemetry.jsonl")


def _load_hq_evaluator() -> Any:
    raw = _HQ_EVAL_PATH.read_bytes()
    actual_sha = hashlib.sha256(raw).hexdigest()
    if actual_sha != _HQ_EVAL_EXPECTED_SHA256:
        raise AssertionError(f"hq_evaluator_sha256_mismatch:{actual_sha}")
    spec = importlib.util.spec_from_file_location("hq_g3_1_5a56dccd_isolated", _HQ_EVAL_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


class TestHealthAdapterUnit(unittest.TestCase):
    def test_maps_fixed_deadline_to_wall_and_never_invents_lease(self) -> None:
        rec = {
            "job_id": "sg_h2_live_qwen_001",
            "generation": 2,
            "heartbeat_at": 1797315080,
            "progress_at": 1797315080,
            "deadline_at": 1797316854,
            "state": "running",
        }
        no_lease = adapt_sg_h2_telemetry_to_g3_1(rec, observed_at=1797315085)
        self.assertEqual(no_lease.schema_version, ADAPTER_SCHEMA_VERSION)
        self.assertIsNone(no_lease.deadline_at)
        self.assertEqual(no_lease.wall_deadline_at, 1797316854.0)

        with_lease = adapt_sg_h2_telemetry_to_g3_1(rec, observed_at=1797315085, trusted_lease_deadline_at=1797315385)
        self.assertEqual(with_lease.deadline_at, 1797315385.0)
        self.assertEqual(with_lease.wall_deadline_at, 1797316854.0)

    def test_rejects_malformed_records(self) -> None:
        base = {"job_id": "j1", "generation": 1, "state": "running", "deadline_at": 2000}
        with self.assertRaises(ValueError):
            adapt_sg_h2_telemetry_to_g3_1({**base, "job_id": ""}, observed_at=1000)
        with self.assertRaises(ValueError):
            adapt_sg_h2_telemetry_to_g3_1({**base, "generation": True}, observed_at=1000)
        with self.assertRaises(ValueError):
            adapt_sg_h2_telemetry_to_g3_1(base, observed_at=-1)
        with self.assertRaises(ValueError):
            adapt_sg_h2_telemetry_to_g3_1(base, observed_at=1000, trusted_lease_deadline_at=-5)


@unittest.skipUnless(_HQ_EVAL_PATH.is_file(), "isolated HQ G3.1 rev 5a56dccd evaluator not present")
class TestAdapterAgainstHQ5a56dccd(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.hq = _load_hq_evaluator()
        cls.th = cls.hq.Thresholds(heartbeat_timeout_s=60.0, progress_quiet_s=120.0, progress_stall_s=300.0)

    def _eval(
        self,
        rec: dict[str, Any],
        *,
        observed_at: float,
        current_generation: int,
        trusted_lease_deadline_at: float | None = None,
    ) -> Any:
        payload = adapt_sg_h2_telemetry_to_g3_1(
            rec,
            observed_at=observed_at,
            trusted_lease_deadline_at=trusted_lease_deadline_at,
        )
        obs = self.hq.Observation(**payload.to_observation_kwargs())
        return self.hq.evaluate(obs, self.th, current_generation=current_generation)

    def test_missing_lease_returns_missing_evidence_and_no_retry(self) -> None:
        rec = {
            "job_id": "sg_h2_live_qwen_001",
            "generation": 2,
            "heartbeat_at": 1000,
            "progress_at": 1000,
            "deadline_at": 2800,
            "state": "running",
        }
        v = self._eval(rec, observed_at=1010, current_generation=2, trusted_lease_deadline_at=None)
        self.assertEqual(v.status, self.hq.Status.MISSING_EVIDENCE)
        self.assertEqual(v.action, self.hq.Action.ALERT_OWNER)
        self.assertFalse(v.healthy)
        self.assertIn("running without deadline_at", v.reasons)

    def test_lease_renewal_does_not_extend_wall_deadline(self) -> None:
        rec = {
            "job_id": "sg_h2_live_qwen_001",
            "generation": 2,
            "heartbeat_at": 2795,
            "progress_at": 2795,
            "deadline_at": 2800,  # fixed wall deadline
            "state": "running",
        }
        # Lease renewed well past wall_deadline_at (3100 > 2800), heartbeat & progress fresh
        v = self._eval(rec, observed_at=2800, current_generation=2, trusted_lease_deadline_at=3100)
        self.assertEqual(v.status, self.hq.Status.WALL_DEADLINE_EXCEEDED)
        self.assertEqual(v.action, self.hq.Action.ALERT_OWNER)
        self.assertFalse(v.healthy)

    def test_stale_generation_rejected(self) -> None:
        rec = {
            "job_id": "sg_h2_live_qwen_001",
            "generation": 1,
            "heartbeat_at": 1000,
            "progress_at": 1000,
            "deadline_at": 2800,
            "state": "running",
        }
        v = self._eval(rec, observed_at=1010, current_generation=2, trusted_lease_deadline_at=1300)
        self.assertEqual(v.status, self.hq.Status.STALE_GENERATION)
        self.assertEqual(v.action, self.hq.Action.REJECT)
        self.assertFalse(v.healthy)

    def test_equality_at_expiry_closed_for_lease_and_wall_and_queued(self) -> None:
        running = {
            "job_id": "sg_h2_live_qwen_001",
            "generation": 2,
            "heartbeat_at": 1495,
            "progress_at": 1495,
            "deadline_at": 2800,
            "state": "running",
        }
        # Exact lease expiry equality (observed_at == deadline_at < wall_deadline_at)
        v_lease = self._eval(running, observed_at=1500, current_generation=2, trusted_lease_deadline_at=1500)
        self.assertEqual(v_lease.status, self.hq.Status.LEASE_EXPIRED)
        self.assertEqual(v_lease.action, self.hq.Action.ALERT_OWNER)

        # Just before lease expiry -> healthy BUSY
        v_ok = self._eval(running, observed_at=1499.9, current_generation=2, trusted_lease_deadline_at=1500)
        self.assertEqual(v_ok.status, self.hq.Status.BUSY)
        self.assertEqual(v_ok.action, self.hq.Action.NONE)

        # Exact wall expiry equality while queued (checked BEFORE idle)
        queued = {
            "job_id": "sg_h2_live_qwen_001",
            "generation": 1,
            "heartbeat_at": 1000,
            "progress_at": 1000,
            "deadline_at": 2800,
            "state": "queued",
        }
        v_q_wall = self._eval(queued, observed_at=2800, current_generation=1, trusted_lease_deadline_at=None)
        self.assertEqual(v_q_wall.status, self.hq.Status.WALL_DEADLINE_EXCEEDED)
        self.assertEqual(v_q_wall.action, self.hq.Action.ALERT_OWNER)

    def test_busy_without_progress_quiet_and_stalled(self) -> None:
        # Heartbeat fresh (10s old), progress quiet (150s > 120s quiet, <= 300s stall) -> BUSY_LONG_RUNNING / WATCH
        rec_quiet = {
            "job_id": "sg_h2_live_qwen_001",
            "generation": 2,
            "heartbeat_at": 1990,
            "progress_at": 1850,
            "deadline_at": 2800,
            "state": "running",
        }
        v_quiet = self._eval(rec_quiet, observed_at=2000, current_generation=2, trusted_lease_deadline_at=2300)
        self.assertEqual(v_quiet.status, self.hq.Status.BUSY_LONG_RUNNING)
        self.assertEqual(v_quiet.action, self.hq.Action.WATCH)
        self.assertTrue(v_quiet.healthy)

        # Heartbeat fresh (10s old), progress stalled (350s > 300s stall) -> STALLED / ALERT_OWNER
        rec_stalled = {**rec_quiet, "progress_at": 1650}
        v_stalled = self._eval(rec_stalled, observed_at=2000, current_generation=2, trusted_lease_deadline_at=2300)
        self.assertEqual(v_stalled.status, self.hq.Status.STALLED)
        self.assertEqual(v_stalled.action, self.hq.Action.ALERT_OWNER)
        self.assertFalse(v_stalled.healthy)

    def test_no_retry_on_all_missing_evidence_variants(self) -> None:
        allowed_actions = {
            self.hq.Action.NONE,
            self.hq.Action.WATCH,
            self.hq.Action.ALERT_OWNER,
            self.hq.Action.REJECT,
        }
        self.assertEqual(set(self.hq.Action), allowed_actions)

        variants = [
            # missing lease
            ({"job_id": "j1", "generation": 1, "heartbeat_at": 1000, "progress_at": 1000, "deadline_at": 2800, "state": "running"}, None),
            # missing wall deadline
            ({"job_id": "j1", "generation": 1, "heartbeat_at": 1000, "progress_at": 1000, "deadline_at": None, "state": "running"}, 1500),
            # missing heartbeat
            ({"job_id": "j1", "generation": 1, "heartbeat_at": None, "progress_at": 1000, "deadline_at": 2800, "state": "running"}, 1500),
            # missing progress
            ({"job_id": "j1", "generation": 1, "heartbeat_at": 1000, "progress_at": None, "deadline_at": 2800, "state": "running"}, 1500),
        ]
        for rec, lease in variants:
            v = self._eval(rec, observed_at=1010, current_generation=1, trusted_lease_deadline_at=lease)
            self.assertEqual(v.status, self.hq.Status.MISSING_EVIDENCE)
            self.assertEqual(v.action, self.hq.Action.ALERT_OWNER)
            self.assertFalse(v.healthy)

    @unittest.skipUnless(_PRESERVED_TELEMETRY_PATH.is_file(), "preserved SG-H2 telemetry.jsonl not present")
    def test_preserved_live_sg_h2_telemetry_against_hq_5a56dccd(self) -> None:
        records = [json.loads(line) for line in _PRESERVED_TELEMETRY_PATH.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(len(records), 13)

        # Gen 1 records stale once controller advances to generation 2
        gen1 = [r for r in records if r["generation"] == 1]
        gen2_running = [r for r in records if r["generation"] == 2 and r["state"] == "running"]
        terminal = records[-1]
        self.assertEqual(len(gen1), 3)
        self.assertEqual(len(gen2_running), 9)
        self.assertEqual(terminal["state"], "succeeded")

        for r in gen1:
            v_stale = self._eval(r, observed_at=r["heartbeat_at"] + 1, current_generation=2, trusted_lease_deadline_at=r["heartbeat_at"] + 300)
            self.assertEqual(v_stale.status, self.hq.Status.STALE_GENERATION)
            self.assertEqual(v_stale.action, self.hq.Action.REJECT)

        for r in gen2_running:
            v_missing = self._eval(r, observed_at=r["heartbeat_at"] + 1, current_generation=2, trusted_lease_deadline_at=None)
            self.assertEqual(v_missing.status, self.hq.Status.MISSING_EVIDENCE)
            self.assertEqual(v_missing.action, self.hq.Action.ALERT_OWNER)

            v_busy = self._eval(r, observed_at=r["heartbeat_at"] + 1, current_generation=2, trusted_lease_deadline_at=r["heartbeat_at"] + 300)
            self.assertEqual(v_busy.status, self.hq.Status.BUSY)
            self.assertEqual(v_busy.action, self.hq.Action.NONE)

        v_term = self._eval(terminal, observed_at=terminal["heartbeat_at"] + 1, current_generation=2, trusted_lease_deadline_at=None)
        self.assertEqual(v_term.status, self.hq.Status.TERMINAL)
        self.assertEqual(v_term.action, self.hq.Action.NONE)
