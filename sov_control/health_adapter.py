"""Versioned adapter mapping SG-H2 fixed-deadline telemetry to HQ G3.1 observation inputs."""
from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any

ADAPTER_SCHEMA_VERSION = "sov.sg_h2_to_g3_1@1"


def _opt_nonneg_epoch(value: Any, name: str) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value < 0:
        raise ValueError(f"invalid_{name}")
    return float(value)


@dataclass(frozen=True)
class G31ObservationPayload:
    """Dependency-free input matching HQ G3.1 rev 5a56dccd Observation fields."""

    schema_version: str
    job_id: str
    generation: int
    state: str
    observed_at: float
    heartbeat_at: float | None
    progress_at: float | None
    deadline_at: float | None       # trusted renewable lease expiry ONLY (never invented)
    wall_deadline_at: float | None  # SG-H2 fixed overall deadline (never renewed)

    def to_observation_kwargs(self) -> dict[str, Any]:
        """Return exact keyword arguments accepted by HQ G3.1 Observation(**kwargs)."""
        return {
            "job_id": self.job_id,
            "generation": self.generation,
            "state": self.state,
            "observed_at": self.observed_at,
            "heartbeat_at": self.heartbeat_at,
            "progress_at": self.progress_at,
            "deadline_at": self.deadline_at,
            "wall_deadline_at": self.wall_deadline_at,
        }


def adapt_sg_h2_telemetry_to_g3_1(
    record: dict[str, Any],
    *,
    observed_at: int | float,
    trusted_lease_deadline_at: int | float | None = None,
) -> G31ObservationPayload:
    """Map one SG-H2 telemetry record into HQ G3.1 rev 5a56dccd observation inputs.

    Contract:
    - SG-H2's fixed ``deadline_at`` maps strictly to ``wall_deadline_at`` (never to renewable ``deadline_at``).
    - Renewable lease ``deadline_at`` comes solely from ``trusted_lease_deadline_at``; if ``None``,
      ``deadline_at`` remains ``None`` (no invented lease) so G3.1 returns ``MISSING_EVIDENCE``.
    - ``observed_at`` must come from the evaluator caller's trusted clock, never from the worker record.
    """
    if not isinstance(record, dict):
        raise ValueError("invalid_telemetry_record")
    job_id = str(record.get("job_id") or "").strip()
    if not job_id:
        raise ValueError("invalid_job_id")
    gen = record.get("generation")
    if isinstance(gen, bool) or not isinstance(gen, int) or gen < 0:
        raise ValueError("invalid_generation")
    state = record.get("state")
    if not isinstance(state, str) or not state.strip():
        raise ValueError("invalid_state")
    obs_ts = _opt_nonneg_epoch(observed_at, "observed_at")
    if obs_ts is None:
        raise ValueError("missing_observed_at")
    return G31ObservationPayload(
        schema_version=ADAPTER_SCHEMA_VERSION,
        job_id=job_id,
        generation=gen,
        state=state,
        observed_at=obs_ts,
        heartbeat_at=_opt_nonneg_epoch(record.get("heartbeat_at"), "heartbeat_at"),
        progress_at=_opt_nonneg_epoch(record.get("progress_at"), "progress_at"),
        deadline_at=_opt_nonneg_epoch(trusted_lease_deadline_at, "trusted_lease_deadline_at"),
        wall_deadline_at=_opt_nonneg_epoch(record.get("deadline_at"), "wall_deadline_at"),
    )
