---
name: factory-ops
description: Inspect SovWorks program phases, 3-Pillar Sign-Off gates, Living Oracles, and queue Tier-2 factory actions safely.
---

# SovWorks Factory Ops Playbook

## 1. Read-Only Inspection (Tier 0 — Always Allowed)
1. Call `sovworks.list_programs` to discover registered programs and their current lifecycle phase.
2. Call `sovworks.get_program_state` with `{"program": "CODEX"}` (under scope `program:CODEX`) to inspect:
   - Authoritative `phase` and `allowed_next_actions`
   - 3-Pillar Sign-Off status (`functionality`, `gui`, `architecture`) and stale digest alerts
   - Living Oracle contract health (`active_oracles`, `pending_amendments`, `latest_evaluation_ok`)
   - Clickable read-only Gallery URLs (`blueprint`, `pre_sprint`, `after_action`)
3. Call `sovworks.get_sprint_status` for live story counts or `sovworks.get_job` to inspect async Chungus/Blueprint jobs.

## 2. Confirmation-Gated Control Actions (Tier 2 — Requires Human Approval)
- `sovworks.request_pillar_approval`: pin Functionality / GUI / Architecture digests for human sign-off.
- `sovworks.request_sprint_approval`: validate sprint-start rails and open a human approval ticket.
- `sovworks.build_after_action`: evaluate the live 0-token Living Oracle and build an After-Action HTML5 Report.
- `sovworks.run_blueprint`: launch a bounded Whole-App Visual Blueprint synthesis/revision pass.

## 3. Hard Guardrails
- Human approval confirmation (`confirm_approval`) is strictly out-of-band and never exposed to agents.
- Every action stays on the deterministic 7-phase state machine rails.
