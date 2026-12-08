# sov-control — SovWorks On-Rails Control Plane

Implements Poteto Principle #11 (**AI-Operable by Design: Deterministic Core on Rails**):

- **7-Phase Hard State Machine (`sov_control/state_machine.py`):** enforces `INIT → VISION_NEGOTIATION → CHUNGUS_READY → PRE_SPRINT_REVIEW → SPRINT_RUNNING → AFTER_ACTION_REVIEW → BACKLOG_REEVAL_DONE → PRE_SPRINT_REVIEW` with fail-closed rail checks.
- **Role-Separated Human Trust Gates:** `cockpit`-scoped tokens (used by interactive CLIs like Neon, Claude Code, Codex, Gemini CLI) can inspect state, launch bounded async jobs, generate Pre-Sprint/After-Action HTML5 explainers, and **request** sprint starts or Living Oracle resolutions (`request_sprint_approval`, `request_oracle_resolution`), but **cannot** self-approve them. Only a separate `human`-scoped token (via out-of-band confirmation page or `sov-control-approve`) can confirm sprint execution or resolve `NEEDS SIGN-OFF` Living Oracle amendments.
- **Dual-Port Daemon:**
  - `127.0.0.1:18785`: Authenticated Streamable HTTP MCP (`POST /mcp`) + `/healthz` + `confirm` API.
  - `0.0.0.0:18786`: Read-only HTML5 Bundle Gallery (`/` index + `/bundles/<safe>.html` + `/confirm/<id>` human confirmation form requiring human approval secret).
- **Stdio MCP Bridge:** `python3 -m sov_control mcp --url http://127.0.0.1:18785 --token-file ...`.
