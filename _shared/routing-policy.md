# Multi-Family Model Routing Policy

Shared factory reference (L3) describing cost-efficient model escalation.

| Role | Antigravity Preset | Hybrid-Claude Preset | Claude Preset |
|---|---|---|---|
| Orchestrator | `gemini-4-neon-high` | `gemini-4-neon-high` | `claude-opus-5-5-medium` |
| Routine Coder | `gemini-helium-medium` | `gemini-helium-medium` | `claude-sonnet-5-5-medium` |
| Retry Coder | `gemini-helium-high` | `claude-sonnet-5-5-medium` | `claude-sonnet-5-5-high` |
| Hard / Rattle / Contract | `gemini-4-carbon-high` | `claude-opus-5-5-high` | `claude-opus-5-5-high` |
| Cold Reviewer (routine) | `gemini-4-neon-high` | `claude-sonnet-5-5-high` | `claude-sonnet-5-5-high` |
| Cold Reviewer (hard) | `gemini-4-carbon-high` | `claude-opus-5-5-high` | `claude-opus-5-5-high` |
| Triage | `gemini-4-hydrogen-low` | `gemini-4-hydrogen-low` | `claude-sonnet-5-5-low` |

## Escalation Triggers
- Orders tagged `rattle`, `contract`, `proof`, `antt`, `formal`, or touching `contracts/` / `*.rt` route directly to the hard tier.
- Security/architecture review findings, sealed-file tampering, or repeated identical failures skip the retry tier and escalate directly to the hard tier.
- Cold reviewers never receive coder reasoning logs, keeping review independent across model families under `hybrid-claude`.
