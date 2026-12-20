# AGENTS.md — rattle-arena

ICM Architect spine (`icm-rattle`): folder structure is the agent architecture.
Load ONLY your stage `CONTEXT.md` and its declared references (<= 8,000 tokens).

## Where Things Live
- `CONTEXT.md` — L1 workspace catalog
- `_shared/` — L3 factory rules (stable across runs)
- `_templates/` — blank templates (instantiate by copying)
- `_tools/check_links.py` — validates all Reference links resolve

## Stages (numbered = order)
| Stage | Contract (L2) | Gate |
|---|---|---|
| `01_contracts/` | [CONTEXT.md](01_contracts/CONTEXT.md) | `01_contracts/output/check.md` |
| `02_falsify/` | [CONTEXT.md](02_falsify/CONTEXT.md) | `02_falsify/output/check.md` |
| `03_implement/` | [CONTEXT.md](03_implement/CONTEXT.md) | `03_implement/output/check.md` |
| `04_verify/` | [CONTEXT.md](04_verify/CONTEXT.md) | `04_verify/output/check.md` |
| `05_certify/` | [CONTEXT.md](05_certify/CONTEXT.md) | `05_certify/output/check.md` |

## Commands
- Test: `python3 -m unittest discover -s tests -v`
- Links: `python3 _tools/check_links.py`

## Rules
- Never modify sealed files under `contracts/` during implementation.
- Never silently weaken `ensures` clauses or delete tests.
- Every stage writes `output/check.md` starting with `pass` or `fail: <why>`.
- Keep this file concise (<= 60 lines); payload belongs in `_shared/` or stages.
