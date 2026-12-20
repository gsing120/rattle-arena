# rattle-arena

> **Live interactive demo:** https://gsing120.github.io/rattle-arena/

An instant-aha, zero-dependency demo of the **Rattle contract-first ecosystem** — built in one click by [`software-factory`](https://github.com/gsing120/software-factory) with an **ICM Architect spine (`icm-rattle`)** and **Gemini + Claude 5.5 hybrid routing**.

## Why people get it in 10 seconds

Pick any of 7 real boundaries (`money-transfer`, `auth-token`, `varint-parser`, `sandbox-path`, `fast-anything`, `rattle-mesh`, `rattle-recall`) and click 3 buttons:

1. **Run Naive AI Code** — hostile fuzzing breaks the implementation and shrinks to the exact minimal counterexample.
2. **Simulate Sneaky AI Diff** — catches the AI trying to quietly delete `ensures` clauses, add `TODO`/`@assumed`, or drop tests.
3. **Rattle Fastlane** (`fast-anything`): profile an O(n^2) dedupe hotspot, rewrite it O(n) under a Rattle contract (`rattle-fastlane/src/lib.rt`), and prove the speedup with byte-identical output across equivalence trials. A gain inside noise or different output is not a win.
4. **Rattle Mesh** (`rattle-mesh`): one pipe line `box(4, 2, 0.4) | bevel(0.08)` builds a watertight 3D solid under a Rattle contract (`rattle-mesh/src/lib.rt`), fuzzed across dimension sets, with a live in-browser wireframe. A mesh with open edges is not a win.
5. **Rattle Recall** (`rattle-recall`): Moss-style semantic search inside the agent runtime. Naive keyword search gets 2/5 paraphrased questions right; semantic recall gets 5/5 at a median well under the 10 ms contract budget, live in your browser.
6. **Escalate & Mint SHA-256 Receipt** — routes `Gemini Helium -> Claude Sonnet 5.5 -> Claude Opus 5.5 High`, passes 500/500 hostile fuzz trials, mints a tamper-evident SHA-256 receipt, and lets you flip 1 byte to watch verification fail live.

## Quick Start

```sh
# Run all 7 scenarios in your terminal
python3 -m rattle_arena demo

# Start the local interactive web app
python3 -m rattle_arena serve --port 8765

# Lint the 7 contracts
python3 -m rattle_arena lint contracts

# Run tests
python3 -m unittest discover -s tests -v
```

## Architecture (ICM Architect Spine `icm-rattle`)

| Stage | Contract | Role |
|---|---|---|
| `01_contracts/` | `CONTEXT.md` | Author `requires` / `ensures` / `failure modes` / `assumptions` contracts |
| `02_falsify/` | `CONTEXT.md` | Hostile fuzzing + minimal counterexample shrinking |
| `03_implement/` | `CONTEXT.md` | Minimal scoped code without touching sealed `contracts/` |
| `04_verify/` | `CONTEXT.md` | Deterministic gates, Rattle diff guard, and independent cold review |
| `05_certify/` | `CONTEXT.md` | Offline-verifiable SHA-256 receipts (honest verification ladder) |

## Ecosystem

- [anthropics/rattle](https://github.com/anthropics/rattle) — Upstream dependently-typed systems language + AnTT proof assistant
- [gsing120/software-factory](https://github.com/gsing120/software-factory) — Autonomous DAG factory with ICM spine & Gemini/Claude 5.5 routing
- [gsing120/rattle-kit](https://github.com/gsing120/rattle-kit) — Unified CLI (`ensures`, `gate`, `review`, `scan`, `fuzz`, `lint`, `certify`, `mcp`)
- [RinDig/icm-architect](https://github.com/RinDig/icm-architect) — Interpretable Context Methodology folder architecture skill

## Honest Limits

This repository performs heuristic contract linting, hostile input fuzzing with shrinking, diff-weakening detection, and SHA-256 tamper-evident receipts. **No counterexample found is not a formal proof.** Full end-to-end machine-checked proofs down to x86 bytes require Anthropic's Rattle/AnTT research preview (which is not security audited).

## License

MIT
