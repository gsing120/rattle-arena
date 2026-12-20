# Rattle Contract-First Brief

Shared factory reference (L3) for every stage in this workspace.

## Core Rules
1. **Plain-English contracts before implementation.** Every trust boundary carries `## Requires`, `## Ensures`, `## Failure modes`, and `## Assumptions`.
2. **Never silently weaken a contract.** Do not delete `ensures` clauses, add `TODO`/`FIXME` placeholders, relax bounds, or delete tests to make gates turn green.
3. **Hostile inputs first.** Try to break naive implementations with boundary values, overflow, malformed encodings, path traversal, and replayed tokens before accepting any code.
4. **Verification ladder (be honest about each rung):**
   - `assumed` — unverified belief; requires `@assumed(review-by: YYYY-MM-DD)`.
   - `tested` — unit/integration tests pass.
   - `fuzzed` — hostile property/fuzz tests ran with zero counterexamples (still NOT a proof).
   - `sealed` — deterministic gates + sealed holdout hashes + SHA-256 receipt verified.
   - `proved` — machine-checked AnTT proof down to x86 bytes (requires Anthropic's Rattle/AnTT research preview).
5. **Honest limits.** Passing heuristic lint, fuzzing, or cold review is strong evidence, not a formal proof and not a production security guarantee.
