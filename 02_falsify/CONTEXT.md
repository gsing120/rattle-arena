# 02_falsify - try to break contracts with hostile inputs

One job: build hostile property/fuzz checks and minimal counterexample shrinkers to falsify naive implementations before trusting code.

## Inputs
- Working (this run): `../01_contracts/output/check.md`
- Reference (every run): `../_shared/rattle-brief.md`

Do NOT load: unrelated docs, previous receipts, or the entire workspace.

## Process
1. Enumerate boundary values, malformed bytes, overflows, replays, and path-traversal cases for each contract.
2. Shrink any discovered failure to the smallest reproducible counterexample.
3. Record cheat-detection diffs proving silent contract weakening is caught.

## Outputs
- Falsification report -> `output/check.md`

## Check
Confirm hostile inputs trigger failures on naive implementations and are shrunk cleanly. Write `output/check.md` starting with `pass` or `fail: <why>`.
