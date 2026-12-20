# 01_contracts - define plain-English security contracts

One job: author explicit `requires` / `ensures` / `failure modes` / `assumptions` contracts for every trust boundary before code is written.

## Inputs
- Reference (every run): `../_shared/rattle-brief.md`
- Reference (every run): `../_templates/rattle-contract.md`
- Reference (every run): `../_shared/routing-policy.md`

Do NOT load: implementation files, old run receipts, or unrelated stages.

## Process
1. Copy `../_templates/rattle-contract.md` for each trust boundary in `contracts/`.
2. State exact preconditions, postconditions, default-deny failure modes, and explicit assumptions (no `TODO` or trivial `ensures`).
3. Lock contracts in `factory.toml` as `sealed_files` once approved.

## Outputs
- Contract specs -> `../contracts/*.md`
- Check verdict -> `output/check.md`

## Check
Verify every contract has all four required sections and zero `TODO` / trivial `ensures` phrases. Write `output/check.md` starting with `pass` or `fail: <why>`.
