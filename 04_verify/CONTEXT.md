# 04_verify - run deterministic gates and cold review

One job: verify tests, hostile fuzzing, contract lint, sealed-file SHA-256 hashes, and independent cold review.

## Inputs
- Working (this run): `../03_implement/output/check.md`
- Reference (every run): `../_shared/rattle-brief.md`
- Reference (every run): `../_shared/routing-policy.md`

Do NOT load: coder reasoning logs or full unchanged source files.

## Process
1. Run unit tests, fuzz trials, and `rattle_contract_guard` against the diff.
2. Confirm every sealed contract file SHA-256 matches its pre-implementation snapshot.
3. Run cold independent review seeing only spec, diff, gates, and standards.

## Outputs
- Verification summary -> `output/check.md`

## Check
All deterministic gates exit 0, zero sealed-file tampering, and cold review returns `approve`. Write `output/check.md` starting with `pass` or `fail: <why>`.
