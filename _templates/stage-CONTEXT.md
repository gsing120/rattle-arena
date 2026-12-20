# NN_stage-name - one-line job

One job: describe the single responsibility of this stage.

## Inputs
- Working (this run): `../PREV_stage/output/artifact.md`
- Reference (every run): `../_shared/rattle-brief.md`

Do NOT load: other stages' references, earlier runs, or the entire repository.

## Process
1. Confirm required inputs exist and are non-empty.
2. Perform this stage's single job within <= 8,000 tokens of context.
3. Write artifacts under `output/`.

## Outputs
- `artifact.md` -> `output/`

## Check
Run the deterministic check command and write `output/check.md` with first line `pass` or `fail: <why>`.
