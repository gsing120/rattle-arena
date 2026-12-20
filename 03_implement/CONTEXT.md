# 03_implement - write minimal contract-satisfying code

One job: implement code strictly inside assigned `scope_files` without weakening or modifying sealed `contracts/`.

## Inputs
- Working (this run): `../02_falsify/output/check.md`
- Reference (every run): `../_shared/rattle-brief.md`
- Reference (every run): `../_shared/routing-policy.md`

Do NOT load: other stages' references, earlier failed worktrees, or unreferenced modules.

## Process
1. Edit only the files declared in the active work order.
2. Never edit sealed contracts or weaken assertions to force tests green.
3. Keep implementations concise, dependency-free, and directly tied to contract invariants.

## Outputs
- Implementation changes in declared `scope_files`
- Check verdict -> `output/check.md`

## Check
Run the deterministic test gate and Rattle contract guard. Write `output/check.md` starting with `pass` or `fail: <why>`.
