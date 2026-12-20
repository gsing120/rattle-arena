# 05_certify - emit offline-verifiable signed receipts

One job: mint canonical SHA-256 (and optional HMAC-SHA256) receipts tying contract hashes, gate results, model route, and review verdict together.

## Inputs
- Working (this run): `../04_verify/output/check.md`
- Reference (every run): `../_shared/rattle-brief.md`

Do NOT load: raw coder transcripts or unrelated worktree artifacts.

## Process
1. Assemble canonical receipt payload with model route, gate digests, sealed file list, and cold review verdict.
2. Compute `payload_sha256` (and HMAC signature when `SF_RECEIPT_KEY` is set).
3. Verify the written receipt offline and confirm tamper detection fails on any 1-byte mutation.

## Outputs
- Signed receipts -> `../.factory/receipts/*.json`
- Final verdict -> `output/check.md`

## Check
Every receipt verifies `VALID` offline and records honest limits (heuristic/fuzzed, not AnTT x86 proof). Write `output/check.md` starting with `pass` or `fail: <why>`.
