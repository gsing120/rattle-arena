"""Canonical SHA-256 (and optional HMAC-SHA256) receipts with offline verification."""

from __future__ import annotations

import hashlib
import hmac
import json
from datetime import datetime, timezone
from typing import Any


def canonical_bytes(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def mint_receipt(
    scenario_id: str,
    contract_text: str,
    fuzz_trials: int,
    counterexamples: int,
    lint_score: int,
    diff_guard_clean: bool,
    model_route: list[dict[str, str]],
    signing_key: str = "",
) -> dict[str, Any]:
    """Mint a tamper-evident receipt tying contract hash, fuzz run, and model route."""
    contract_sha256 = hashlib.sha256(contract_text.encode("utf-8")).hexdigest()
    payload: dict[str, Any] = {
        "schema_version": "1.0",
        "tool": "rattle-arena",
        "scenario_id": scenario_id,
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "verification_rung": "sealed_receipt",
        "formal_proof_status": "not_proved_in_antt",
        "contract_sha256": contract_sha256,
        "fuzz_trials": fuzz_trials,
        "counterexamples": counterexamples,
        "lint_score": lint_score,
        "diff_guard_clean": diff_guard_clean,
        "model_route": model_route,
        "honest_limits": "Heuristic contract lint + hostile fuzzing + signed receipt. Full x86 binary proofs require Anthropic Rattle/AnTT.",
    }
    raw = canonical_bytes(payload)
    digest = hashlib.sha256(raw).hexdigest()
    receipt = dict(payload)
    receipt["payload_sha256"] = digest
    if signing_key:
        receipt["signature_hmac_sha256"] = hmac.new(
            signing_key.encode("utf-8"), raw, hashlib.sha256
        ).hexdigest()
    return receipt


def verify_receipt(receipt: dict[str, Any], signing_key: str = "") -> dict[str, Any]:
    """Verify canonical SHA-256 digest (and optional HMAC) offline."""
    expected = receipt.get("payload_sha256", "")
    if not expected or not isinstance(expected, str):
        return {"valid": False, "errors": ["missing payload_sha256"]}
    payload = {k: v for k, v in receipt.items() if k not in {"payload_sha256", "signature_hmac_sha256"}}
    raw = canonical_bytes(payload)
    computed = hashlib.sha256(raw).hexdigest()
    errors: list[str] = []
    if not hmac.compare_digest(computed, expected):
        errors.append(f"payload_sha256 mismatch: expected {expected[:16]}..., got {computed[:16]}...")
    if signing_key:
        sig = receipt.get("signature_hmac_sha256", "")
        if not sig:
            errors.append("missing signature_hmac_sha256")
        else:
            expected_sig = hmac.new(signing_key.encode("utf-8"), raw, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(sig, expected_sig):
                errors.append("signature_hmac_sha256 mismatch")
    return {"valid": len(errors) == 0, "errors": errors, "computed_sha256": computed}
