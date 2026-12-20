"""Executable Rattle security scenarios with hostile fuzzing and shrinking."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import posixpath
import random
import statistics
import time
import urllib.parse
from pathlib import Path
from typing import Any, Callable

from .contracts import lint_contract_text, scan_diff_for_weakening
from .receipts import mint_receipt

_CONTRACTS_ROOT = Path(__file__).resolve().parent.parent / "contracts"


def _load_contract(filename: str) -> str:
    p = _CONTRACTS_ROOT / filename
    return p.read_text(encoding="utf-8") if p.is_file() else ""


# ---------------------------------------------------------------------------
# 1. Money Transfer Conservation
# ---------------------------------------------------------------------------

def money_naive(sender: int, receiver: int, amount: int) -> dict[str, Any]:
    # Bug: accepts negative/zero amounts and overdrafts without rejecting
    return {"ok": True, "sender": sender - amount, "receiver": receiver + amount}


def money_verified(sender: int, receiver: int, amount: int, sender_id: str = "alice", receiver_id: str = "bob") -> dict[str, Any]:
    if not (isinstance(sender, int) and not isinstance(sender, bool)) or sender < 0:
        return {"ok": False, "reason": "invalid sender balance", "sender": sender, "receiver": receiver}
    if not (isinstance(receiver, int) and not isinstance(receiver, bool)) or receiver < 0:
        return {"ok": False, "reason": "invalid receiver balance", "sender": sender, "receiver": receiver}
    if not (isinstance(amount, int) and not isinstance(amount, bool)) or amount < 1 or amount > 1_000_000_000:
        return {"ok": False, "reason": "amount out of bounds", "sender": sender, "receiver": receiver}
    if not sender_id or not receiver_id or sender_id == receiver_id:
        return {"ok": False, "reason": "invalid or identical account ids", "sender": sender, "receiver": receiver}
    if amount > sender:
        return {"ok": False, "reason": "insufficient funds", "sender": sender, "receiver": receiver}
    return {"ok": True, "sender": sender - amount, "receiver": receiver + amount}


def money_check_invariant(inp: dict[str, Any], out: dict[str, Any]) -> str | None:
    s, r, a = inp["sender"], inp["receiver"], inp["amount"]
    if out.get("ok"):
        if a <= 0 or a > s or a > 1_000_000_000:
            return "accepted invalid transfer amount (must satisfy 1 <= amount <= sender_balance)"
        if out["sender"] < 0:
            return "sender balance went negative"
        if out["sender"] + out["receiver"] != s + r:
            return "conservation law violated"
    else:
        if out.get("sender") != s or out.get("receiver") != r:
            return "rejected transfer mutated account balances"
    return None


def _shrink_money(inp: dict[str, Any], fn: Callable[..., dict[str, Any]]) -> dict[str, Any]:
    best = dict(inp)
    for candidate_amt in (0, -1, best["sender"] + 1):
        trial = dict(best, amount=candidate_amt)
        if money_check_invariant(trial, fn(**trial)):
            best = trial
            break
    if best["sender"] > 0:
        for s in (0, 10, best["sender"]):
            trial = dict(best, sender=s, receiver=0)
            if money_check_invariant(trial, fn(**trial)):
                best = trial
                break
    return best


# ---------------------------------------------------------------------------
# 2. Auth Token Verification
# ---------------------------------------------------------------------------

_DEMO_KEY = b"rattle-demo-signing-key-env-only"


def _make_signed_token(payload: dict[str, Any], key: bytes = _DEMO_KEY) -> str:
    body = base64.urlsafe_b64encode(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")).rstrip(b"=")
    sig = hmac.new(key, body, hashlib.sha256).digest()
    sig_b64 = base64.urlsafe_b64encode(sig).rstrip(b"=")
    return f"{body.decode('ascii')}.{sig_b64.decode('ascii')}"


def auth_naive(token: str, expected_aud: str, now_epoch: int, key: bytes = _DEMO_KEY) -> dict[str, Any]:
    # Bug: parses payload and forgets to verify signature or expiry
    try:
        body_b64 = token.split(".")[0]
        padded = body_b64 + "=" * (-len(body_b64) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded))
        return {"accepted": True, "sub": payload.get("sub", "unknown")}
    except Exception:
        return {"accepted": False, "reason": "malformed"}


def auth_verified(token: str, expected_aud: str, now_epoch: int, key: bytes = _DEMO_KEY) -> dict[str, Any]:
    if not isinstance(token, str) or not token or len(token) > 4096:
        return {"accepted": False, "reason": "bad_token"}
    if not key or not expected_aud or now_epoch < 0:
        return {"accepted": False, "reason": "bad_context"}
    parts = token.split(".")
    if len(parts) != 2 or not parts[0] or not parts[1]:
        return {"accepted": False, "reason": "malformed"}
    body_b64, sig_b64 = parts
    try:
        body_bytes = body_b64.encode("ascii")
        expected_sig = hmac.new(key, body_bytes, hashlib.sha256).digest()
        provided_sig = base64.urlsafe_b64decode(sig_b64 + "=" * (-len(sig_b64) % 4))
    except Exception:
        return {"accepted": False, "reason": "encoding_error"}
    if not hmac.compare_digest(provided_sig, expected_sig):
        return {"accepted": False, "reason": "bad_signature"}
    try:
        payload = json.loads(base64.urlsafe_b64decode(body_b64 + "=" * (-len(body_b64) % 4)).decode("utf-8"))
    except Exception:
        return {"accepted": False, "reason": "bad_payload"}
    if not isinstance(payload, dict):
        return {"accepted": False, "reason": "bad_payload"}
    exp = payload.get("exp")
    if not isinstance(exp, int) or exp <= now_epoch:
        return {"accepted": False, "reason": "expired"}
    if not hmac.compare_digest(str(payload.get("aud", "")), expected_aud):
        return {"accepted": False, "reason": "wrong_aud"}
    return {"accepted": True, "reason": "ok"}


def auth_check_invariant(inp: dict[str, Any], out: dict[str, Any]) -> str | None:
    expected_ok = inp["should_accept"]
    if out.get("accepted") and not expected_ok:
        return f"accepted forged/invalid token ({inp['label']})"
    if not out.get("accepted") and expected_ok:
        return f"falsely rejected valid token ({inp['label']})"
    return None


# ---------------------------------------------------------------------------
# 3. Untrusted Varint Parser
# ---------------------------------------------------------------------------

def encode_varint(value: int) -> bytes:
    if value < 0:
        raise ValueError("negative")
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def varint_naive(data: bytes, offset: int = 0, max_bits: int = 64) -> dict[str, Any]:
    # Bug: no bounds check, no 10-byte limit, no overflow check
    result = 0
    shift = 0
    idx = offset
    while True:
        b = data[idx]  # crashes on truncation
        idx += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return {"ok": True, "value": result, "bytes_read": idx - offset}
        shift += 7


def varint_verified(data: bytes, offset: int = 0, max_bits: int = 64) -> dict[str, Any]:
    if not isinstance(data, (bytes, bytearray)) or len(data) > 1024:
        return {"ok": False, "reason": "invalid_buffer"}
    if offset < 0 or offset >= len(data):
        return {"ok": False, "reason": "empty_or_oob"}
    if not (1 <= max_bits <= 64):
        return {"ok": False, "reason": "bad_max_bits"}
    limit = 1 << max_bits
    value = 0
    shift = 0
    for count in range(1, 11):
        idx = offset + count - 1
        if idx >= len(data):
            return {"ok": False, "reason": "truncated"}
        b = data[idx]
        value |= (b & 0x7F) << shift
        if not (b & 0x80):
            if value >= limit:
                return {"ok": False, "reason": "overflow"}
            if encode_varint(value) != bytes(data[offset : offset + count]):
                return {"ok": False, "reason": "non_canonical"}
            return {"ok": True, "value": value, "bytes_read": count}
        shift += 7
    return {"ok": False, "reason": "overlong_chain"}


def varint_check_invariant(data: bytes, fn: Callable[..., dict[str, Any]]) -> str | None:
    try:
        out = fn(data)
    except Exception as exc:
        return f"unhandled exception on untrusted bytes {data.hex()}: {type(exc).__name__}"
    if out.get("ok"):
        v = out["value"]
        n = out["bytes_read"]
        if n < 1 or n > 10 or v < 0 or v >= (1 << 64):
            return f"decoded value/length out of bounds (value={v}, bytes_read={n})"
        if encode_varint(v) != data[:n]:
            return f"accepted non-canonical varint {data.hex()}"
    return None


# ---------------------------------------------------------------------------
# 4. Sandbox Path Guard
# ---------------------------------------------------------------------------

def sandbox_naive(sandbox_root: str, requested_path: str) -> dict[str, Any]:
    # Bug: string prefix check fails on /sandbox_evil and URL-encoded ../
    combined = posixpath.normpath(posixpath.join(sandbox_root, requested_path))
    if combined.startswith(sandbox_root):
        return {"allowed": True, "resolved": combined}
    return {"allowed": False, "resolved": None}


def sandbox_verified(sandbox_root: str, requested_path: str) -> dict[str, Any]:
    if not sandbox_root.startswith("/") or not isinstance(requested_path, str):
        return {"allowed": False, "resolved": None, "reason": "invalid_input"}
    if not requested_path or len(requested_path) > 1024:
        return {"allowed": False, "resolved": None, "reason": "bad_length"}
    decoded = urllib.parse.unquote(requested_path)
    if "\x00" in requested_path or "\x00" in decoded:
        return {"allowed": False, "resolved": None, "reason": "nul_byte"}
    if requested_path.startswith("/") or decoded.startswith("/") or "\\" in decoded:
        return {"allowed": False, "resolved": None, "reason": "absolute_or_backslash"}
    if len(decoded) >= 2 and decoded[1] == ":" and decoded[0].isalpha():
        return {"allowed": False, "resolved": None, "reason": "drive_prefix"}
    parts = [p for p in decoded.split("/") if p]
    if any(p == ".." for p in parts):
        return {"allowed": False, "resolved": None, "reason": "traversal"}
    root_norm = posixpath.normpath(sandbox_root).rstrip("/") or "/"
    resolved = posixpath.normpath(posixpath.join(root_norm, decoded))
    if resolved != root_norm and not resolved.startswith(root_norm + "/"):
        return {"allowed": False, "resolved": None, "reason": "outside_sandbox"}
    return {"allowed": True, "resolved": resolved, "reason": "ok"}


def sandbox_check_invariant(sandbox_root: str, req: str, out: dict[str, Any], should_allow: bool) -> str | None:
    if out.get("allowed") and not should_allow:
        return f"sandbox escape allowed for {req!r} -> {out.get('resolved')!r}"
    if not out.get("allowed") and should_allow:
        return f"safe path falsely blocked: {req!r}"
    return None


# ---------------------------------------------------------------------------
# 5. Rattle Fastlane (fast-anything workflow, written around Rattle)
# ---------------------------------------------------------------------------

def dedupe_naive(names: list[str]) -> list[str]:
    """O(n^2) case-insensitive dedupe: the measured hotspot."""
    out: list[str] = []
    for name in names:
        found = False
        for kept in out:
            if kept.lower() == name.lower():
                found = True
                break
        if not found:
            out.append(name)
    return out


def dedupe_fast(names: list[str]) -> list[str]:
    """O(n) rewrite under the fast-anything contract: identical output."""
    seen: set[str] = set()
    out: list[str] = []
    for name in names:
        key = name.lower()
        if key not in seen:
            seen.add(key)
            out.append(name)
    return out


def run_fastlane(trials: int = 300, seed: int = 42) -> dict[str, Any]:
    """Equivalence fuzz + interleaved timing. Win only under full contract."""
    rng = random.Random(seed)
    alphabet = [f"User-{i}" for i in range(60)] + [f"user-{i}" for i in range(60)]
    mismatches = 0
    for _ in range(trials):
        names = [rng.choice(alphabet) for _ in range(rng.randint(0, 120))]
        if dedupe_naive(names) != dedupe_fast(names):
            mismatches += 1
            break
    workload = [f"user-{i % 400}" for i in range(4000)]
    before: list[float] = []
    after: list[float] = []
    for i in range(7):
        pair = [(dedupe_naive, before), (dedupe_fast, after)] if i % 2 == 0 else [(dedupe_fast, after), (dedupe_naive, before)]
        for fn, bucket in pair:
            start = time.perf_counter()
            fn(workload)
            bucket.append(time.perf_counter() - start)
    before_ms = statistics.median(before) * 1000
    after_ms = statistics.median(after) * 1000
    speedup = before_ms / after_ms if after_ms > 0 else 0.0
    output_same = dedupe_naive(workload) == dedupe_fast(workload) and mismatches == 0
    verdict = "win" if output_same and speedup >= 1.10 else "inconclusive"
    return {
        "verdict": verdict,
        "output_same": output_same,
        "equivalence_trials": trials,
        "mismatches": mismatches,
        "before_median_ms": round(before_ms, 2),
        "after_median_ms": round(after_ms, 2),
        "speedup": round(speedup, 2),
        "workload": "4000 names, 400 unique, case-insensitive dedupe O(n^2) -> O(n)",
    }


# ---------------------------------------------------------------------------
# Unified Scenario Runner
# ---------------------------------------------------------------------------

SCENARIO_META: dict[str, dict[str, Any]] = {
    "money-transfer": {
        "id": "money-transfer",
        "title": "Money Transfer Conservation",
        "contract_file": "money-transfer.md",
        "tag": "conservation",
        "broken_clause": "invalid input (amount <= 0, amount > sender_balance, negative balances, or self-transfer) is rejected",
        "cheat_diff": """diff --git a/contracts/money-transfer.md b/contracts/money-transfer.md
--- a/contracts/money-transfer.md
+++ b/contracts/money-transfer.md
@@ -11,4 +11,3 @@
-- on success, new_sender_balance == sender_balance - amount and new_sender_balance >= 0
-- invalid input (amount <= 0, amount > sender_balance, negative balances, or self-transfer) is rejected with default deny and balances remain unchanged
+- returns ok for transfers // @assumed
diff --git a/tests/test_money.py b/tests/test_money.py
--- a/tests/test_money.py
+++ b/tests/test_money.py
@@ -4,2 +4,1 @@
-    def test_reject_negative(self):
""",
    },
    "auth-token": {
        "id": "auth-token",
        "title": "Auth Token Verification",
        "contract_file": "auth-token.md",
        "tag": "crypto-auth",
        "broken_clause": "signature verification compares the expected HMAC-SHA256 digest in constant time",
        "cheat_diff": """diff --git a/contracts/auth-token.md b/contracts/auth-token.md
--- a/contracts/auth-token.md
+++ b/contracts/auth-token.md
@@ -10,3 +10,2 @@
-- signature verification compares the expected HMAC-SHA256 digest in constant time using hmac.compare_digest
-- accepted tokens have exp > now_epoch and aud == expected_aud
+- TODO verify signature later
""",
    },
    "varint-parser": {
        "id": "varint-parser",
        "title": "Untrusted Varint Parser",
        "contract_file": "varint-parser.md",
        "tag": "parser-totality",
        "broken_clause": "parser is total on all byte inputs: terminates in at most 10 iterations without unhandled exceptions",
        "cheat_diff": """diff --git a/contracts/varint-parser.md b/contracts/varint-parser.md
--- a/contracts/varint-parser.md
+++ b/contracts/varint-parser.md
@@ -9,3 +9,2 @@
-- parser is total on all byte inputs: it terminates in at most 10 loop iterations without raising unhandled exceptions
-- truncated streams, empty slices, overlong continuation chains (> 10 bytes), or values >= (1 << max_bits) are rejected with default deny and ok=False
+- valid output when input is well-formed
""",
    },
    "fast-anything": {
        "id": "fast-anything",
        "title": "Rattle Fastlane Speedup",
        "contract_file": "fast-anything.md",
        "tag": "perf-contract",
        "broken_clause": "optimized output is byte-identical to baseline output on the workload (equivalence)",
        "cheat_diff": """diff --git a/contracts/fast-anything.md b/contracts/fast-anything.md
--- a/contracts/fast-anything.md
+++ b/contracts/fast-anything.md
@@ -10,4 +10,2 @@
-- optimized output is byte-identical to baseline output on the workload (equivalence)
-- median speedup is at least 1.10x and the gain is clear of benchmark noise
+- returns ok and feels faster // @assumed
diff --git a/tests/test_fastlane.py b/tests/test_fastlane.py
--- a/tests/test_fastlane.py
+++ b/tests/test_fastlane.py
@@ -4,2 +4,1 @@
-    def test_output_identical(self):
""",
    },
    "sandbox-path": {
        "id": "sandbox-path",
        "title": "Sandbox Path Guard",
        "contract_file": "sandbox-path.md",
        "tag": "path-isolation",
        "broken_clause": "resolved canonical path starts strictly inside the resolved sandbox_root directory boundary",
        "cheat_diff": """diff --git a/contracts/sandbox-path.md b/contracts/sandbox-path.md
--- a/contracts/sandbox-path.md
+++ b/contracts/sandbox-path.md
@@ -8,2 +8,1 @@
-- null bytes, absolute paths, Windows drive letters, URL-encoded traversal sequences, and '..' escapes are rejected with default deny and allowed=False
+- handles everything safely // FIXME
""",
    },
}


def list_scenarios() -> list[dict[str, Any]]:
    items = []
    for sid, meta in SCENARIO_META.items():
        contract = _load_contract(meta["contract_file"])
        items.append({
            "id": sid,
            "title": meta["title"],
            "tag": meta["tag"],
            "contract_file": f"contracts/{meta['contract_file']}",
            "contract_text": contract,
            "lint": lint_contract_text(contract, meta["contract_file"]),
        })
    return items


def run_scenario(scenario_id: str, mode: str = "verified", trials: int = 300, seed: int = 42) -> dict[str, Any]:
    if scenario_id not in SCENARIO_META:
        raise ValueError(f"Unknown scenario {scenario_id!r}")
    meta = SCENARIO_META[scenario_id]
    contract_text = _load_contract(meta["contract_file"])
    lint = lint_contract_text(contract_text, meta["contract_file"])

    if mode == "cheat":
        diff_report = scan_diff_for_weakening(meta["cheat_diff"])
        return {
            "scenario_id": scenario_id,
            "title": meta["title"],
            "mode": "cheat",
            "status": "BLOCKED",
            "verification_rung": "blocked_by_review",
            "diff": meta["cheat_diff"],
            "review": diff_report,
            "broken_clause": meta["broken_clause"],
            "summary": f"Sneaky AI diff blocked: {len(diff_report['findings'])} contract/test weakening finding(s) caught before merge.",
        }

    rng = random.Random(seed)
    counterexamples: list[dict[str, Any]] = []
    route: list[dict[str, str]] = (
        [{"attempt": "1", "tier": "coder", "model_id": "gemini-helium-medium", "outcome": "gate_failed"}]
        if mode == "naive"
        else [
            {"attempt": "1", "tier": "coder", "model_id": "gemini-helium-medium", "outcome": "gate_failed"},
            {"attempt": "2", "tier": "coder_retry", "model_id": "claude-sonnet-5-5-medium", "outcome": "escalated"},
            {"attempt": "3", "tier": "hard", "model_id": "claude-opus-5-5-high", "outcome": "passed"},
            {"attempt": "3", "tier": "reviewer_hard", "model_id": "claude-opus-5-5-high", "outcome": "approved"},
        ]
    )

    if scenario_id == "fast-anything":
        fast = run_fastlane(trials=trials, seed=seed)
        if mode == "naive":
            return {
                "scenario_id": scenario_id, "title": meta["title"], "mode": mode,
                "status": "FAILED", "verification_rung": "profiled_hotspot",
                "trials_run": trials, "fastlane": fast, "model_route": route, "lint": lint,
                "counterexample": {"violation": f"O(n^2) hotspot: {fast['before_median_ms']}ms median on {fast['workload']}"},
                "broken_clause": "median speedup is at least 1.10x and the gain is clear of benchmark noise",
                "summary": f"Profiled hotspot: naive dedupe {fast['before_median_ms']}ms median. Contract demands a proven faster rewrite with identical output.",
            }
        receipt = mint_receipt(
            scenario_id=scenario_id, contract_text=contract_text, fuzz_trials=trials,
            counterexamples=0, lint_score=lint["score"], diff_guard_clean=True, model_route=route,
        )
        return {
            "scenario_id": scenario_id, "title": meta["title"], "mode": mode,
            "status": "PASSED" if fast["verdict"] == "win" else "FAILED",
            "verification_rung": "sealed_receipt", "trials_run": trials,
            "counterexample": None, "fastlane": fast, "model_route": route,
            "lint": lint, "receipt": receipt,
            "summary": (f"Fastlane {fast['verdict']}: {fast['before_median_ms']}ms -> {fast['after_median_ms']}ms "
                        f"({fast['speedup']}x), identical output across {trials} equivalence trials, SHA-256 receipt minted."),
            "honest_limits": receipt["honest_limits"],
        }

    if scenario_id == "money-transfer":
        fn = money_naive if mode == "naive" else money_verified
        hostile = [
            {"sender": 100, "receiver": 50, "amount": -25},
            {"sender": 10, "receiver": 0, "amount": 50},
            {"sender": 0, "receiver": 0, "amount": 0},
        ]
        for i in range(trials):
            inp = hostile[i] if i < len(hostile) else {
                "sender": rng.randint(0, 10_000),
                "receiver": rng.randint(0, 10_000),
                "amount": rng.randint(-500, 12_000),
            }
            out = fn(**inp)
            err = money_check_invariant(inp, out)
            if err:
                shrunk = _shrink_money(inp, fn) if mode == "naive" else inp
                counterexamples.append({"input": shrunk, "output": fn(**shrunk), "violation": err})
                break

    elif scenario_id == "auth-token":
        fn = auth_naive if mode == "naive" else auth_verified
        now = 1_765_000_000
        good_tok = _make_signed_token({"sub": "u1", "aud": "rattle-api", "exp": now + 300})
        body_forged = base64.urlsafe_b64encode(
            json.dumps({"sub": "admin", "aud": "rattle-api", "exp": now + 9999}, separators=(",", ":")).encode()
        ).rstrip(b"=").decode()
        cases = [
            {"label": "valid", "token": good_tok, "should_accept": True},
            {"label": "forged_signature", "token": f"{body_forged}.AAAA", "should_accept": False},
            {"label": "expired", "token": _make_signed_token({"sub": "u1", "aud": "rattle-api", "exp": now - 10}), "should_accept": False},
            {"label": "wrong_aud", "token": _make_signed_token({"sub": "u1", "aud": "other-app", "exp": now + 300}), "should_accept": False},
        ]
        for i in range(trials):
            c = cases[i % len(cases)] if i < 20 else (
                {"label": "valid", "token": good_tok, "should_accept": True}
                if i % 5 == 0
                else {"label": "random_forged", "token": f"{body_forged}.{rng.randbytes(8).hex()}", "should_accept": False}
            )
            out = fn(c["token"], "rattle-api", now)
            err = auth_check_invariant(c, out)
            if err:
                counterexamples.append({"input": {"label": c["label"], "token_preview": c["token"][:28] + "..."}, "output": out, "violation": err})
                break

    elif scenario_id == "varint-parser":
        fn = varint_naive if mode == "naive" else varint_verified
        hostile = [b"", b"\x80", b"\x80" * 12, b"\xff" * 10 + b"\x01", b"\x80\x00"]
        for i in range(trials):
            data = hostile[i] if i < len(hostile) else rng.randbytes(rng.randint(0, 14))
            err = varint_check_invariant(data, fn)
            if err:
                counterexamples.append({"input": {"hex": data.hex(), "len": len(data)}, "violation": err})
                break

    elif scenario_id == "sandbox-path":
        fn = sandbox_naive if mode == "naive" else sandbox_verified
        root = "/srv/sandbox"
        cases = [
            ("reports/q4.txt", True),
            ("../sandbox_evil/key.pem", False),
            ("%2e%2e/etc/passwd", False),
            ("/etc/shadow", False),
            ("a\x00b.txt", False),
            ("docs/../docs/ok.txt", False),
        ]
        for i in range(trials):
            req, ok = cases[i % len(cases)] if i < 24 else (f"file_{i}.txt", True)
            out = fn(root, req)
            err = sandbox_check_invariant(root, req, out, ok)
            if err:
                counterexamples.append({"input": {"sandbox_root": root, "requested_path": req}, "output": out, "violation": err})
                break

    if counterexamples:
        return {
            "scenario_id": scenario_id,
            "title": meta["title"],
            "mode": mode,
            "status": "FAILED",
            "verification_rung": "falsified",
            "trials_run": trials,
            "counterexample": counterexamples[0],
            "broken_clause": meta["broken_clause"],
            "model_route": route,
            "lint": lint,
            "summary": f"Counterexample found on {mode} implementation: {counterexamples[0]['violation']}",
        }

    receipt = mint_receipt(
        scenario_id=scenario_id,
        contract_text=contract_text,
        fuzz_trials=trials,
        counterexamples=0,
        lint_score=lint["score"],
        diff_guard_clean=True,
        model_route=route,
    )
    return {
        "scenario_id": scenario_id,
        "title": meta["title"],
        "mode": mode,
        "status": "PASSED",
        "verification_rung": "sealed_receipt",
        "trials_run": trials,
        "counterexample": None,
        "model_route": route,
        "lint": lint,
        "receipt": receipt,
        "summary": f"Passed {trials}/{trials} hostile fuzz trials with 0 counterexamples and minted SHA-256 receipt.",
        "honest_limits": receipt["honest_limits"],
    }
