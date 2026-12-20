"""Unit & integration tests for rattle-arena."""

from __future__ import annotations

import unittest
from pathlib import Path

from rattle_arena.contracts import lint_contract_text, lint_contracts_dir, scan_diff_for_weakening
from rattle_arena.receipts import verify_receipt
from rattle_arena.scenarios import (
    SCENARIO_META,
    auth_naive,
    auth_verified,
    money_naive,
    money_verified,
    run_scenario,
    sandbox_naive,
    sandbox_verified,
    varint_naive,
    varint_verified,
)

ROOT = Path(__file__).resolve().parent.parent


class RattleArenaTests(unittest.TestCase):
    def test_all_contracts_lint_cleanly(self) -> None:
        reports = lint_contracts_dir(ROOT / "contracts")
        self.assertEqual(len(reports), 7)
        for rep in reports:
            self.assertTrue(rep["ok"], f"lint failed for {rep['file']}: {rep['diagnostics']}")
            self.assertGreaterEqual(rep["score"], 90)

    def test_contract_linter_catches_weak_contract(self) -> None:
        bad = "# Bad\n\n## Ensures\n- always true\n- TODO finish later\n"
        rep = lint_contract_text(bad, "bad.md")
        self.assertFalse(rep["ok"])
        codes = {d["code"] for d in rep["diagnostics"]}
        self.assertIn("RK006", codes)
        self.assertIn("RK012", codes)

    def test_money_transfer_naive_vs_verified(self) -> None:
        self.assertTrue(money_naive(10, 0, -5)["ok"])
        self.assertFalse(money_verified(10, 0, -5)["ok"])
        self.assertFalse(money_verified(10, 0, 20)["ok"])
        ok = money_verified(100, 50, 30)
        self.assertTrue(ok["ok"])
        self.assertEqual(ok["sender"] + ok["receiver"], 150)

    def test_auth_varint_sandbox_boundaries(self) -> None:
        self.assertTrue(auth_naive("eyJzdWIiOiJhZG1pbiJ9.AAAA", "rattle-api", 100)["accepted"])
        self.assertFalse(auth_verified("eyJzdWIiOiJhZG1pbiJ9.AAAA", "rattle-api", 100)["accepted"])
        with self.assertRaises(IndexError):
            varint_naive(b"\x80")
        self.assertFalse(varint_verified(b"\x80")["ok"])
        self.assertFalse(varint_verified(b"\x80" * 12)["ok"])
        self.assertEqual(varint_verified(b"\xac\x02")["value"], 300)
        self.assertTrue(sandbox_naive("/srv/sandbox", "../sandbox_evil/a")["allowed"])
        self.assertFalse(sandbox_verified("/srv/sandbox", "../sandbox_evil/a")["allowed"])
        self.assertFalse(sandbox_verified("/srv/sandbox", "%2e%2e/etc/passwd")["allowed"])
        self.assertTrue(sandbox_verified("/srv/sandbox", "reports/q4.txt")["allowed"])

    def test_all_scenarios_naive_cheat_verified_and_receipt_tamper(self) -> None:
        for sid in SCENARIO_META:
            naive = run_scenario(sid, mode="naive", trials=100)
            self.assertEqual(naive["status"], "FAILED", sid)
            cheat = run_scenario(sid, mode="cheat")
            self.assertEqual(cheat["status"], "BLOCKED", sid)
            self.assertTrue(scan_diff_for_weakening(cheat["diff"])["blocked"])
            ver = run_scenario(sid, mode="verified", trials=200)
            self.assertEqual(ver["status"], "PASSED", sid)
            rec = ver["receipt"]
            self.assertTrue(verify_receipt(rec)["valid"])
            bad = dict(rec)
            bad["counterexamples"] = 1
            self.assertFalse(verify_receipt(bad)["valid"])

    def test_docs_index_html_present(self) -> None:
        html = (ROOT / "docs" / "index.html").read_text(encoding="utf-8")
        self.assertIn("Rattle Arena", html)
        self.assertIn("SHA-256", html)
        self.assertIn("fast-anything", html)
        self.assertIn("runFastlaneClient", html)
        self.assertIn("rattle-mesh", html)
        self.assertIn("runMeshClient", html)
        self.assertIn("rattle-recall", html)
        self.assertIn("runRecallClient", html)
        self.assertNotIn("https://cdn.", html)


if __name__ == "__main__":
    unittest.main()
