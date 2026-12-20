"""Command-line interface for rattle-arena."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Sequence

from .contracts import lint_contracts_dir
from .receipts import verify_receipt
from .scenarios import SCENARIO_META, run_scenario
from .web import serve


def _cmd_demo(args: argparse.Namespace) -> int:
    print("=== rattle-arena: Rattle Ecosystem Instant Demo ===")
    print("Watch 7 boundaries: naive fail -> cheat blocked -> verified SHA-256 receipt. Fastlane proves a speedup; Mesh a watertight solid; Recall semantic memory under 10ms.\n")
    ok_all = True
    for sid in SCENARIO_META:
        naive = run_scenario(sid, mode="naive", trials=200)
        cheat = run_scenario(sid, mode="cheat")
        ver = run_scenario(sid, mode="verified", trials=400)
        vchk = verify_receipt(ver["receipt"]) if ver.get("receipt") else {"valid": False}
        print(f"[{sid}] {ver['title']}")
        print(f"  1. Naive AI code : {naive['status']} — {naive['summary']}")
        print(f"  2. Sneaky cheat  : {cheat['status']} — {cheat['summary']}")
        print(f"  3. Verified run  : {ver['status']} ({ver['trials_run']} fuzz trials, receipt_valid={vchk['valid']}, sha256={ver['receipt']['payload_sha256'][:16]}...)")
        ok_all = ok_all and (naive["status"] == "FAILED") and (cheat["status"] == "BLOCKED") and (ver["status"] == "PASSED") and vchk["valid"]
    print("\nHonest limits: heuristic lint + hostile fuzzing + signed receipt (not an x86 AnTT proof).")
    return 0 if ok_all else 1


def _cmd_run(args: argparse.Namespace) -> int:
    res = run_scenario(args.scenario, mode=args.mode, trials=args.trials)
    print(json.dumps(res, indent=2))
    return 0


def _cmd_lint(args: argparse.Namespace) -> int:
    reports = lint_contracts_dir(Path(args.dir))
    if args.json:
        print(json.dumps(reports, indent=2))
    else:
        for r in reports:
            mark = "PASS" if r["ok"] else "FAIL"
            print(f"[{mark}] {r['file']:<24} score={r['score']:>3} errors={r['errors']} warnings={r['warnings']}")
    return 0 if all(r["ok"] for r in reports) else 1


def _cmd_verify(args: argparse.Namespace) -> int:
    data = json.loads(Path(args.receipt).read_text(encoding="utf-8"))
    res = verify_receipt(data, signing_key=args.key)
    print(json.dumps(res, indent=2))
    return 0 if res["valid"] else 1


def _cmd_serve(args: argparse.Namespace) -> int:
    serve(host=args.host, port=args.port)
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="rattle-arena", description="Interactive Rattle ecosystem demo.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_demo = sub.add_parser("demo", help="Run all 4 scenarios (naive -> cheat -> verified)")
    p_demo.set_defaults(func=_cmd_demo)

    p_run = sub.add_parser("run", help="Run one scenario as JSON")
    p_run.add_argument("scenario", choices=list(SCENARIO_META.keys()))
    p_run.add_argument("--mode", choices=["naive", "cheat", "verified"], default="verified")
    p_run.add_argument("--trials", type=int, default=300)
    p_run.set_defaults(func=_cmd_run)

    p_lint = sub.add_parser("lint", help="Lint contract markdown files")
    p_lint.add_argument("dir", nargs="?", default="contracts")
    p_lint.add_argument("--json", action="store_true")
    p_lint.set_defaults(func=_cmd_lint)

    p_ver = sub.add_parser("verify-receipt", help="Verify a receipt JSON offline")
    p_ver.add_argument("receipt")
    p_ver.add_argument("--key", default="")
    p_ver.set_defaults(func=_cmd_verify)

    p_srv = sub.add_parser("serve", help="Start the local interactive web app")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8765)
    p_srv.set_defaults(func=_cmd_serve)

    args = parser.parse_args(argv)
    return int(args.func(args))
