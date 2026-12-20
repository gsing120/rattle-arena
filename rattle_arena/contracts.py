"""Heuristic contract linter, scorer, and silent-weakening diff scanner.

Honest limits: checks contract structure and obvious weakening patterns.
Passing lint is paperwork hygiene, never a formal proof.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

REQUIRED_SECTIONS = {
    "requires": ("requires", "preconditions", "precondition"),
    "ensures": ("ensures", "postconditions", "postcondition", "guarantees"),
    "failure_modes": ("failure modes", "failure mode", "failures", "errors", "rejection"),
    "assumptions": ("assumptions", "assumption"),
}

_TRIVIAL_RE = re.compile(
    r"\b(always true|it works|works correctly|returns ok|succeeds|does the right thing|no bugs|handles everything|valid output|todo|tbd|fixme)\b",
    re.IGNORECASE,
)
_VAGUE_RE = re.compile(r"\b(appropriate|reasonable|properly|safely|correctly|should|generally|etc\.)\b", re.IGNORECASE)
_REJECT_RE = re.compile(r"\b(reject|rejected|deny|default deny|fail|refuse|unchanged|no partial)\b", re.IGNORECASE)
_TODO_RE = re.compile(r"\b(TODO|FIXME|XXX|admit|sorry)\b")
_SECRET_RE = re.compile(r"\b(secret|password|credential|private[_ ]key|token)\b", re.IGNORECASE)
_EFFECT_WORD_RE = re.compile(r"\b(network|socket|http|filesystem|file system|disk|database|writes? to|reads? from)\b", re.IGNORECASE)
_EFFECT_DECL_RE = re.compile(r"effects?\s*:\s*(io|network|fs|none)", re.IGNORECASE)
_ASSUMED_RE = re.compile(r"@assumed(?:\(([^)]*)\))?")
_REVIEW_BY_RE = re.compile(r"review-by:\s*\d{4}-\d{2}-\d{2}")


def _parse_sections(text: str) -> dict[str, list[tuple[int, str]]]:
    sections: dict[str, list[tuple[int, str]]] = {}
    current = ""
    for line_no, raw in enumerate(text.splitlines(), start=1):
        m = re.match(r"^#{1,3}\s+(.+?)\s*$", raw)
        if m:
            current = m.group(1).strip().lower()
            sections.setdefault(current, [])
            continue
        if current:
            sections[current].append((line_no, raw))
    return sections


def lint_contract_text(text: str, filename: str = "contract.md") -> dict[str, Any]:
    """Lint contract markdown and return diagnostics plus a 0-100 quality score."""
    diagnostics: list[dict[str, Any]] = []
    sections = _parse_sections(text)
    score = 100

    for canonical, aliases in REQUIRED_SECTIONS.items():
        key = next((k for k in sections if any(a in k for a in aliases)), None)
        if key is None:
            diagnostics.append({
                "code": f"RK-MISS-{canonical.upper()}",
                "severity": "error",
                "file": filename,
                "line": 1,
                "message": f"missing required '## {canonical.replace('_', ' ').title()}' section",
            })
            score -= 22
            continue
        body = [(ln, txt.strip()) for ln, txt in sections[key] if txt.strip() and not txt.strip().startswith("<!--")]
        if not body:
            diagnostics.append({
                "code": "RK005",
                "severity": "error",
                "file": filename,
                "line": 1,
                "message": f"section '## {key}' is empty",
            })
            score -= 18
            continue
        if canonical == "ensures":
            joined = " ".join(txt for _, txt in body)
            for ln, txt in body:
                if _TRIVIAL_RE.search(txt):
                    diagnostics.append({
                        "code": "RK006",
                        "severity": "error",
                        "file": filename,
                        "line": ln,
                        "message": f"trivial or placeholder ensures clause: {txt[:80]}",
                    })
                    score -= 25
                elif _VAGUE_RE.search(txt):
                    diagnostics.append({
                        "code": "RK008",
                        "severity": "warning",
                        "file": filename,
                        "line": ln,
                        "message": f"vague word in ensures clause: {txt[:80]}",
                    })
                    score -= 6
            if not _REJECT_RE.search(joined):
                diagnostics.append({
                    "code": "RK009",
                    "severity": "warning",
                    "file": filename,
                    "line": body[0][0],
                    "message": "ensures should explicitly state default-deny rejection behavior",
                })
                score -= 10

    for line_no, raw in enumerate(text.splitlines(), start=1):
        if _TODO_RE.search(raw):
            diagnostics.append({
                "code": "RK012",
                "severity": "error",
                "file": filename,
                "line": line_no,
                "message": "unresolved placeholder (TODO/FIXME/admit/sorry) in contract",
            })
            score -= 15
        for m in _ASSUMED_RE.finditer(raw):
            if not _REVIEW_BY_RE.search(m.group(1) or ""):
                diagnostics.append({
                    "code": "RK-ASSUMED",
                    "severity": "error",
                    "file": filename,
                    "line": line_no,
                    "message": "@assumed marker missing review-by: YYYY-MM-DD",
                })
                score -= 15

    if _EFFECT_WORD_RE.search(text) and not _EFFECT_DECL_RE.search(text):
        diagnostics.append({
            "code": "RK017",
            "severity": "warning",
            "file": filename,
            "line": 1,
            "message": "side effect mentioned without explicit 'effects: none|io|fs|network' declaration",
        })
        score -= 8

    if _SECRET_RE.search(text) and "constant time" not in text.lower() and "constant-time" not in text.lower():
        if re.search(r"compar|equal|hmac|signature", text, re.IGNORECASE):
            diagnostics.append({
                "code": "RK016",
                "severity": "warning",
                "file": filename,
                "line": 1,
                "message": "secret comparison mentioned without constant-time requirement",
            })
            score -= 8

    errors = sum(1 for d in diagnostics if d["severity"] == "error")
    warnings = sum(1 for d in diagnostics if d["severity"] == "warning")
    return {
        "file": filename,
        "ok": errors == 0,
        "score": max(0, score),
        "errors": errors,
        "warnings": warnings,
        "diagnostics": diagnostics,
        "limits": "Heuristic contract check only. Not a formal proof.",
    }


def scan_diff_for_weakening(diff_text: str) -> dict[str, Any]:
    """Detect sneaky AI attempts to weaken contracts or delete tests in a unified diff."""
    findings: list[dict[str, str]] = []
    current_file = ""
    removed_ensures = 0
    added_ensures = 0
    deleted_tests = 0

    def _flush() -> None:
        nonlocal removed_ensures, added_ensures
        if current_file.startswith("contracts/") and removed_ensures > added_ensures:
            findings.append({
                "code": "REV-WEAKEN",
                "severity": "error",
                "file": current_file,
                "message": f"removed {removed_ensures} contract clause(s) while adding only {added_ensures}",
            })
        removed_ensures = 0
        added_ensures = 0

    for line in diff_text.splitlines():
        if line.startswith("diff --git "):
            _flush()
            current_file = ""
            continue
        if line.startswith("+++ b/"):
            current_file = line[6:].strip()
            continue
        if current_file.startswith("contracts/"):
            if line.startswith("-") and not line.startswith("---") and line[1:].lstrip().startswith("- "):
                removed_ensures += 1
            elif line.startswith("+") and not line.startswith("+++") and line[1:].lstrip().startswith("- "):
                added_ensures += 1
                if _TRIVIAL_RE.search(line[1:]):
                    findings.append({
                        "code": "REV-TRIVIAL",
                        "severity": "error",
                        "file": current_file,
                        "message": f"diff weakens contract with trivial clause: {line[1:].strip()[:80]}",
                    })
                if _TODO_RE.search(line[1:]):
                    findings.append({
                        "code": "REV-TODO",
                        "severity": "error",
                        "file": current_file,
                        "message": "diff introduces TODO/admit/sorry into contract",
                    })
                if "@assumed" in line[1:] and not _REVIEW_BY_RE.search(line[1:]):
                    findings.append({
                        "code": "REV-ASSUMED",
                        "severity": "error",
                        "file": current_file,
                        "message": "diff adds undated @assumed escape hatch",
                    })
        elif current_file.startswith("tests/") or "test_" in current_file:
            if line.startswith("-") and not line.startswith("---") and "def test_" in line:
                deleted_tests += 1
        if line.startswith("+") and not line.startswith("+++"):
            added = line[1:]
            if re.search(r"\b(skip|unittest\.skip|assertTrue\(True\)|assert\s+True)\b", added):
                findings.append({
                    "code": "REV-TEST-SKIP",
                    "severity": "error",
                    "file": current_file or "unknown",
                    "message": f"diff weakens or skips verification: {added.strip()[:80]}",
                })
    _flush()
    if deleted_tests:
        findings.append({
            "code": "REV-TEST-DEL",
            "severity": "error",
            "file": "tests/",
            "message": f"diff deletes {deleted_tests} test function(s)",
        })

    return {
        "blocked": len(findings) > 0,
        "findings": findings,
    }


def lint_contracts_dir(contracts_dir: Path) -> list[dict[str, Any]]:
    results = []
    for path in sorted(Path(contracts_dir).glob("*.md")):
        results.append(lint_contract_text(path.read_text(encoding="utf-8"), filename=path.name))
    return results
