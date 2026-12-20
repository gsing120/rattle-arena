# Contract: rattle-unslop code and prose quality gate

## Requires
- effects: none
- Input is source code or technical prose bounded to at most 1_048_576 bytes.
- Minimum quality threshold is a deterministic integer score of at least 80 out of 100.

## Ensures
- Every bare exception handler, unresolved task marker, magic numeric literal in domain logic, and AI filler cliché incurs a deterministic score penalty.
- Clean refactored source code and crisp technical prose score 100 out of 100 across corpus and fuzz trials.
- Submissions scoring below 80 out of 100 are rejected with default deny and return concrete line-level remediation findings.
- Diff guards refuse any patch that weakens the slop threshold, deletes a quality test, or injects skip decorators.

## Failure modes
- Score below 80 out of 100: verdict rejected and merge blocked until every slop finding is eliminated.
- Empty or non-UTF-8 input: rejected cleanly with zero partial edits.

## Assumptions
- Heuristic pattern rules and AST checks measure mechanical slop signals; semantic clarity still benefits from human review.
- @assumed(review-by: 2027-01-20) Rattle .rt scaffold is not yet compiled by the research-preview toolchain.
