# Contract: rattle-browse agent web sanitizer

## Requires
- effects: none
- Raw HTML document bytes or UTF-8 string fetched from an untrusted origin, bounded to at most 2_097_152 bytes.
- Parser runs in a single pass using the standard library with zero external dependencies and zero script execution.

## Ensures
- Hidden elements carrying prompt-injection directives (display:none, visibility:hidden, aria-hidden, script, style, or template blocks) are stripped before text extraction.
- Dangerous URI schemes including javascript:, vbscript:, and data: links are rejected with default deny and never emitted in extracted link lists.
- Clean visible text, allowlisted http/https links, and form descriptors are extracted deterministically.
- Every sanitized page output mints a canonical per-page SHA-256 receipt binding source digest and extracted payload.

## Failure modes
- Malformed or deeply nested HTML: parser terminates deterministically without raising unhandled exceptions or leaking hidden nodes.
- Disallowed link scheme or prompt-injection payload: blocked and recorded in sanitized telemetry rather than forwarded to agent context.

## Assumptions
- Network transport, TLS verification, and SSRF IP filtering occur in the outer fetcher boundary prior to HTML sanitization.
- @assumed(review-by: 2027-01-20) Rattle .rt scaffold is not yet compiled by the research-preview toolchain.
