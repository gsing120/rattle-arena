# Contract: rattle-shield web handler security hardening

## Requires
- effects: none
- Incoming HTTP request containing user fields, optional upload filename, webhook payload with HMAC-SHA256 signature header, and authenticated caller role.
- Webhook signing secret is loaded exclusively from environment configuration, never hardcoded in source code.

## Ensures
- Rendered HTML output escapes untrusted input and forbids raw innerHTML or unescaped script injection.
- Uploaded filenames are validated against a strict allowlist of extensions and canonical basename characters; path traversal or disallowed extensions are rejected with default deny.
- Webhook signature verification compares the expected HMAC-SHA256 digest in constant-time using hmac.compare_digest.
- Hardcoded API secrets are forbidden and every privileged route enforces explicit authorization role checks before state mutation.
- Requests failing any of the 5 security checks (XSS, upload allowlist, webhook HMAC, secret hygiene, or authorization) are rejected with default deny and zero partial state change.

## Failure modes
- Missing or invalid webhook signature, forbidden upload path, or unauthorized role: request is denied immediately with redacted error status.
- Hardcoded secret detected in handler configuration: security gate fails before deployment.

## Assumptions
- TLS termination and rate limiting operate at the ingress proxy outside the application handler boundary.
- @assumed(review-by: 2027-01-20) Rattle .rt scaffold is not yet compiled by the research-preview toolchain.
