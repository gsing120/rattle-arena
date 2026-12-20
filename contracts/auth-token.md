# Auth token verification

## Requires
- raw_token is a non-empty ASCII string of at most 4096 bytes formatted as payload.signature
- signing_key is a non-empty secret byte string loaded from the environment, never from the request
- expected_aud is a non-empty service identifier string
- now_epoch is a non-negative integer Unix timestamp in seconds
- effects: none

## Ensures
- signature verification compares the expected HMAC-SHA256 digest in constant time using hmac.compare_digest
- accepted tokens have exp > now_epoch and aud == expected_aud
- malformed tokens, bad signatures, wrong audiences, or expired timestamps are rejected with default deny and no session is created
- the signing key and raw token are never logged or returned in error messages

## Failure modes
- missing dot separator, bad base64url, truncated signature, or invalid JSON payload is rejected cleanly
- expired or wrong-audience tokens return accepted=False with a redacted reason code only

## Assumptions
- system clock is monotonic and skewed by at most 60 seconds relative to the issuer
- timing side-channel proof on compiled hardware instructions is out of scope of Python runtime checks
