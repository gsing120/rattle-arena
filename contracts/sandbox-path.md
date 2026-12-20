# Sandbox path guard

## Requires
- sandbox_root is an existing absolute directory path string
- requested_path is a string of at most 1024 characters naming a relative file target
- effects: none

## Ensures
- null bytes, absolute paths, Windows drive letters, URL-encoded traversal sequences, and '..' escapes are rejected with default deny and allowed=False
- on success, the resolved canonical path starts strictly inside the resolved sandbox_root directory boundary
- on rejection, no filesystem read, write, or metadata leak occurs and the returned path is None

## Failure modes
- traversal payloads such as '../etc/passwd', '%2e%2e/secret', or embedded NUL bytes return allowed=False
- prefix confusion such as '/tmp/sandbox_evil' against '/tmp/sandbox' is rejected by strict path-component containment

## Assumptions
- symlink resolution between check and open (TOCTOU) must be prevented by the OS caller using openat/O_NOFOLLOW
