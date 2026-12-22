# Plugin Trust and Sandbox Security

## Signature policy

- `plugins.require_signed` must be an actual boolean; strings such as `"false"` are rejected.
- Signed artifacts use a local HMAC key. This provides local integrity checking, not a public-key identity, organization-wide trust chain, or third-party non-repudiation.
- On POSIX, the key file must be a regular file owned by the current user, at least 32 bytes and no larger than 4 KiB, with mode 0600 or stricter. Its parent directory must be owned by the current user and mode 0700 or stricter.
- Symlinked key/signature paths are rejected. Artifact hashing uses no-follow file descriptors, bounded reads, and rejects symlinks, non-regular files, group/world-writable paths, and files owned by another user.
- Windows effective ACL verification is not implemented by this POSIX mode check. Do not treat key-file permissions as verified on Windows; use a dedicated protected directory and perform an OS-native ACL review.

## Linux execution sandbox

Plugin execution is fail-closed unless Linux bubblewrap is available. The sandbox:
- unshares namespaces, including network;
- drops all Linux capabilities;
- exposes the plugin snapshot read-only and uses a temporary writable mount;
- passes a minimal environment and bounded input/output;
- applies CPU, address-space, file-size, file-descriptor, process-count, core-dump, and memory-lock limits;
- terminates the process group on timeout or output overflow.

The sandbox is defense-in-depth, not a formal proof of isolation. Keep plugins signed, review manifests, and do not pass secrets or privileged host capabilities into plugin context.
