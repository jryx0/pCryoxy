# Secure-store operational boundaries

## Windows Credential Manager

- Master credentials are stored per interactive user. Credential Manager quota exhaustion can make `CredWriteW` return error 8; repeated provisioning is not a recovery strategy. Failed initialization removes credentials written by that attempt.
- A `CredReadW` result of `ERROR_NOT_FOUND` is retried at most five times, with 25 ms between attempts (up to about 100 ms). This is a bounded read retry, not a cross-process consistency guarantee.
- The credential-operation mutex is process-local. PC-03 does not serialize competing writes from separate processes; PC-10 owns the single-service-writer guarantee.
- Orphan-key cleanup requires explicit user confirmation, a fresh diagnosis against all active vault roots, and quiescent same-user clients. The cleanup API does not expose credential contents.

## Android version persistence

- All writers for a namespace must use the namespace persistence lock. The implementation uses an in-process lock plus a namespace lock file.
- A write removes a validated stale `.pending` file while holding that lock, creates a new 0600 pending file, writes and fsyncs it, reads it back for byte-for-byte verification, confirms the final version is absent, renames the pending file, and fsyncs the namespace directory.
- Any failure before publication removes the pending file created by that attempt. On a later write, a stale pending file is recovered under the lock; committed version files are not removed by this recovery.
- `Os.rename` can replace an existing destination. No-overwrite therefore depends on every writer honoring the lock and the locked absence check; PC-11 owns evaluating a no-replace primitive for its supported Android API range.

## Test credential scope

Tests use dedicated `pCryoxy/pc03-test/` and `pCryoxy/pc03-w4-native/` target prefixes. Prefix cleanup is limited to those test targets; it must never enumerate or delete the product `pCryoxy/v1/` prefix.

The W5 cross-account runner uses a separate `pCryoxy/pc03-xacct/<id>` target and owner-profile fixture directory. Keep that fixture until both account directions have been checked, then remove only the exact target and directory named in that fixture, under the owning account.
