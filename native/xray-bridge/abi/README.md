# PC-04 restricted-profile preflight ABI v1

`pc04_preflight_v1.h` is the frozen C/Rust-facing contract. It exports only a
stateless validator; it does not create or manage an Xray runtime.

- ABI version and symbols: `PC04_PREFLIGHT_ABI_VERSION`,
  `PC04ABI_v1_version`, and `PC04ABI_v1_validate_restricted_profile`.
- The validator accepts a serialized `xray.core.Config` protobuf and a
  caller-owned `pc04_geo_root_v1`. All input memory must remain readable for
  the call. Inputs are treated as read-only; the implementation copies them,
  retains no pointers, and returns no Go pointer.
- Version mismatch is returned before any other argument is read. The call
  returns only the fixed status values in the header; it never returns
  configuration data or an error string.
- Status values distinguish success, ABI mismatch, invalid input, rejected
  profile, and internal failure. Go panics are contained and mapped to
  `PC04_PREFLIGHT_INTERNAL_ERROR`.
- Calls are reentrant and safe to make concurrently. There is no opaque handle,
  mutable runtime state, or close function, so close is not applicable.
- The validator performs in-memory protobuf/profile and Geo inventory metadata
  checks only. It does not read or hash files, register a Geo lease, create a
  core, open a listener, register a service, or log caller data.
- Input bounds are defined by the header constants. Asset paths are relative
  slash-separated paths and each digest is exactly 32 bytes.

The ABI validates the stage-A input shape only. `RegisterRuntime` repeats the
same profile validator and then performs its separate file-backed Geo
preflight before core startup. This contract does not establish a production
profile or complete PC-04 acceptance.

## Runtime ABI v2

`pc04_runtime_v2.h` is Linux/amd64-only and adds synchronous runtime
create/start, safe status, and idempotent close. The C shim owns the public
const-correct symbols; its Go exports copy caller-owned inputs and retain no C
or Go pointer across calls. A single runtime handle uses a process-local
sequence/HMAC authenticator. The runtime owns its gRPC server, Unix listener,
core, Geo leases, and rollback points; the caller owns the 0700 parent
directory and removes it after failed create or close.

Create runs `ValidateRestrictedProfile` before `RegisterRuntime`, which repeats
the same check before Geo preflight and core startup. A handle is issued only
after the listener is bound and gRPC `Serve` has entered its first `Accept`.
Status exposes only the fixed ABI projection in the header. Each RPC requires
the allowed Unix peer UID and one canonical 43-byte base64url `authorization`
value matching the supplied SHA-256 verifier.

The Linux replay builds the shared C ABI and runs a real runtime create/status/
close smoke using generated fictional Geo assets. It covers NULL and
overlong input rejection, version-check precedence, failure handle zeroing,
and concurrent status calls during close. This remains an isolated bridge test,
not a Rust daemon or production-profile acceptance.
