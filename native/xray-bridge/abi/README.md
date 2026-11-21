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
