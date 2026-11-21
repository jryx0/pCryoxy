# PC-04 restricted management-core profile

Entry: `bridge.RegisterRuntime(registrar, config, initialGeo, authorize)`.
The bridge owns the fixed Xray instance. On Linux, create a private directory
owned by the service UID with mode `0700`, bind it with
`bridge.ListenPrivateUnix`, and configure the gRPC server with
`bridge.NewUnixPeerCredentials`. The authorization callback must compare
`bridge.UnixPeerUID(ctx)` with the explicitly configured management-client UID
and validate the per-runtime ticket. The listener is not authorized by socket
mode alone. No existing instance can be adopted. This is a management/routing
core, not a traffic listener profile.

| Area | Allowed |
|---|---|
| Core messages | One each of `xray.app.router.Config`, `xray.app.dns.Config`, `xray.app.dispatcher.Config`, `xray.app.proxyman.OutboundConfig`; no inbound, outbound, extensions, or unknown protobuf fields. |
| Routing | Inline bootstrap matchers. Managed GeoIP/GeoSite rules may be installed by a transaction after the verified initial asset root is active. No webhook or Lua; `domainStrategy` is fixed at startup. |
| DNS | Empty nameserver list (upstream local fallback), or explicit `localhost` with default network/port. No static hosts, DNS matchers, Lua, classic dispatch UDP (requires outbounds), DoH/h2c, DoQ, TCP, FakeDNS, or other backends. |
| Outbound and overrides | No physical outbound, including `proxy/dns`, `freedom` and finalmask. Simple random/roundrobin balancers with no typed settings; override updates are part of the view and do not create or attest a dialable outbound. |
| Geo | Trusted in-process registration of a stable ID, absolute immutable root, and complete relative path → SHA-256 inventory; both `geoip.dat` and `geosite.dat` required. No independent cron. At most two unused candidates are registered; `RegisteredGeo.Unregister` cancels one under the registry lock and frees a slot. Unregistered and published handles remain single-use to prevent ABA reuse. Each candidate and RouteView owns an explicit snapshot lease; retiring a RouteView releases its lease only after readers, DNS/script consumers, and retained rollback points exit. The final lease and asset reader clear the in-memory asset map and close a release signal; reclamation does not rely on GC or finalizers. Rollback uses retained in-memory views, not rollback-by-filesystem or re-registration. |
| Operations | The runtime table is capped at 256 IDs, including running operations. Completed IDs are evicted FIFO when a slot is needed; if all slots are running, new requests get `ResourceExhausted`. Before any eviction, a missing ID is `NOT_SEEN`; after eviction, missing IDs are `UNKNOWN`. A retry inside the window returns the cached receipt. After eviction a retry is a new attempt: expected-epoch Control calls fail stale after a prior commit, while legacy official mutations have no expected-epoch field and are not indefinitely deduplicated. Clients must reconcile `UNKNOWN` and use a new ID only after deciding whether another mutation is safe. |
| Errors | Bad shape/unknown route fields/digests: `InvalidArgument`; unsupported bootstrap config/failed Geo prepare: `FailedPrecondition`; unregistered handle: `NotFound`; stale expected epoch/revision: `Aborted`. Rejected mutations have no receipt/retained point and cannot be queried as applied. |

Minimal bootstrap is the four empty typed messages and a verified Geo root.
Evidence fixtures in `control_ipc_test.go` generate DATs locally. RouteView Lua
and classic UDP exercises cover upstream patch mechanics independently; they
are not supported production-profile combinations.

From WSL invoke `bash tests/integration/bridge/replay-linux.sh <fixed-source-tar>
<approved-session-scratch> <go-1.27.4-bin> <zig-0.16.0-bin> <artifact-output>
<approved-offline-module-cache>`. The scratch and artifact output must be
outside the source tree; the module cache is an approved session-local cache.
The script runs the filesystem-socket test under `/tmp` (or another approved
Linux filesystem); the result is a Linux amd64 Go package archive, not a daemon
or deployment artifact. The cross-UID permission check requires root with
`setpriv`, or non-interactive `sudo -u nobody`; it must fail rather than skip if
neither is available.
