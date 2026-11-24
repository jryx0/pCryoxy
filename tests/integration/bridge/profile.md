# PC-04 restricted management-core profile

Entry: `bridge.RegisterRuntime(registrar, config, initialGeo, authorize)`.
The bridge owns the fixed Xray instance. On Linux, create a private directory
owned by the service UID with mode `0700`, bind it with
`bridge.ListenPrivateUnix`, and configure the gRPC server with
`bridge.NewUnixPeerCredentials`. The authorization callback must compare
`bridge.UnixPeerUID(ctx)` with the explicitly configured management-client UID
and validate the per-runtime ticket. The listener is not authorized by socket
mode alone. No existing instance can be adopted. This is a restricted routing
core with an explicitly bounded set of traffic inbounds and no physical proxy
outbound.

| Area | Allowed |
|---|---|
| Core messages | One each of `xray.app.router.Config`, `xray.app.dns.Config`, `xray.app.dispatcher.Config`, `xray.app.proxyman.OutboundConfig`; inbound and outbound handlers are restricted below. No extensions or unknown protobuf fields. |
| Inbounds | SOCKS and HTTP on `127.0.0.1` or `::1`, and TUN without a listener address or port on Android/Linux. P0 Windows uses the system proxy (SOCKS/HTTP); TUN inbounds are unsupported and rejected during prepare. SOCKS/HTTP sniffing is optional; Android/Linux TUN requires sniffing so domain routes can match. When enabled, sniffing must use `route_only=true` and a non-empty subset of `http`/`tls` destination overrides. `fakedns` and exclusions are rejected. Exclusions are an explicit PC-04b scope reduction pending a later card to bind them safely to RouteView. Inbound stream FinalMask is rejected. |
| Routing | Inline bootstrap matchers. Managed GeoIP/GeoSite rules may be installed by a transaction after the verified initial asset root is active. No webhook or Lua; `domainStrategy` is fixed at startup. |
| DNS | Empty nameserver list (upstream local fallback), or explicit `localhost` with default network/port and no domain/IP constraints. No static hosts or script. `proxy/dns` may consume DNS inside the pinned RouteView; direct forwarding is rejected, and only `Return`, `Drop`, and `Hijack` rules are accepted. Remote UDP/TCP, DoH/DoT/h2c, DoQ, FakeDNS, and other backends are unsupported in P0. |
| Outbounds | The first outbound must be `sys/reject` using `blackhole`; only an empty or `none` response without custom data is accepted. `freedom` is direct-only: `AsIs` domain strategy, with no destination override, fragment, proxy protocol, noise, or final rules. `proxy/dns` is limited as above. No other proxy outbound is accepted. |
| Outbound socket settings | `stream_settings.socket_settings` must be absent. P0 rejects the entire message because dialer proxy can select a live ohm handler, domain/address-port strategies can bypass RouteView decisions, and custom socket/interface/mark/TProxy/penetrate/happy-eyeballs options are not admitted. |
| Outbound FinalMask | Only these fixed-core built-ins are explicitly allowed: TCP `fragment.Config`, `sudoku.Config`, `xmc.Config`; UDP `mkcp.aes128gcm.Config`, `mkcp.header.Config`, `mkcp.original.Config`, `noise.Config`, `salamander.Config`, `salamander.GeckoConfig`, and `sudoku.Config`. `realm` is rejected because it can perform STUN/hole-punch traffic and optional UPnP/NAT-PMP port mapping; `xicmp` requires raw ICMP socket privileges and binds `0.0.0.0`; `udphop` is a port-hopping transport. These types are unreachable through P0 `core-ir` (`FinalMaskOption` is limited to None/Header) and require a later card. All custom and unknown types, and built-ins outside the allowlist (including `filter` and `xdns`), are rejected during prepare. FinalMask remains bound to the outbound handler snapshot in each RouteView epoch. |
| Overrides | Simple random/roundrobin balancers with no typed settings; override updates are part of the view and do not create or attest a dialable outbound. |
| Geo | Trusted in-process registration of a stable ID, absolute immutable root, and complete relative path → SHA-256 inventory; both `geoip.dat` and `geosite.dat` required. No independent cron. At most two unused candidates are registered; `RegisteredGeo.Unregister` cancels one under the registry lock and frees a slot. Unregistered and published handles remain single-use to prevent ABA reuse. Each candidate and RouteView owns an explicit snapshot lease; retiring a RouteView releases its lease only after readers, DNS/script consumers, and retained rollback points exit. The final lease and asset reader clear the in-memory asset map and close a release signal; reclamation does not rely on GC or finalizers. Rollback uses retained in-memory views, not rollback-by-filesystem or re-registration. |
| Operations | The runtime table is capped at 256 IDs, including running operations. Completed IDs are evicted FIFO when a slot is needed; if all slots are running, new requests get `ResourceExhausted`. Before any eviction, a missing ID is `NOT_SEEN`; after eviction, missing IDs are `UNKNOWN`. A retry inside the window returns the cached receipt. After eviction a retry is a new attempt: expected-epoch Control calls fail stale after a prior commit, while legacy official mutations have no expected-epoch field and are not indefinitely deduplicated. Clients must reconcile `UNKNOWN` and use a new ID only after deciding whether another mutation is safe. |
| Errors | Bad shape/unknown route fields/digests: `InvalidArgument`; unsupported bootstrap config/failed Geo prepare: `FailedPrecondition`; unregistered handle: `NotFound`; stale expected epoch/revision: `Aborted`. Rejected mutations have no receipt/retained point and cannot be queried as applied. |

Minimal bootstrap is the four empty typed messages and a verified Geo root.
It also requires the `sys/reject` blackhole as its first outbound. TCP
`fragment` lengths and delays require non-empty, equally sized min/max lists:
each length range must satisfy `1 <= min <= max <= 2147483647`, and each
delay range must satisfy `0 <= min <= max <= 2147483647`.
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
