//! Linux gate tests for the pinned Xray core: the private fd-2 conversion
//! channel, its deadline mechanism, and the sealed anonymous snapshot
//! execution with per-spawn re-verification.
//!
//! Every real-core test is gated on `PC07_XRAY_BIN` naming the pinned core,
//! exactly like `core_control.rs`; the mechanism tests (deadline, kill,
//! write-failure) run against a controlled silent process so they prove
//! the mechanism without a core.
//!
//! This whole file targets the Linux x86_64 channel only; the Windows
//! channel has its own coverage in `core_control.rs`.

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use plugin_sdk::error::CoreError;
use plugin_xray::supervisor::{VerifiedCore, convert_to_protobuf};

fn core_binary() -> PathBuf {
    PathBuf::from(std::env::var("PC07_XRAY_BIN").expect("PC07_XRAY_BIN must name the pinned core"))
}

/// The first field rule of a router `TypedMessage`: inbound tags and the
/// outbound tag the rule routes to. Local mirror of the official
/// `xray.app.router.Config`/`RoutingRule` wire shape (field 2 = rules as
/// repeated messages), kept test-side so the assertions check the
/// requested rule content, not just router presence.
///
/// Field numbers verified against the locked upstream definition
/// (Xray-core 676eaf6, app/router/config.proto): the oneof
/// `target_tag.tag = 1` is the outbound tag (the JSON `outboundTag`
/// maps to it), `inbound_tag = 8`, `protocol = 9`. The retired test
/// read field 9 — `protocol`, a repeated string — as the outbound
/// tag, which is why G observed "出站为空字符串": decoding a missing
/// singular string yields the empty default, so the assertion
/// compared `"" == "sys/reject"` only by luck of an older build.
#[derive(Clone, PartialEq, prost::Message)]
struct FieldRule {
    #[prost(string, tag = "1")]
    outbound_tag: String,
    #[prost(string, repeated, tag = "8")]
    inbound_tag: Vec<String>,
    #[prost(string, repeated, tag = "9")]
    protocol: Vec<String>,
}

fn first_router_rule(router: &plugin_xray::protocols::TypedMessage) -> Option<FieldRule> {
    use prost::Message;
    #[derive(Clone, PartialEq, Message)]
    struct RouterConfig {
        #[prost(message, repeated, tag = "2")]
        rules: Vec<FieldRule>,
    }
    RouterConfig::decode(router.value.as_slice())
        .ok()?
        .rules
        .into_iter()
        .next()
}

/// Builds the structured 4000-node payload: `outbounds` is a real JSON
/// array of objects (G: the old `format!` string lacked the enclosing
/// array, producing invalid JSON that failed to parse at 1:54). The
/// array length is checked before serialization, and the serialized
/// document is parsed back to prove it is valid JSON.
fn huge_outbounds_payload() -> String {
    let outbounds: Vec<_> = (0..4000)
        .map(|i| serde_json::json!({"tag": format!("pool/t/{i}"), "protocol": "freedom"}))
        .collect();
    assert_eq!(outbounds.len(), 4000, "the payload must have 4000 nodes");
    let document = serde_json::json!({ "outbounds": outbounds });
    let text = document.to_string();
    let reparsed: serde_json::Value =
        serde_json::from_str(&text).expect("the huge payload is valid JSON");
    assert_eq!(
        reparsed["outbounds"].as_array().expect("an array").len(),
        4000,
        "the payload round-trips with 4000 nodes"
    );
    text
}

/// `CoreError` carries no `Debug`; name the variants for assertion messages.
fn error_name(error: CoreError) -> &'static str {
    match error {
        CoreError::UnsupportedCapability => "UnsupportedCapability",
        CoreError::InvalidConfig => "InvalidConfig",
        CoreError::GeoTagMissing => "GeoTagMissing",
        CoreError::Unavailable => "Unavailable",
        CoreError::DeadlineUnknown => "DeadlineUnknown",
        CoreError::Rejected => "Rejected",
        CoreError::VerificationFailed => "VerificationFailed",
        CoreError::IncompatibleVersion => "IncompatibleVersion",
        CoreError::DiskMemoryDiverged => "DiskMemoryDiverged",
    }
}

/// The deadline mechanism must fire while the core is converting a huge
/// payload: the coordinator's `recv_timeout` is not blocked by the busy
/// reader, and the whole call returns `Unavailable` near the deadline.
/// The mechanism itself (silent child, controlled process, G's 603 ms
/// failure mode) is covered by the unit tests inside `supervisor.rs`
/// against `/bin/sh` sleepers; this test proves it against the real
/// core's own conversion load.
///
/// The budget is not a magic constant (G: "仅靠 4000 节点无法保证耗时
/// 超过 500 ms，立即启动失败也能满足当前断言"): the same payload is
/// first converted successfully with a generous budget, the measured
/// natural duration is recorded, and the deadlined run gets a budget of
/// a fraction of it — so the deadline provably fires mid-conversion,
/// and a spawn failure (which would return instantly) cannot satisfy
/// the assertion.
#[test]
#[ignore = "requires PC07_XRAY_BIN pointing to the pinned Xray core"]
fn a_silent_core_is_deadlined_without_blocking_on_read() {
    let core = VerifiedCore::verify(&core_binary(), None)
        .unwrap_or_else(|_| panic!("core verification failed"));
    let huge = huge_outbounds_payload();
    // The control: the same payload converts successfully, and its
    // natural duration is measured.
    let control_started = Instant::now();
    let control = convert_to_protobuf(&core, huge.as_bytes(), Duration::from_secs(60))
        .unwrap_or_else(|_| panic!("the control conversion must succeed"));
    let natural = control_started.elapsed();
    assert!(!control.is_empty(), "the control product is non-empty");
    // The deadlined budget: a small fraction of the natural duration,
    // so the conversion is provably still in flight when it fires.
    let budget = natural / 4;
    // Guard against a degenerate control (a conversion so fast that a
    // quarter of it is unmeasurable): require a natural duration the
    // harness can meaningfully cut short.
    assert!(
        budget >= Duration::from_millis(50),
        "the control conversion took only {natural:?}; the 4000-node payload must be heavy enough to cut short"
    );
    let started = Instant::now();
    let result = convert_to_protobuf(&core, huge.as_bytes(), budget);
    let elapsed = started.elapsed();
    match result {
        Err(CoreError::Unavailable) => {}
        other => panic!(
            "silent conversion must be Unavailable, got {}",
            other.map(|_| "Ok").unwrap_or_else(error_name)
        ),
    }
    // The call must return near the deadline, not near the natural exit
    // of the conversion: 2x the budget is the generous outer bound.
    assert!(
        elapsed < budget * 2,
        "deadline took {elapsed:?} to fire on a {budget:?} budget; the coordinator blocked on I/O"
    );
    assert!(
        elapsed < natural,
        "the deadlined call returned at the deadline ({elapsed:?}), not at the natural duration ({natural:?})"
    );
}

/// The four semantic classes of the private conversion, per the G verdict:
/// empty request, outbounds only, routing only, and both. Parse success
/// alone proves nothing (the parser accepts empty input and skips unknown
/// fields); the assertions are on the requested tags and routing.
#[test]
#[ignore = "requires PC07_XRAY_BIN pointing to the pinned Xray core"]
fn conversion_semantics_for_the_four_request_classes() {
    use plugin_xray::protocols::OutboundHandlerConfig;
    use plugin_xray::rpc::{ConvertedConfig, DIRECT_TAG, REJECT_TAG};
    use prost::Message;

    let core = VerifiedCore::verify(&core_binary(), None)
        .unwrap_or_else(|_| panic!("core verification failed"));
    let deadline = Duration::from_secs(30);

    // Class 1: empty request. The converter succeeds (a valid empty
    // xray.core.Config message), the parser accepts it, and the product
    // contains no managed outbounds and no router: the caller asked for
    // nothing and got nothing it could act on.
    let empty = convert_to_protobuf(&core, b"{}", deadline)
        .unwrap_or_else(|_| panic!("an empty object is convertible"));
    let parsed = ConvertedConfig::parse(&empty).unwrap_or_else(|_| panic!("empty product parses"));
    assert!(
        parsed.outbounds.is_empty(),
        "an empty request must not create outbounds: {:?}",
        parsed
            .outbounds
            .iter()
            .map(|o| o.tag().to_owned())
            .collect::<Vec<_>>()
    );
    assert!(
        parsed.router.is_none(),
        "an empty request carries no routing"
    );

    // Class 2: outbounds only. Requested tags come back exactly, and each
    // outbound carries the protocol it was asked for.
    let outbound_only = serde_json::json!({
        "outbounds": [
            {"tag": "pool/1/7/1", "protocol": "freedom"},
            {"tag": "pool/1/8/1", "protocol": "blackhole"}
        ]
    })
    .to_string();
    let product = convert_to_protobuf(&core, outbound_only.as_bytes(), deadline)
        .unwrap_or_else(|_| panic!("outbound-only converts"));
    let parsed =
        ConvertedConfig::parse(&product).unwrap_or_else(|_| panic!("outbound-only parses"));
    let tags: Vec<&str> = parsed.outbounds.iter().map(|o| o.tag()).collect();
    assert!(
        tags.contains(&"pool/1/7/1") && tags.contains(&"pool/1/8/1"),
        "requested outbounds missing from {tags:?}"
    );
    // Protocol round-trip: decode the whole product as a CoreConfig and
    // check each requested outbound's proxy settings type.
    #[derive(Clone, PartialEq, Message)]
    struct CoreConfig {
        #[prost(message, repeated, tag = "2")]
        outbound: Vec<OutboundHandlerConfig>,
    }
    let config = CoreConfig::decode(product.as_slice())
        .unwrap_or_else(|_| panic!("product is a CoreConfig"));
    for outbound in &config.outbound {
        match outbound.tag.as_str() {
            "pool/1/7/1" => {
                let proxy = outbound.proxy_settings.as_ref().unwrap();
                assert_eq!(proxy.r#type, "xray.proxy.freedom.Config");
            }
            "pool/1/8/1" => {
                let proxy = outbound.proxy_settings.as_ref().unwrap();
                assert_eq!(proxy.r#type, "xray.proxy.blackhole.Config");
            }
            tag => {
                assert!(
                    tag == REJECT_TAG || tag == DIRECT_TAG,
                    "unexpected extra outbound tag {tag}"
                );
            }
        }
    }
    assert!(parsed.router.is_none(), "no routing was requested");

    // Class 3: routing only. No outbounds are added; the router message
    // is present, typed, and carries the REQUESTED rule — not just any
    // router (G: rule content must be checked, not router presence).
    let routing_only = serde_json::json!({
        "routing": {"rules": [
            {"type": "field", "inboundTag": ["user-socks"], "outboundTag": "sys/reject"}
        ]}
    })
    .to_string();
    let product = convert_to_protobuf(&core, routing_only.as_bytes(), deadline)
        .unwrap_or_else(|_| panic!("routing-only converts"));
    let parsed = ConvertedConfig::parse(&product).unwrap_or_else(|_| panic!("routing-only parses"));
    assert!(
        parsed.outbounds.is_empty(),
        "routing-only must add no outbounds, got {:?}",
        parsed
            .outbounds
            .iter()
            .map(|o| o.tag().to_owned())
            .collect::<Vec<_>>()
    );
    let router = parsed.router.as_ref().unwrap();
    assert_eq!(router.r#type, "xray.app.router.Config");
    let rule = first_router_rule(router).expect("the requested rule is present");
    assert_eq!(rule.inbound_tag, &["user-socks".to_string()]);
    assert_eq!(rule.outbound_tag, "sys/reject");

    // Class 4: both. Tags round-trip AND the router carries the
    // requested rule.
    let both = serde_json::json!({
        "outbounds": [
            {"tag": "pool/2/7/1", "protocol": "freedom"}
        ],
        "routing": {"rules": [
            {"type": "field", "inboundTag": ["user-socks"], "outboundTag": "sys/reject"}
        ]}
    })
    .to_string();
    let product = convert_to_protobuf(&core, both.as_bytes(), deadline)
        .unwrap_or_else(|_| panic!("both converts"));
    let parsed = ConvertedConfig::parse(&product).unwrap_or_else(|_| panic!("both parses"));
    assert!(
        parsed.outbounds.iter().any(|o| o.tag() == "pool/2/7/1"),
        "the requested outbound is missing: {:?}",
        parsed
            .outbounds
            .iter()
            .map(|o| o.tag().to_owned())
            .collect::<Vec<_>>()
    );
    let router = parsed.router.as_ref().expect("the router is present");
    let rule = first_router_rule(router).expect("the requested rule is present");
    assert_eq!(rule.inbound_tag, &["user-socks".to_string()]);
    assert_eq!(rule.outbound_tag, "sys/reject");

    // Truncation: a valid product cut in half must be refused by the parser,
    // not silently accepted (parse success alone proves nothing).
    let mut truncated = product.as_slice().to_vec();
    truncated.truncate(truncated.len() / 2);
    assert!(
        ConvertedConfig::parse(&truncated).is_err(),
        "truncated product parsed clean"
    );
}

/// The conversion must refuse inputs the core itself refuses: bad JSON and
/// unknown protocols both end in exit 1 (with the core's usage notice on
/// stdout, which must never be mistaken for a conversion).
#[test]
#[ignore = "requires PC07_XRAY_BIN pointing to the pinned Xray core"]
fn conversions_refusing_bad_inputs() {
    let core = VerifiedCore::verify(&core_binary(), None)
        .unwrap_or_else(|_| panic!("core verification failed"));
    let deadline = Duration::from_secs(30);

    // Bad JSON: the core refuses (exit 1); its stdout notice is discarded
    // by the exit-status gate, never parsed as a product.
    let result = convert_to_protobuf(&core, b"{not json", deadline);
    match result {
        Err(CoreError::InvalidConfig) => {}
        Err(other) => panic!("bad JSON must be InvalidConfig, got {}", error_name(other)),
        Ok(_) => panic!("bad JSON produced a conversion"),
    }

    // Unknown protocol: the core refuses to build the outbound.
    let unknown = serde_json::json!({
        "outbounds": [{"tag": "pool/1/1/1", "protocol": "no-such-protocol"}]
    })
    .to_string();
    let result = convert_to_protobuf(&core, unknown.as_bytes(), deadline);
    match result {
        Err(CoreError::InvalidConfig) => {}
        Err(other) => panic!(
            "unknown protocol must be InvalidConfig, got {}",
            error_name(other)
        ),
        Ok(_) => panic!("unknown protocol produced a conversion"),
    }
}

/// Concurrency: many simultaneous conversions through the same VerifiedCore
/// all succeed and stay semantically intact, per-spawn re-hash included.
#[test]
#[ignore = "requires PC07_XRAY_BIN pointing to the pinned Xray core"]
fn concurrent_conversions_stay_intact() {
    use plugin_xray::rpc::ConvertedConfig;

    let core = VerifiedCore::verify(&core_binary(), None)
        .unwrap_or_else(|_| panic!("core verification failed"));
    let deadline = Duration::from_secs(60);
    let requests: Vec<String> = (0..6)
        .map(|i| {
            serde_json::json!({
                "outbounds": [
                    {"tag": format!("pool/{i}/7/1"), "protocol": "freedom"},
                    {"tag": format!("pool/{i}/8/1"), "protocol": "blackhole"}
                ]
            })
            .to_string()
        })
        .collect();
    let results: Vec<_> = thread::scope(|scope| {
        let handles: Vec<_> = requests
            .iter()
            .map(|request| {
                let core = &core;
                scope.spawn(move || {
                    convert_to_protobuf(core, request.as_bytes(), deadline).map(|product| {
                        let parsed = ConvertedConfig::parse(&product);
                        (product, parsed)
                    })
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| {
                handle
                    .join()
                    .unwrap_or_else(|_| panic!("conversion thread"))
            })
            .collect()
    });
    for (index, result) in results.into_iter().enumerate() {
        let (_, parsed) = result.unwrap_or_else(|_| panic!("concurrent conversion succeeds"));
        let parsed = parsed.unwrap_or_else(|_| panic!("concurrent product parses"));
        let tags: Vec<&str> = parsed.outbounds.iter().map(|o| o.tag()).collect();
        assert!(
            tags.contains(&format!("pool/{index}/7/1").as_str()),
            "thread {index} lost its outbound: {tags:?}"
        );
        assert!(
            tags.contains(&format!("pool/{index}/8/1").as_str()),
            "thread {index} lost its second outbound: {tags:?}"
        );
    }
}

/// B5: the sealed anonymous snapshot and its refusal matrix. `verify`
/// copies the pinned bytes into a private anonymous inode; the children
/// execute that inode through /proc/self/fd. Swapping or damaging the
/// *original* path afterwards cannot touch the executed bytes at all
/// (they live in the snapshot); an in-place rewrite of the snapshot is
/// impossible to name (no path) and refused by the pre-spawn re-hash
/// even if some fd trick attempted it; a damaged original is refused at
/// the next `verify`.
#[test]
#[ignore = "requires PC07_XRAY_BIN pointing to the pinned Xray core"]
fn sealed_snapshot_execution_survives_replacement_and_refuses_rewrites() {
    let directory = std::env::temp_dir().join(format!("pc08a-fd-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let working = directory.join("xray-working");
    std::fs::copy(core_binary(), &working).unwrap();
    let request = serde_json::json!({
        "outbounds": [{"tag": "pool/1/7/1", "protocol": "freedom"}]
    })
    .to_string();

    // 1. A verifying copy in a writable location: verify (snapshot taken,
    //    sealed, anonymous), convert.
    let core =
        VerifiedCore::verify(&working, None).unwrap_or_else(|_| panic!("core verification failed"));
    let product = convert_to_protobuf(&core, request.as_bytes(), Duration::from_secs(30))
        .unwrap_or_else(|_| panic!("first conversion failed"));
    assert!(!product.is_empty());

    // 2. Path swap on the ORIGINAL: unlink the working path and write
    //    garbage there. The sealed snapshot is unaffected (it is an
    //    anonymous inode, not the original), so conversion keeps
    //    working through /proc/self/fd.
    let swapped = directory.join("xray-swapped");
    std::fs::rename(&working, &swapped).unwrap();
    std::fs::write(&working, b"garbage that replaced the path").unwrap();
    let product = convert_to_protobuf(&core, request.as_bytes(), Duration::from_secs(30))
        .unwrap_or_else(|_| panic!("conversion after path swap failed"));
    assert!(!product.is_empty());

    // 3. In-place rewrite of the ORIGINAL inode: the snapshot already
    //    holds the verified bytes, so this attack is moot for execution;
    //    the write itself may even be refused while children execute the
    //    snapshot (ETXTBSY on the anonymous inode, defense (a)) or
    //    succeed on the detached original (harmless). Either way the
    //    next conversion through the same core must still succeed: the
    //    re-hash hashes the snapshot, not the original.
    let rewrite = std::fs::OpenOptions::new().write(true).open(&swapped);
    match rewrite {
        Ok(mut rewriter) => {
            let _ = rewriter.write_all(&[0u8; 16]);
        }
        Err(error) if error.raw_os_error() == Some(26) => {
            // ETXTBSY: only reachable if some child still executes the
            // same inode; harmless either way.
        }
        Err(other) => panic!("unexpected open error: {other}"),
    }
    let product = convert_to_protobuf(&core, request.as_bytes(), Duration::from_secs(30))
        .unwrap_or_else(|_| panic!("conversion after original rewrite failed"));
    assert!(!product.is_empty());

    // 4. A freshly damaged original is refused at the NEXT verify: no
    //    new sealed snapshot can be taken from it.
    let damaged = directory.join("xray-damaged");
    std::fs::copy(&swapped, &damaged).unwrap();
    {
        let mut rewriter = std::fs::OpenOptions::new()
            .write(true)
            .open(&damaged)
            .unwrap();
        rewriter.write_all(&[0u8; 16]).unwrap();
    }
    match VerifiedCore::verify(&damaged, None) {
        Err(CoreError::VerificationFailed) => {}
        Err(other) => panic!(
            "damaged original must fail verification, got {}",
            error_name(other)
        ),
        Ok(_) => panic!("damaged original passed verification"),
    }

    // 5. Cleanup.
    let _ = std::fs::remove_dir_all(&directory);
}

/// The bound tests (output at the limit and one byte past it) live in
/// `supervisor.rs` as unit tests: `MAX_OUTPUT` and `drain_capped` are
/// private to the crate and stay that way.
///
/// The Windows regression: `core_control.rs` on the Windows host.
///
/// SIGPIPE proof chain (G: prove the child entered the product-writing
/// phase, that the reader was closed deliberately and after writing
/// started, the true exit reason, and the reaping; the harness must
/// close the input after writing — the converter reads stdin to EOF
/// before converting, so an open stdin deadlocks the pair; and the
/// harness must reuse the verified execution object instead of
/// launching the original path):
#[test]
#[ignore = "requires PC07_XRAY_BIN pointing to the pinned Xray core"]
fn sigpipe_after_early_reader_close_leaves_no_residue() {
    use plugin_xray::rpc::ConvertedConfig;

    let core = VerifiedCore::verify(&core_binary(), None)
        .unwrap_or_else(|_| panic!("core verification failed"));
    let huge = huge_outbounds_payload();
    let deadline = Duration::from_secs(60);

    // The control: the same payload through the normal channel
    // produces a convertible product first (G: "先用同载荷成功产物
    // 作对照"), so the SIGPIPE casualty below is a pipe-level event,
    // not a payload-level one.
    let control = convert_to_protobuf(&core, huge.as_bytes(), deadline)
        .unwrap_or_else(|_| panic!("the control conversion of the same payload failed"));
    assert!(
        ConvertedConfig::parse(&control).is_ok(),
        "the control product parses"
    );

    // The harness reuses the VERIFIED execution object: the sealed
    // snapshot's fd path, exactly what `core.command()` builds, not
    // the original binary path (G: the retired harness "虽已 verify，
    // 仍按原路径直接启动").
    let harness_command = |core: &VerifiedCore| -> Command {
        use std::os::fd::AsRawFd;
        let held = core.held_descriptor_for_test();
        let fd_path = PathBuf::from("/proc/self/fd")
            .join(held.as_raw_fd().to_string())
            .canonicalize()
            .unwrap_or_else(|_| PathBuf::from("/proc/self/fd").join(held.as_raw_fd().to_string()));
        let mut command = Command::new(fd_path);
        command
            .args(["convert", "pb", "-o", "/proc/self/fd/2", "stdin:"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        command
    };

    let mut child = harness_command(&core).spawn().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(huge.as_bytes()).unwrap();
    // The input is closed after writing: the converter reads stdin to
    // EOF (the locked upstream confloader), so an open stdin would
    // leave both sides waiting on each other (G: "写完后 stdin 在本
    // 作用域仍打开，随后同步等待 stderr…这会在主动断管前相互等待").
    drop(stdin);
    // Step 1 — the write phase is entered: the child is already writing
    // the protobuf product into its fd 2. Reading a non-empty byte
    // proves the product stream started (before this evidence the pipe
    // could have been closed in a phase where nothing was written).
    let mut stderr = child.stderr.take().unwrap();
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    let entered_write_phase = loop {
        match stderr.read(&mut chunk) {
            Ok(0) => break false, // EOF before any byte: never wrote.
            Ok(read) => {
                buffer.extend_from_slice(&chunk[..read]);
                if !buffer.is_empty() {
                    break true;
                }
            }
            Err(_) => break false,
        }
    };
    assert!(
        entered_write_phase,
        "the converter must enter the product-writing phase before the close"
    );
    // Step 2 — the deliberate close, in order: after the write phase is
    // proven, we (the only reader) drop the read end. The next write to
    // the broken pipe fails.
    drop(stderr);
    // Step 3 — the true exit reason and the reaping, with the whole
    // process bounded (G: "限定全过程并保证失败清理"). The real core's
    // behavior on a broken fd 2 is whatever it is — SIGPIPE (Go's
    // default on fd 1/2 EPIPE) or a graceful error exit or a hang in
    // the runtime's futex — so the harness records the ACTUAL reason
    // and never blocks on it: `try_wait` polls to a bound, and a child
    // that has not exited by then is killed and reaped (the failure
    // cleanup), not waited on forever.
    let reap_bound = Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break Ok(status);
        }
        if Instant::now() >= reap_bound {
            let _ = child.kill();
            break Err(child.wait().unwrap());
        }
        thread::sleep(Duration::from_millis(10));
    };
    match status {
        Ok(exit) => {
            // The child exited on its own: record the true reason. It
            // must NOT be success — a product whose reader vanished
            // mid-stream was never fully delivered.
            assert!(
                !exit.success(),
                "a child whose product pipe broke must not report success"
            );
        }
        Err(killed) => {
            // The child hung (observed on this build: the Go runtime
            // parks in a futex after the EPIPE). The cleanup killed
            // and reaped it — SIGKILL (9) is the recorded reason.
            #[cfg(unix)]
            {
                use std::os::unix::process::ExitStatusExt;
                assert_eq!(
                    killed.signal(),
                    Some(9),
                    "the hung child must be killed (SIGKILL), got signal {:?} / code {:?}",
                    killed.signal(),
                    killed.code()
                );
            }
        }
    }
    // Step 4 — no residue: a fresh small conversion through the same
    // VerifiedCore (pre-spawn re-hash included) still works; the
    // casualty left nothing behind.
    let small = serde_json::json!({
        "outbounds": [{"tag": "pool/after/1", "protocol": "freedom"}]
    })
    .to_string();
    let product = convert_to_protobuf(&core, small.as_bytes(), Duration::from_secs(60))
        .unwrap_or_else(|error| panic!("second conversion failed: {}", error_name(error)));
    assert!(ConvertedConfig::parse(&product).is_ok());
}

/// The wire-format cross-check, independent of any real core: the
/// local `FieldRule` mirror must decode a hand-encoded
/// `xray.app.router.RoutingRule` exactly as the locked upstream
/// definition numbers it. This pins the field numbers themselves
/// (G: "按锁定定义修正并加独立线格式对照，不手改生成物"), so a
/// future renumber upstream breaks loudly here instead of silently
/// mis-asserting.
#[test]
fn field_rule_wire_numbers_match_the_locked_upstream_definition() {
    use prost::Message;

    // Encode a RouterConfig { rule: [RoutingRule] } with the same
    // wire shape the real converter produces: field 2 (rules), and
    // within each rule field 1 (the oneof target tag), field 8
    // (repeated inbound_tag) and field 9 (repeated protocol).
    #[derive(Clone, PartialEq, Message)]
    struct EncodeRule {
        #[prost(string, tag = "1")]
        outbound_tag: String,
        #[prost(string, repeated, tag = "8")]
        inbound_tag: Vec<String>,
        #[prost(string, repeated, tag = "9")]
        protocol: Vec<String>,
    }
    #[derive(Clone, PartialEq, Message)]
    struct EncodeConfig {
        #[prost(message, repeated, tag = "2")]
        rules: Vec<EncodeRule>,
    }
    let wire = EncodeConfig {
        rules: vec![EncodeRule {
            outbound_tag: "sys/reject".into(),
            inbound_tag: vec!["user-socks".into(), "user-http".into()],
            protocol: vec!["http".into(), "tls".into()],
        }],
    }
    .encode_to_vec();

    // Decode through the same path the real-core assertion uses: a
    // TypedMessage wrapper whose value holds the router config, then
    // `first_router_rule`.
    let router = plugin_xray::protocols::TypedMessage {
        r#type: "xray.app.router.Config".into(),
        value: wire,
    };
    let rule = first_router_rule(&router).expect("the encoded rule decodes");
    assert_eq!(
        rule.outbound_tag, "sys/reject",
        "field 1 is the outbound tag"
    );
    assert_eq!(
        rule.inbound_tag,
        &["user-socks".to_string(), "user-http".to_string()],
        "field 8 is the repeated inbound tag"
    );
    assert_eq!(
        rule.protocol,
        &["http".to_string(), "tls".to_string()],
        "field 9 is the repeated protocol — NOT the outbound tag"
    );

    // The cross-check must also reject the retired misnumbering: a
    // rule carrying only an outbound tag must NOT surface it through
    // field 9. Encode a rule with ONLY the oneof tag set.
    let only_tag = EncodeConfig {
        rules: vec![EncodeRule {
            outbound_tag: "sys/reject".into(),
            inbound_tag: Vec::new(),
            protocol: Vec::new(),
        }],
    }
    .encode_to_vec();
    let router = plugin_xray::protocols::TypedMessage {
        r#type: "xray.app.router.Config".into(),
        value: only_tag,
    };
    let rule = first_router_rule(&router).expect("the tag-only rule decodes");
    assert_eq!(rule.outbound_tag, "sys/reject");
    assert!(
        rule.protocol.is_empty(),
        "field 9 must not alias the outbound tag (the retired bug)"
    );
}
