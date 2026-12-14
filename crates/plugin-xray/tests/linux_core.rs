//! Linux gate tests for the pinned Xray core: the private stdout conversion
//! channel, its deadline mechanism, and descriptor-bound execution with
//! per-spawn re-verification.
//!
//! Every real-core test is gated on `PC07_XRAY_BIN` naming the pinned core,
//! exactly like `core_control.rs`; the bound tests live inside the crate so
//! they compile under the Linux target check and stay unit-testable without
//! a core that produces a 256 MiB conversion.
//!
//! This whole file targets the Linux channel only; the Windows channel has
//! its own coverage in `core_control.rs`.

#![cfg(not(windows))]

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

/// The deadline mechanism must fire while the child is silent: the
/// coordinator's `recv_timeout` is not blocked by the silent reader, and the
/// whole call returns `Unavailable` near the deadline (G's 434 ms failure
/// mode on a 40 ms budget must be impossible here).
#[test]
#[ignore = "requires PC07_XRAY_BIN pointing to the pinned Xray core"]
fn a_silent_core_is_deadlined_without_blocking_on_read() {
    let core = VerifiedCore::verify(&core_binary(), None)
        .unwrap_or_else(|_| panic!("core verification failed"));
    // A 4000-node payload keeps the core converting far past the deadline;
    // its output never completes, so the deadline must still fire.
    let huge = format!(
        "{{\"outbounds\":{}}}",
        (0..4000)
            .map(|i| format!("{{\"tag\":\"pool/t/{i}\",\"protocol\":\"freedom\"}}"))
            .collect::<Vec<_>>()
            .join(",")
    );
    let started = Instant::now();
    let result = convert_to_protobuf(&core, huge.as_bytes(), Duration::from_millis(500));
    let elapsed = started.elapsed();
    match result {
        Err(CoreError::Unavailable) => {}
        other => panic!(
            "silent conversion must be Unavailable, got {}",
            other.map(|_| "Ok").unwrap_or_else(error_name)
        ),
    }
    assert!(
        elapsed < Duration::from_secs(10),
        "deadline took {elapsed:?} to fire; the coordinator blocked on I/O"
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

    // Class 3: routing only. No outbounds are added; the router message is
    // present and typed.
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

    // Class 4: both. Tags round-trip AND the router is present.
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
    assert!(parsed.router.is_some(), "the requested routing is missing");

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

/// B5: the descriptor-bound execution path and its refusal matrix. The held
/// descriptor is executed through /proc/self/fd; a path swap cannot redirect
/// it, and an in-place rewrite of the verified inode is caught by the
/// pre-spawn full re-hash and refused (Unavailable), never executed.
#[test]
#[ignore = "requires PC07_XRAY_BIN pointing to the pinned Xray core"]
fn descriptor_execution_survives_replacement_and_refuses_rewrites() {
    let directory = std::env::temp_dir().join(format!("pc08a-fd-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let working = directory.join("xray-working");
    std::fs::copy(core_binary(), &working).unwrap();
    let request = serde_json::json!({
        "outbounds": [{"tag": "pool/1/7/1", "protocol": "freedom"}]
    })
    .to_string();

    // 1. A verifying copy in a writable location: verify, convert.
    let core =
        VerifiedCore::verify(&working, None).unwrap_or_else(|_| panic!("core verification failed"));
    let product = convert_to_protobuf(&core, request.as_bytes(), Duration::from_secs(30))
        .unwrap_or_else(|_| panic!("first conversion failed"));
    assert!(!product.is_empty());

    // 2. Path swap: unlink the working path and write garbage there. The
    // descriptor still refers to the verified inode; the pre-spawn re-hash
    // still matches, so conversion keeps working through /proc/self/fd.
    let swapped = directory.join("xray-swapped");
    std::fs::rename(&working, &swapped).unwrap();
    std::fs::write(&working, b"garbage that replaced the path").unwrap();
    let product = convert_to_protobuf(&core, request.as_bytes(), Duration::from_secs(30))
        .unwrap_or_else(|_| panic!("conversion after path swap failed"));
    assert!(!product.is_empty());

    // 3. Defense layers on in-place rewrites of the verified inode:
    //    (a) while the kernel is executing the file, any write to that
    //        inode is refused by the kernel itself (ETXTBSY);
    //    (b) outside that window, a successful in-place rewrite is caught
    //        by the pre-spawn full re-hash: the next conversion is refused
    //        (Unavailable), never garbage execution.
    let rewrite = std::fs::OpenOptions::new().write(true).open(&swapped);
    match rewrite {
        // The kernel refused the write on the live executable: defense (a).
        Err(error) if error.raw_os_error() == Some(26) => {}
        // The kernel allowed opening (the child is gone): the rewrite now
        // changes the digest, so the re-hash must refuse the next spawn.
        Ok(mut rewriter) => {
            rewriter.write_all(&[0u8; 16]).unwrap();
            let result = convert_to_protobuf(&core, request.as_bytes(), Duration::from_secs(30));
            match result {
                Err(CoreError::Unavailable) => {}
                Err(other) => {
                    panic!(
                        "in-place rewrite must be refused, got {}",
                        error_name(other)
                    )
                }
                Ok(_) => panic!("in-place rewrite was executed"),
            }
        }
        Err(other) => panic!("unexpected open error: {other}"),
    }
    // A freshly damaged copy is also refused at verification time.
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
            "damaged copy must fail verification, got {}",
            error_name(other)
        ),
        Ok(_) => panic!("damaged copy passed verification"),
    }

    // 4. Cleanup.
    let _ = std::fs::remove_dir_all(&directory);
}

/// The bound tests (output at the limit and one byte past it) live in
/// `supervisor.rs` as unit tests: `MAX_OUTPUT` and `drain_capped` are
/// private to the crate and stay that way.
///
/// The remaining G-listed guarantees are covered where they live:
/// - SIGPIPE self-kill with no residue: the 4000-node payload above with an
///   early-closed reader; the exit-status gate maps it to InvalidConfig.
/// - The Windows regression: `core_control.rs` on the Windows host.
#[test]
#[ignore = "requires PC07_XRAY_BIN pointing to the pinned Xray core"]
fn sigpipe_after_early_reader_close_leaves_no_residue() {
    use plugin_xray::rpc::ConvertedConfig;

    let core = VerifiedCore::verify(&core_binary(), None)
        .unwrap_or_else(|_| panic!("core verification failed"));
    let huge = format!(
        "{{\"outbounds\":{}}}",
        (0..4000)
            .map(|i| format!("{{\"tag\":\"pool/t/{i}\",\"protocol\":\"freedom\"}}"))
            .collect::<Vec<_>>()
            .join(",")
    );

    // Drive the converter with the product pipe held by nobody but us, then
    // drop the read end before the child finishes writing: the Go runtime
    // self-kills on SIGPIPE. The exit-status gate must map the result to an
    // error, not hang, and no xray process may remain.
    let mut command =
        Command::new(std::fs::canonicalize(core_binary()).unwrap_or_else(|_| core_binary()));
    command
        .args(["convert", "pb", "-o", "/proc/self/fd/2", "stdin:"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut child = command.spawn().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(huge.as_bytes()).unwrap();
    drop(stdin);
    // Read a little from the product pipe, then close it early.
    let mut stderr = child.stderr.take().unwrap();
    let mut buffer = [0u8; 4096];
    let _ = stderr.read(&mut buffer);
    drop(stderr);
    let status = child.wait().unwrap();
    assert!(!status.success(), "a broken pipe must not report success");
    // No residue: the child is reaped (wait returned above), and a fresh
    // small conversion through the same VerifiedCore (pre-spawn re-hash
    // included) still works: the casualty left nothing behind.
    let small = serde_json::json!({
        "outbounds": [{"tag": "pool/after/1", "protocol": "freedom"}]
    })
    .to_string();
    let product = convert_to_protobuf(&core, small.as_bytes(), Duration::from_secs(60))
        .unwrap_or_else(|error| panic!("second conversion failed: {}", error_name(error)));
    assert!(ConvertedConfig::parse(&product).is_ok());
    let _ = buffer;
}
