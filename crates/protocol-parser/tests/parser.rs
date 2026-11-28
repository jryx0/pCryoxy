use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use core_ir::{CredentialId, SecretRef, SecurityOptions, Snapshot, TransportOptions};
use plugin_sdk::SecretStore;
use plugin_sdk::public_dto::SubscriptionFilterMode;
use protocol_parser::{
    BatchPolicy, ParseError, StagingSecretStore, SubscriptionFetchLimits, SubscriptionFetcher,
    cancel_import, cancel_masque_credentials, masque_credential_id, prepare_filtered_subscription,
    prepare_import, prepare_masque_credentials, prepare_subscription,
    prepare_subscription_with_limits,
};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::num::NonZeroU64;
use zeroize::Zeroizing;

struct TestStore {
    next_id: u64,
    staged: HashMap<u64, Vec<u8>>,
    put_attempts: usize,
    fail_put_at: Option<usize>,
}

struct FetchError {
    _url: &'static str,
}

struct FakeFetcher {
    result: Result<Zeroizing<Vec<u8>>, FetchError>,
    limits: Option<SubscriptionFetchLimits>,
}

impl FakeFetcher {
    fn success(body: impl Into<Vec<u8>>) -> Self {
        Self {
            result: Ok(Zeroizing::new(body.into())),
            limits: None,
        }
    }

    fn failure(url_in_error: &'static str) -> Self {
        Self {
            result: Err(FetchError { _url: url_in_error }),
            limits: None,
        }
    }
}

impl SubscriptionFetcher for FakeFetcher {
    type Error = FetchError;

    fn fetch(
        &mut self,
        limits: SubscriptionFetchLimits,
    ) -> Result<Zeroizing<Vec<u8>>, Self::Error> {
        self.limits = Some(limits);
        std::mem::replace(
            &mut self.result,
            Err(FetchError {
                _url: "already-consumed",
            }),
        )
    }
}

impl TestStore {
    fn new() -> Self {
        Self {
            next_id: 1,
            staged: HashMap::new(),
            put_attempts: 0,
            fail_put_at: None,
        }
    }
}

impl SecretStore for TestStore {
    type Error = ();

    fn put(&mut self, value: &[u8]) -> Result<SecretRef, Self::Error> {
        self.put_attempts += 1;
        if self.fail_put_at == Some(self.put_attempts) {
            return Err(());
        }
        let id = self.next_id;
        self.next_id += 1;
        self.staged.insert(id, value.to_vec());
        Ok(SecretRef::from_stored(id))
    }

    fn with_secret<T>(&self, id: SecretRef, f: impl FnOnce(&[u8]) -> T) -> Result<T, Self::Error> {
        self.staged
            .get(&id.stored())
            .map(|value| f(value))
            .ok_or(())
    }
}

impl StagingSecretStore for TestStore {
    fn credential_id(&self, value: &[u8]) -> Result<CredentialId, Self::Error> {
        Ok(CredentialId::from_bytes(Sha256::digest(value).into()))
    }

    fn delete_staged(&mut self, id: SecretRef) -> Result<(), Self::Error> {
        self.staged.remove(&id.stored()).map(|_| ()).ok_or(())
    }
}

fn empty_snapshot() -> Snapshot {
    Snapshot {
        revision: NonZeroU64::new(1).unwrap(),
        nodes: Vec::new(),
        groups: Vec::new(),
        rules: Vec::new(),
    }
}

fn vmess() -> String {
    let json = r#"{"v":"2","ps":"secret-label","add":"vmess.example","port":"443","id":"vmess-secret","aid":"0","scy":"auto","net":"ws","type":"none","host":"VMESS.Example.","path":"/../vmess","tls":"tls","sni":"VMESS.Example.","alpn":"h2,http/1.1","fp":"chrome","allowInsecure":"0"}"#;
    format!("vmess://{}", STANDARD.encode(json))
}

fn full_matrix() -> String {
    [
        "vless://vless-secret@VLESS.Example.:443?type=ws&security=tls&sni=TLS.Example.&path=%2Fws%2F.%2Fnode&fp=chrome&alpn=h2&allowInsecure=0#private-name",
        &vmess(),
        "trojan://trojan-secret@trojan.example:443?type=grpc&security=tls&sni=trojan.example&serviceName=svc&alpn=h2",
        "ss://YWVzLTI1Ni1nY206c3MtZWNyZXB0ZWQ@ss.example:8388",
        "hy2://hy2-secret@hy2.example:443?sni=hy2.example&insecure=0&cc=bbr&hopInterval=10",
    ]
    .join("\n")
}

#[test]
fn subscription_remark_filter_is_bounded_and_stages_only_kept_entries() {
    let body = b"vless://fixture-a@a.invalid:443#HK-one\nvless://fixture-b@b.invalid:443#US-two\nvless://fixture-c@c.invalid:443#JP-three\nunsupported://fixture";
    let mut store = TestStore::new();
    let result = prepare_filtered_subscription(
        &empty_snapshot(),
        body,
        &mut store,
        "HK|US",
        SubscriptionFilterMode::Include,
    )
    .unwrap();
    assert_eq!(result.staged_count(), 2);
    assert_eq!(result.skipped_lines().len(), 2);
    assert!(
        result
            .skipped_lines()
            .iter()
            .any(|entry| entry.code == "filtered")
    );
    let mut store = TestStore::new();
    let result = prepare_filtered_subscription(
        &empty_snapshot(),
        body,
        &mut store,
        "HK|US",
        SubscriptionFilterMode::Exclude,
    )
    .unwrap();
    assert_eq!(result.staged_count(), 1);
    assert_eq!(store.staged.len(), 1);
    let mut store = TestStore::new();
    assert!(
        prepare_filtered_subscription(
            &empty_snapshot(),
            body,
            &mut store,
            "no-match",
            SubscriptionFilterMode::Include,
        )
        .is_err()
    );
    assert!(store.staged.is_empty());
    for invalid in ["HK||US", "(a+)+", &"a".repeat(257)] {
        assert!(
            prepare_filtered_subscription(
                &empty_snapshot(),
                body,
                &mut store,
                invalid,
                SubscriptionFilterMode::Exclude,
            )
            .is_err()
        );
    }
    assert!(store.staged.is_empty());
}

#[test]
fn imports_supported_link_shapes_across_protocol_matrix() {
    let mut store = TestStore::new();
    let prepared = prepare_import(
        &empty_snapshot(),
        full_matrix().as_bytes(),
        &mut store,
        BatchPolicy::Atomic,
    )
    .unwrap();
    let snapshot = prepared.change().snapshot().as_snapshot();
    assert_eq!(snapshot.nodes.len(), 5);
    assert_eq!(prepared.staged_count(), 5);
    assert_eq!(snapshot.nodes[0].endpoint.address(), "vless.example");
    assert_eq!(
        snapshot.nodes[0].link.path_or_service_name.as_deref(),
        Some("/ws/./node")
    );
    assert_eq!(snapshot.nodes[0].link.sni.as_deref(), Some("tls.example"));
    assert_eq!(snapshot.nodes[1].endpoint.address(), "vmess.example");
    assert_eq!(
        snapshot.nodes[1].link.path_or_service_name.as_deref(),
        Some("/../vmess")
    );
    assert_eq!(snapshot.nodes[1].link.sni.as_deref(), Some("vmess.example"));
    assert_eq!(store.staged.len(), 5);
}

#[test]
fn vless_reality_pqv_is_preserved_and_requires_reality() {
    let public_key = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0_u8; 32]);
    let link = format!(
        "vless://fixture-secret@fixture.invalid:443?security=reality&pbk={public_key}&pqv=fixture-verify"
    );
    let mut store = TestStore::new();
    let result = prepare_import(
        &empty_snapshot(),
        link.as_bytes(),
        &mut store,
        BatchPolicy::Atomic,
    )
    .unwrap();
    let SecurityOptions::Reality(reality) = &result.change().snapshot().as_snapshot().nodes[0]
        .link
        .security_options
    else {
        panic!("expected REALITY");
    };
    assert_eq!(reality.mldsa65_verify.as_deref(), Some("fixture-verify"));

    for suffix in ["&pqv=other", "&security=none", ""] {
        let invalid = match suffix {
            "" => "vless://fixture-secret@fixture.invalid:443?pqv=fixture-verify".to_owned(),
            _ => format!("{link}{suffix}"),
        };
        assert!(
            prepare_import(
                &empty_snapshot(),
                invalid.as_bytes(),
                &mut TestStore::new(),
                BatchPolicy::Atomic,
            )
            .is_err()
        );
    }
}

#[test]
fn vmess_version_accepts_numeric_or_string_encoding() {
    let vmess_json = r#"{"v":2,"ps":"fixture","add":"fixture.invalid","port":443,"id":"fixture-secret","aid":0,"net":"tcp"}"#;
    let link = format!("vmess://{}", STANDARD.encode(vmess_json));
    let result = prepare_import(
        &empty_snapshot(),
        link.as_bytes(),
        &mut TestStore::new(),
        BatchPolicy::Atomic,
    )
    .unwrap();
    assert_eq!(result.change().snapshot().as_snapshot().nodes.len(), 1);
}

#[test]
fn vmess_metadata_extensions_do_not_mask_label_conflicts() {
    let json = r#"{"v":"2","ps":"fixture","remarks":"fixture","group":"local-group","subid":"fixture-group","add":"fixture.invalid","port":443,"id":"fixture-secret"}"#;
    let link = format!("vmess://{}", STANDARD.encode(json));
    let result = prepare_import(
        &empty_snapshot(),
        link.as_bytes(),
        &mut TestStore::new(),
        BatchPolicy::Atomic,
    )
    .unwrap();
    assert_eq!(
        result.change().snapshot().as_snapshot().nodes[0]
            .display_name
            .as_str(),
        "fixture"
    );
    let conflict = json.replace(r#""remarks":"fixture""#, r#""remarks":"other""#);
    let conflict = format!("vmess://{}", STANDARD.encode(conflict));
    assert!(
        prepare_import(
            &empty_snapshot(),
            conflict.as_bytes(),
            &mut TestStore::new(),
            BatchPolicy::Atomic
        )
        .is_err()
    );
}

#[test]
fn vless_grpc_share_mode_preserves_multi_and_rejects_conflicts() {
    let link = "vless://fixture-secret@fixture.invalid:443?type=grpc&mode=multi";
    let result = prepare_import(
        &empty_snapshot(),
        link.as_bytes(),
        &mut TestStore::new(),
        BatchPolicy::Atomic,
    )
    .unwrap();
    assert!(matches!(
        result.change().snapshot().as_snapshot().nodes[0]
            .link
            .transport_options,
        TransportOptions::Grpc { multi_mode: true }
    ));
    for suffix in ["&multiMode=0", "&mode=gun"] {
        assert!(
            prepare_import(
                &empty_snapshot(),
                format!("{link}{suffix}").as_bytes(),
                &mut TestStore::new(),
                BatchPolicy::Atomic,
            )
            .is_err()
        );
    }
}

#[test]
fn names_do_not_change_deduplication_and_duplicate_staging_is_rolled_back() {
    let mut store = TestStore::new();
    let first = prepare_import(
        &empty_snapshot(),
        b"vless://secret@same.example:443?security=tls&sni=api.example#first",
        &mut store,
        BatchPolicy::Atomic,
    )
    .unwrap();
    let first_snapshot = first.change().snapshot().as_snapshot().clone();
    let second = prepare_import(
        &first_snapshot,
        b"vless://secret@same.example:443?security=tls&sni=API.Example.#completely-different-name",
        &mut store,
        BatchPolicy::Atomic,
    )
    .unwrap();
    assert_eq!(second.change().snapshot().as_snapshot().nodes.len(), 1);
    assert_eq!(second.staged_count(), 0);
    assert!(second.matched_nodes() == [first_snapshot.nodes[0].id]);
    assert_eq!(store.staged.len(), 1);
}

#[test]
fn same_fingerprint_with_different_semantics_is_rejected_without_leak() {
    let mut store = TestStore::new();
    let current = prepare_import(
        &empty_snapshot(),
        b"vless://secret@same.example:443?flow=none&security=tls",
        &mut store,
        BatchPolicy::Atomic,
    )
    .unwrap()
    .change()
    .snapshot()
    .as_snapshot()
    .clone();
    let before = store.staged.len();
    let error = prepare_import(
        &current,
        b"vless://secret@same.example:443?flow=xtls-rprx-vision&security=tls",
        &mut store,
        BatchPolicy::Atomic,
    )
    .err()
    .unwrap();
    assert!(matches!(
        error,
        ParseError::BatchRejected(ref errors)
            if errors[0].line == 1 && errors[0].code == "fingerprint_conflict"
    ));
    assert_eq!(store.staged.len(), before);
}

#[test]
fn atomic_batch_reports_safe_line_numbers_and_stages_nothing() {
    let mut store = TestStore::new();
    let secret_url = "trojan://raw-secret@valid.example:443\nnot-a-link\nvless://broken";
    let error = prepare_import(
        &empty_snapshot(),
        secret_url.as_bytes(),
        &mut store,
        BatchPolicy::Atomic,
    )
    .err()
    .unwrap();
    let debug = format!("{error:?}");
    assert!(!debug.contains("raw-secret"));
    assert!(!debug.contains("broken"));
    assert!(matches!(error, ParseError::BatchRejected(ref errors) if errors.len() == 2));
    assert!(store.staged.is_empty());
}

#[test]
fn valid_only_requires_explicit_selection_and_cancellation_cleans_staging() {
    let mut store = TestStore::new();
    let prepared = prepare_import(
        &empty_snapshot(),
        b"# subscription comment\nvless://secret@valid.example:443\n\nunsupported://secret@bad.example:443",
        &mut store,
        BatchPolicy::ValidOnly,
    )
    .unwrap();
    assert_eq!(prepared.change().snapshot().as_snapshot().nodes.len(), 1);
    assert_eq!(store.staged.len(), 1);
    assert_eq!(prepared.skipped_lines().len(), 1);
    assert_eq!(prepared.skipped_lines()[0].line, 4);
    cancel_import(prepared, &mut store).unwrap();
    assert!(store.staged.is_empty());
}

#[test]
fn whole_subscription_base64_is_decoded_before_batch_parsing() {
    let mut store = TestStore::new();
    let payload =
        STANDARD.encode(b"vless://secret@base64.example:443?security=tls&sni=base64.example\n");
    let prepared = prepare_import(
        &empty_snapshot(),
        payload.as_bytes(),
        &mut store,
        BatchPolicy::Atomic,
    )
    .unwrap();
    assert_eq!(prepared.change().snapshot().as_snapshot().nodes.len(), 1);
}

#[test]
fn duplicate_query_fields_are_rejected_before_staging() {
    let mut store = TestStore::new();
    let error = prepare_import(
        &empty_snapshot(),
        b"vless://secret@ambiguous.example:443?type=raw&type=ws",
        &mut store,
        BatchPolicy::Atomic,
    )
    .err()
    .unwrap();
    assert!(matches!(
        error,
        ParseError::BatchRejected(ref errors)
            if errors[0].code == "invalid_field"
    ));
    assert!(store.staged.is_empty());
}

#[test]
fn ipv6_url_literal_is_imported_without_brackets_in_ir() {
    let mut store = TestStore::new();
    let prepared = prepare_import(
        &empty_snapshot(),
        b"vless://B831381D-6324-4D53-AD4F-8CDA48B30811@[2001:db8::1]:443?security=tls&sni=a.example",
        &mut store,
        BatchPolicy::Atomic,
    )
    .unwrap();
    assert_eq!(
        prepared.change().snapshot().as_snapshot().nodes[0]
            .endpoint
            .address(),
        "2001:db8::1"
    );
}

#[test]
fn path_bytes_are_preserved_and_trailing_slash_changes_identity() {
    let mut store = TestStore::new();
    let prepared = prepare_import(
        &empty_snapshot(),
        concat!(
            "vless://u@a.example:443?type=ws&security=tls&path=%2Fws\n",
            "vless://u@a.example:443?type=ws&security=tls&path=%2Fws%2F"
        )
        .as_bytes(),
        &mut store,
        BatchPolicy::Atomic,
    )
    .unwrap();
    let nodes = &prepared.change().snapshot().as_snapshot().nodes;
    assert_eq!(nodes.len(), 2);
    assert_eq!(nodes[0].link.path_or_service_name.as_deref(), Some("/ws"));
    assert_eq!(nodes[1].link.path_or_service_name.as_deref(), Some("/ws/"));
}

#[test]
fn unrepresentable_host_headers_are_explicitly_rejected() {
    let mut store = TestStore::new();
    let error = prepare_import(
        &empty_snapshot(),
        b"vless://u@1.2.3.4:80?type=ws&security=none&host=cdn.example&path=%2Fws",
        &mut store,
        BatchPolicy::Atomic,
    )
    .err()
    .unwrap();
    assert!(matches!(
        error,
        ParseError::BatchRejected(ref errors)
            if errors[0].code == "unsupported_capability"
    ));
    assert!(store.staged.is_empty());
}

#[test]
fn vmess_tcp_http_header_is_explicitly_rejected() {
    let mut store = TestStore::new();
    let json = r#"{"v":"2","add":"a.example","port":"80","id":"u","aid":"0","net":"tcp","type":"http","host":"h.example","path":"/"}"#;
    let input = format!("vmess://{}", STANDARD.encode(json));
    let error = prepare_import(
        &empty_snapshot(),
        input.as_bytes(),
        &mut store,
        BatchPolicy::Atomic,
    )
    .err()
    .unwrap();
    assert!(matches!(
        error,
        ParseError::BatchRejected(ref errors)
            if errors[0].code == "unsupported_capability"
    ));
    assert!(store.staged.is_empty());
}

#[test]
fn websocket_ed_alias_maps_to_early_data() {
    let mut store = TestStore::new();
    let prepared = prepare_import(
        &empty_snapshot(),
        b"vless://u@a.example:443?type=ws&security=tls&path=%2Fws&ed=2048",
        &mut store,
        BatchPolicy::Atomic,
    )
    .unwrap();
    assert!(matches!(
        prepared.change().snapshot().as_snapshot().nodes[0]
            .link
            .transport_options,
        core_ir::TransportOptions::WebSocket {
            max_early_data: 2048,
            ..
        }
    ));
}

#[test]
fn uuid_case_is_canonicalized_before_credential_id() {
    let mut store = TestStore::new();
    let prepared = prepare_import(
        &empty_snapshot(),
        concat!(
            "vless://B831381D-6324-4D53-AD4F-8CDA48B30811@a.example:443?security=tls\n",
            "vless://b831381d-6324-4d53-ad4f-8cda48b30811@a.example:443?security=tls"
        )
        .as_bytes(),
        &mut store,
        BatchPolicy::Atomic,
    )
    .unwrap();
    assert_eq!(prepared.change().snapshot().as_snapshot().nodes.len(), 1);
}

#[test]
fn vmess_grpc_multi_maps_to_ir() {
    let mut store = TestStore::new();
    let json = r#"{"v":"2","add":"a.example","port":"443","id":"B831381D-6324-4D53-AD4F-8CDA48B30811","net":"grpc","type":"multi","path":"svc","tls":"tls"}"#;
    let input = format!("vmess://{}", STANDARD.encode(json));
    let prepared = prepare_import(
        &empty_snapshot(),
        input.as_bytes(),
        &mut store,
        BatchPolicy::Atomic,
    )
    .unwrap();
    assert!(matches!(
        prepared.change().snapshot().as_snapshot().nodes[0]
            .link
            .transport_options,
        core_ir::TransportOptions::Grpc { multi_mode: true }
    ));
}

#[test]
fn same_fingerprint_conflict_in_batch_has_line_and_code() {
    let mut store = TestStore::new();
    let error = prepare_import(
        &empty_snapshot(),
        concat!(
            "vless://u@a.example:443?flow=none&security=tls\n",
            "vless://u@a.example:443?flow=xtls-rprx-vision&security=tls"
        )
        .as_bytes(),
        &mut store,
        BatchPolicy::Atomic,
    )
    .err()
    .unwrap();
    assert!(matches!(
        error,
        ParseError::BatchRejected(ref errors)
            if errors.len() == 1
                && errors[0].line == 2
                && errors[0].code == "fingerprint_conflict"
    ));
    assert!(store.staged.is_empty());
}

#[test]
fn real_wireguard_share_fields_remain_explicitly_rejected() {
    let mut store = TestStore::new();
    let error = prepare_import(
        &empty_snapshot(),
        b"wireguard://cHJpdmF0ZS1rZXk%3D@wg.example:51820?publickey=cHViLWtleQ%3D%3D&address=10.0.0.2%2F32&mtu=1420#wg",
        &mut store,
        BatchPolicy::Atomic,
    )
    .err()
    .unwrap();
    assert!(matches!(
        error,
        ParseError::BatchRejected(ref errors)
            if errors[0].line == 1
                && errors[0].code == "unsupported_capability"
                && errors[0].hint == Some("Use the advanced configuration entry")
    ));
}

#[test]
fn wireguard_and_masque_links_are_rejected_before_staging() {
    let mut store = TestStore::new();
    let input = concat!(
        "# comment\n",
        "wireguard://example.invalid:51820\n",
        "wg://example.invalid:51820?peer=192.0.2.1\n",
        "masque://example.invalid:443\n",
        "masque://example.invalid:443?warp=1"
    );
    let error = prepare_import(
        &empty_snapshot(),
        input.as_bytes(),
        &mut store,
        BatchPolicy::Atomic,
    )
    .err()
    .unwrap();
    assert!(matches!(
        error,
        ParseError::BatchRejected(ref errors)
            if errors.iter().map(|error| error.line).collect::<Vec<_>>() == [2, 3, 4, 5]
                && errors.iter().all(|error| error.code == "unsupported_capability"
                    && error.hint == Some("Use the advanced configuration entry"))
    ));
    assert!(store.staged.is_empty());
}

#[test]
fn masque_basic_credentials_are_distinct_and_cancel_together() {
    let mut store = TestStore::new();
    let first = prepare_masque_credentials(&mut store, "ab", "c").unwrap();
    assert_eq!(
        masque_credential_id(&store, "ab", "c").unwrap().as_bytes(),
        first.credential_id().as_bytes()
    );
    let mut input = b"pcryoxy/masque-basic/v1".to_vec();
    input.extend_from_slice(&2_u32.to_be_bytes());
    input.extend_from_slice(b"ab");
    input.extend_from_slice(&1_u32.to_be_bytes());
    input.extend_from_slice(b"c");
    assert_eq!(
        first.credential_id().as_bytes(),
        &<[u8; 32]>::from(Sha256::digest(input))
    );
    assert!(first.user() != first.pass());
    let second = prepare_masque_credentials(&mut store, "a", "bc").unwrap();
    assert_ne!(
        first.credential_id().as_bytes(),
        second.credential_id().as_bytes()
    );
    cancel_masque_credentials(first, &mut store).unwrap();
    cancel_masque_credentials(second, &mut store).unwrap();
    assert!(store.staged.is_empty());
}

#[test]
fn masque_basic_staging_failure_rolls_back_first_secret() {
    for failed_write in [1, 2] {
        let mut store = TestStore::new();
        store.fail_put_at = Some(failed_write);
        assert!(matches!(
            prepare_masque_credentials(&mut store, "user", "pass"),
            Err(ParseError::Storage)
        ));
        assert!(store.staged.is_empty());
    }
    let mut store = TestStore::new();
    assert!(matches!(
        prepare_masque_credentials(&mut store, "invalid:user", "pass"),
        Err(ParseError::InvalidField("masque-user"))
    ));
    assert!(store.staged.is_empty());
}

#[test]
fn nested_groups_are_rejected_at_file_and_subscription_boundaries() {
    let mut file_store = TestStore::new();
    let nested = br#"{"groups":[{"id":1,"members":[{"group":2}]}]}"#;
    let file_error = prepare_import(
        &empty_snapshot(),
        nested,
        &mut file_store,
        BatchPolicy::Atomic,
    )
    .err()
    .unwrap();
    assert!(matches!(file_error, ParseError::BatchRejected(_)));

    let mut subscription_store = TestStore::new();
    let mut fetcher = FakeFetcher::success(nested.to_vec());
    let subscription_error =
        prepare_subscription(&empty_snapshot(), &mut fetcher, &mut subscription_store)
            .err()
            .unwrap();
    assert!(matches!(subscription_error, ParseError::BatchRejected(_)));
    assert!(file_store.staged.is_empty());
    assert!(subscription_store.staged.is_empty());
}

#[test]
fn delimiter_injection_and_transport_security_changes_do_not_collide() {
    let mut store = TestStore::new();
    let input = concat!(
        "vless://ab%3Acd@same.example:443?type=ws&security=tls&sni=same.example\n",
        "vless://ab%3Dcd@same.example:443?type=ws&security=tls&sni=same.example\n",
        "vless://ab%3Acd@same.example:443?type=raw&security=reality&sni=same.example",
        "&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=01"
    );
    let prepared = prepare_import(
        &empty_snapshot(),
        input.as_bytes(),
        &mut store,
        BatchPolicy::Atomic,
    )
    .unwrap();
    let snapshot = prepared.change().snapshot().as_snapshot();
    assert_eq!(snapshot.nodes.len(), 3);
    let fingerprints: Vec<_> = snapshot
        .nodes
        .iter()
        .map(|node| node.fingerprint.as_bytes())
        .collect();
    assert_ne!(fingerprints[0], fingerprints[1]);
    assert_ne!(fingerprints[0], fingerprints[2]);
}

#[test]
fn subscription_host_failure_preserves_snapshot_and_success_only_merges() {
    let mut store = TestStore::new();
    let existing = prepare_import(
        &empty_snapshot(),
        b"trojan://existing-secret@existing.example:443?security=tls",
        &mut store,
        BatchPolicy::Atomic,
    )
    .unwrap();
    let current = existing.change().snapshot().as_snapshot().clone();
    let body = b"vless://subscription-secret@subscription.example:443?security=tls&sni=sub.example";
    let mut success_fetcher = FakeFetcher::success(body.to_vec());
    let prepared = prepare_subscription(&current, &mut success_fetcher, &mut store).unwrap();
    assert_eq!(
        success_fetcher.limits,
        Some(SubscriptionFetchLimits::default())
    );
    assert_eq!(prepared.change().snapshot().as_snapshot().nodes.len(), 2);
    cancel_import(prepared, &mut store).unwrap();
    assert_eq!(store.staged.len(), 1);

    let mut failing_fetcher =
        FakeFetcher::failure("https://secret.example/subscription?token=must-not-leak");
    let error = prepare_subscription(&current, &mut failing_fetcher, &mut store)
        .err()
        .unwrap();
    assert_eq!(error, ParseError::SubscriptionFetch);
    assert!(!format!("{error:?}").contains("must-not-leak"));
    assert_eq!(current.nodes.len(), 1);
    assert_eq!(store.staged.len(), 1);
}

#[test]
fn subscription_fetch_oversize_and_bad_body_do_not_commit_staging() {
    let mut store = TestStore::new();
    let current = empty_snapshot();
    let mut oversize_fetcher =
        FakeFetcher::success(vec![b'x'; SubscriptionFetchLimits::default().max_bytes + 1]);
    let error = prepare_subscription(&current, &mut oversize_fetcher, &mut store)
        .err()
        .unwrap();
    assert_eq!(error, ParseError::InputTooLarge);
    assert!(store.staged.is_empty());

    let mut mixed_body_fetcher =
        FakeFetcher::success(b"vless://valid@valid.example:443\nunsupported://bad".to_vec());
    let prepared = prepare_subscription(&current, &mut mixed_body_fetcher, &mut store).unwrap();
    assert_eq!(prepared.staged_count(), 1);
    assert_eq!(prepared.skipped_lines().len(), 1);
    cancel_import(prepared, &mut store).unwrap();

    let mut invalid_body_fetcher = FakeFetcher::success(b"unsupported://bad".to_vec());
    let error = prepare_subscription(&current, &mut invalid_body_fetcher, &mut store)
        .err()
        .unwrap();
    assert!(matches!(error, ParseError::BatchRejected(_)));
    assert!(store.staged.is_empty());

    let mut invalid_limits_fetcher =
        FakeFetcher::success(b"vless://valid@valid.example:443".to_vec());
    let error = prepare_subscription_with_limits(
        &current,
        &mut invalid_limits_fetcher,
        &mut store,
        SubscriptionFetchLimits {
            max_bytes: 0,
            ..SubscriptionFetchLimits::default()
        },
    )
    .err()
    .unwrap();
    assert_eq!(error, ParseError::SubscriptionFetchLimits);
    assert!(invalid_limits_fetcher.limits.is_none());
    assert!(store.staged.is_empty());
}

#[test]
fn v2rayn_vless_reality_vision_tcp_link_imports_with_fp_headertype_and_remark() {
    let mut store = TestStore::new();
    let link = concat!(
        "vless://00000000-0000-4000-8000-000000000000@198.51.100.10:443",
        "?encryption=none&flow=xtls-rprx-vision&security=reality&sni=example.com",
        "&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "&sid=0102030405060708&type=tcp&headerType=none#Synthetic-Node\n"
    );
    let prepared = prepare_import(
        &empty_snapshot(),
        link.as_bytes(),
        &mut store,
        BatchPolicy::Atomic,
    )
    .unwrap();
    let node = &prepared.change().snapshot().as_snapshot().nodes[0];
    assert_eq!(node.display_name.as_str(), "Synthetic-Node");
    assert_eq!(node.endpoint.address(), "198.51.100.10");
    assert!(matches!(
        &node.options,
        core_ir::ProtocolOptions::Vless(vless) if vless.flow == core_ir::VlessFlow::XtlsRprxVision
    ));
    assert!(matches!(
        &node.link.security_options,
        core_ir::SecurityOptions::Reality(reality)
            if reality.fingerprint.as_deref() == Some("chrome")
    ));

    let rejected = prepare_import(
        &empty_snapshot(),
        b"vless://00000000-0000-4000-8000-000000000000@198.51.100.10:80?type=tcp&headerType=http",
        &mut store,
        BatchPolicy::Atomic,
    )
    .err()
    .unwrap();
    assert!(matches!(
        rejected,
        ParseError::BatchRejected(ref errors)
            if errors[0].code == "unsupported_capability"
    ));
}
