use std::collections::HashMap;
use std::num::NonZeroU64;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use core_ir::{CredentialId, SecretRef, Snapshot};
use plugin_sdk::SecretStore;
use protocol_parser::{
    BatchPolicy, ParseError, StagingSecretStore, SubscriptionRefresh, cancel_import, prepare_import,
};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;

struct TestStore {
    next_id: u64,
    staged: HashMap<u64, Vec<u8>>,
}

impl TestStore {
    fn new() -> Self {
        Self {
            next_id: 1,
            staged: HashMap::new(),
        }
    }
}

impl SecretStore for TestStore {
    type Error = ();

    fn put(&mut self, value: &[u8]) -> Result<SecretRef, Self::Error> {
        let id = self.next_id;
        self.next_id += 1;
        self.staged.insert(id, value.to_vec());
        Ok(SecretRef(id))
    }

    fn with_secret<T>(&self, id: SecretRef, f: impl FnOnce(&[u8]) -> T) -> Result<T, Self::Error> {
        self.staged.get(&id.0).map(|value| f(value)).ok_or(())
    }
}

impl StagingSecretStore for TestStore {
    fn credential_id(&self, value: &[u8]) -> Result<CredentialId, Self::Error> {
        Ok(CredentialId::from_bytes(Sha256::digest(value).into()))
    }

    fn delete_staged(&mut self, id: SecretRef) -> Result<(), Self::Error> {
        self.staged.remove(&id.0).map(|_| ()).ok_or(())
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
        "wireguard://wg-private@wg.example:51820?peer=10.0.0.1&reserved=010203",
        "masque://masque-token@masque.example:443?sni=masque.example&cc=cubic",
    ]
    .join("\n")
}

#[test]
fn imports_real_link_shapes_across_protocol_matrix() {
    let mut store = TestStore::new();
    let prepared = prepare_import(
        &empty_snapshot(),
        full_matrix().as_bytes(),
        &mut store,
        BatchPolicy::Atomic,
    )
    .unwrap();
    let snapshot = prepared.change().snapshot().as_snapshot();
    assert_eq!(snapshot.nodes.len(), 7);
    assert_eq!(prepared.staged_count(), 7);
    assert_eq!(snapshot.nodes[0].endpoint.address(), "vless.example");
    assert_eq!(
        snapshot.nodes[0].link.path_or_service_name.as_deref(),
        Some("/ws/node")
    );
    assert_eq!(snapshot.nodes[0].link.sni.as_deref(), Some("tls.example"));
    assert_eq!(snapshot.nodes[1].endpoint.address(), "vmess.example");
    assert_eq!(
        snapshot.nodes[1].link.path_or_service_name.as_deref(),
        Some("/vmess")
    );
    assert_eq!(snapshot.nodes[1].link.sni.as_deref(), Some("vmess.example"));
    assert_eq!(store.staged.len(), 7);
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
    assert_eq!(error, ParseError::Validation);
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

#[tokio::test]
async fn subscription_refresh_is_atomic_on_http_success_and_failure() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let body = "vless://subscription-secret@subscription.example:443?security=tls&sni=sub.example";
    let server = tokio::spawn(async move {
        for status in ["200 OK", "503 Service Unavailable"] {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut buffer = [0u8; 1024];
            loop {
                let read = tokio::io::AsyncReadExt::read(&mut stream, &mut buffer)
                    .await
                    .unwrap();
                if read == 0 {
                    break;
                }
                request.extend_from_slice(&buffer[..read]);
                if request.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            let response_body = if status == "200 OK" {
                body
            } else {
                "unavailable"
            };
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                response_body.len(),
                response_body
            );
            tokio::io::AsyncWriteExt::write_all(&mut stream, response.as_bytes())
                .await
                .unwrap();
        }
    });
    let mut store = TestStore::new();
    let existing = prepare_import(
        &empty_snapshot(),
        b"trojan://existing-secret@existing.example:443?security=tls",
        &mut store,
        BatchPolicy::Atomic,
    )
    .unwrap();
    let current = existing.change().snapshot().as_snapshot().clone();
    let refresh = SubscriptionRefresh::new(Duration::from_secs(2)).unwrap();
    let url = format!(
        "http://127.0.0.1:{}/subscription?token=must-not-leak",
        address.port()
    );
    let prepared = refresh.refresh(&current, &url, &mut store).await.unwrap();
    assert_eq!(prepared.change().snapshot().as_snapshot().nodes.len(), 2);
    cancel_import(prepared, &mut store).unwrap();
    assert_eq!(store.staged.len(), 1);

    let error = refresh
        .refresh(&current, &url, &mut store)
        .await
        .err()
        .unwrap();
    assert_eq!(error, ParseError::HttpStatus(503));
    assert!(!format!("{error:?}").contains("must-not-leak"));
    assert_eq!(current.nodes.len(), 1);
    assert_eq!(store.staged.len(), 1);
    server.await.unwrap();
}
