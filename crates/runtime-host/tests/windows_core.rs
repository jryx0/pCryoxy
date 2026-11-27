#![cfg(windows)]

use std::net::{Ipv4Addr, TcpListener};
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use plugin_sdk::public_dto::Command;
use runtime_host::{
    ConfirmationBackend, ConfirmationPrompt, HostConfig, HostPaths, ProxySettings,
    SystemProxyBackend, open_windows,
};
use tokio::runtime::Builder;

struct IsolatedProxy(Mutex<ProxySettings>);

impl SystemProxyBackend for IsolatedProxy {
    fn read(&self) -> Result<ProxySettings, runtime_host::SystemProxyError> {
        self.0
            .lock()
            .map(|value| value.clone())
            .map_err(|_| runtime_host::SystemProxyError::Integrity)
    }

    fn write(&self, value: &ProxySettings) -> Result<(), runtime_host::SystemProxyError> {
        *self
            .0
            .lock()
            .map_err(|_| runtime_host::SystemProxyError::Integrity)? = value.clone();
        Ok(())
    }
}

struct AcceptConfirmation;

impl ConfirmationBackend for AcceptConfirmation {
    fn confirm(&self, _: ConfirmationPrompt) -> bool {
        true
    }
}

fn free_port() -> u16 {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn request(command: Command, payload: serde_json::Value, revision: &str) -> serde_json::Value {
    serde_json::json!({
        "apiVersion": 1,
        "requestId": format!("00000000-0000-4000-8000-{:012}", command.name().len()),
        "expectedRevision": revision,
        "payload": payload
    })
}

fn assert_ok(value: &serde_json::Value) -> &serde_json::Value {
    assert!(value["ok"].as_bool().is_some_and(|ok| ok), "{value}");
    &value["value"]
}

#[test]
#[ignore = "requires the pinned PC07_XRAY_BIN on the local Windows host"]
fn host_persists_an_import_and_restarts_the_pinned_core() {
    let core = PathBuf::from(
        std::env::var("PC07_XRAY_BIN").expect("PC07_XRAY_BIN must name the pinned core"),
    );
    let root = std::env::temp_dir().join(format!(
        "pc14a-real-host-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let socks_port = free_port();
    let probe_port = free_port();
    let runtime = Builder::new_current_thread()
        .enable_time()
        .enable_io()
        .build()
        .unwrap();
    let open = || {
        let mut config = HostConfig::windows(
            HostPaths::new(root.clone()),
            core.clone(),
            "http://127.0.0.1:9/generate_204",
        );
        config.socks_port = socks_port;
        config.probe_port = probe_port;
        config.proxy_enabled = false;
        open_windows(
            config,
            std::sync::Arc::new(IsolatedProxy(Mutex::new(ProxySettings::default()))),
            std::sync::Arc::new(AcceptConfirmation),
        )
        .unwrap()
    };

    let mut host = open();
    let import = request(
        Command::ImportSubmit,
        serde_json::json!({
            "input": {
                "kind": "share_links",
                "text": "vless://secret@valid.example:443?security=tls&sni=valid.example#fixture"
            }
        }),
        "1",
    );
    assert_ok(&runtime.block_on(host.dispatch(Command::ImportSubmit, import)));
    assert_eq!(host.snapshot().as_snapshot().nodes.len(), 1);

    let start = request(
        Command::RuntimeSet,
        serde_json::json!({"action": "start", "mode": "local_proxy"}),
        "2",
    );
    assert_ok(&runtime.block_on(host.dispatch(Command::RuntimeSet, start)));
    let first = host.stamp().instance_id.expect("running core instance");
    assert!(runtime.block_on(host.stop_public()).is_ok());
    drop(host);

    let mut reopened = open();
    assert_eq!(reopened.snapshot().as_snapshot().nodes.len(), 1);
    let start = request(
        Command::RuntimeSet,
        serde_json::json!({"action": "start", "mode": "local_proxy"}),
        "2",
    );
    assert_ok(&runtime.block_on(reopened.dispatch(Command::RuntimeSet, start)));
    let second = reopened
        .stamp()
        .instance_id
        .expect("restarted core instance");
    assert_ne!(first, second);
    assert!(runtime.block_on(reopened.stop_public()).is_ok());
    drop(reopened);

    std::fs::remove_dir_all(root).unwrap();
}
