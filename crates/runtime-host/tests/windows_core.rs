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
    let labels = plugin_xray::config::load_geo_labels(core.parent().unwrap()).unwrap();
    assert!(
        labels.contains("geoip:cn")
            && labels.contains("geoip:private")
            && labels.contains("geosite:cn")
            && labels.contains("geosite:geolocation-!cn")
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
    let mut second_import = request(
        Command::ImportSubmit,
        serde_json::json!({
            "input": {
                "kind": "share_links",
                "text": "vless://another-fixture-secret@another.invalid:443?security=tls&sni=another.invalid#fixture"
            }
        }),
        "2",
    );
    second_import["requestId"] = serde_json::json!("00000000-0000-4000-8000-000000000099");
    assert_ok(&runtime.block_on(host.dispatch(Command::ImportSubmit, second_import)));
    assert_eq!(host.snapshot().as_snapshot().nodes.len(), 2);
    let node_id = host.snapshot().as_snapshot().nodes[0].id.0.to_string();
    let edit = request(
        Command::NodeUpdate,
        serde_json::json!({
            "id": node_id,
            "label": "edited fixture",
            "address": "edited.invalid",
            "port": 8443
        }),
        "3",
    );
    assert_ok(&runtime.block_on(host.dispatch(Command::NodeUpdate, edit)));
    let node_id = host.snapshot().as_snapshot().nodes[0].id.0.to_string();
    let mut rules = request(
        Command::RulesReplace,
        serde_json::json!({"rules": [{
            "id": "1", "enabled": true, "domains": [], "ips": [], "ports": [],
            "networks": ["tcp"], "sniff": [],
            "action": {"kind": "node", "nodeId": node_id}
        }]}),
        "4",
    );
    rules["requestId"] = serde_json::json!("00000000-0000-4000-8000-000000000096");
    assert_ok(&runtime.block_on(host.dispatch(Command::RulesReplace, rules)));
    let mut settings = request(Command::CoreSettingsGet, serde_json::json!({}), "5");
    settings["expectedRevision"] = serde_json::Value::Null;
    let mut settings =
        assert_ok(&runtime.block_on(host.dispatch(Command::CoreSettingsGet, settings))).clone();
    let replacement_port = loop {
        let port = free_port();
        if port != socks_port && port != probe_port && port != 10808 {
            break port;
        }
    };
    settings["primaryPort"] = serde_json::json!(replacement_port);
    settings["defaultFingerprint"] = serde_json::json!("firefox");
    settings["defaultUserAgent"] = serde_json::json!("fixture-agent");
    settings["muxEnabled"] = serde_json::json!(true);
    settings["domainStrategy"] = serde_json::json!("IPOnDemand");
    settings["dns"]["remoteServers"] = serde_json::json!(["https://dns.example.invalid/dns-query"]);
    let update = request(
        Command::CoreSettingsSet,
        serde_json::json!({"settings": settings}),
        "5",
    );
    assert_ok(&runtime.block_on(host.dispatch(Command::CoreSettingsSet, update)));
    assert!(std::net::TcpStream::connect((Ipv4Addr::LOCALHOST, replacement_port)).is_ok());
    assert!(TcpListener::bind((Ipv4Addr::LOCALHOST, socks_port)).is_ok());
    assert_eq!(host.snapshot().as_snapshot().revision.get(), 6);
    let mut list = request(Command::RoutingRulesetsGet, serde_json::json!({}), "6");
    list["requestId"] = serde_json::json!("00000000-0000-4000-8000-000000000095");
    list["expectedRevision"] = serde_json::Value::Null;
    let mut sets =
        assert_ok(&runtime.block_on(host.dispatch(Command::RoutingRulesetsGet, list))).clone();
    sets["activeRulesetId"] = serde_json::json!("whitelist");
    let mut select = request(Command::RoutingRulesetsSet, sets, "6");
    select["requestId"] = serde_json::json!("00000000-0000-4000-8000-000000000094");
    assert_ok(&runtime.block_on(host.dispatch(Command::RoutingRulesetsSet, select)));
    assert_eq!(host.snapshot().as_snapshot().revision.get(), 7);
    let before_dns_switch = host.stamp().instance_id.unwrap();
    let second_node = host.snapshot().as_snapshot().nodes[1].id.0.to_string();
    let mut target = request(
        Command::ActiveProxyTargetSet,
        serde_json::json!({"target": {"kind": "node", "nodeId": second_node}}),
        "7",
    );
    target["requestId"] = serde_json::json!("00000000-0000-4000-8000-000000000093");
    assert_ok(&runtime.block_on(host.dispatch(Command::ActiveProxyTargetSet, target)));
    assert_eq!(
        host.stamp().instance_id.as_deref(),
        Some(before_dns_switch.as_str())
    );
    assert_eq!(host.snapshot().as_snapshot().revision.get(), 8);
    assert!(runtime.block_on(host.stop_public()).is_ok());
    drop(host);

    let mut reopened = open();
    assert_eq!(reopened.snapshot().as_snapshot().nodes.len(), 2);
    assert_eq!(
        reopened.snapshot().as_snapshot().nodes[0]
            .endpoint
            .address(),
        "edited.invalid"
    );
    let start = request(
        Command::RuntimeSet,
        serde_json::json!({"action": "start", "mode": "local_proxy"}),
        "8",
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
