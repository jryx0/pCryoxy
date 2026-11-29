use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::{self, Read};
use std::net::IpAddr;
use std::path::Path;

use core_ir::{
    Action, CongestionControl, FinalMaskOption, FragmentPackets, GroupId, IpMatch,
    MasqueAuthentication, Node, NodeId, NoisePacket, NoiseSegment, Protocol, ProtocolOptions,
    ProxyGroup, SecretRef, SecurityOptions, Snapshot, SniffProtocol, SudokuAscii, Transport,
    TransportOptions, ValidatedSnapshot, VlessEncryption, VlessFlow, VmessCipher,
};
use plugin_sdk::SecretStore;
use prost::Message;
use serde_json::{Value, json};
use std::net::{Ipv4Addr, Ipv6Addr};
use zeroize::Zeroizing;

/// Xray 676eaf6, proxy/masque/client.go:77-79; recheck on core upgrades.
pub const MASQUE_DEFAULT_REMOTE_DNS: [IpAddr; 4] = [
    IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
    IpAddr::V4(Ipv4Addr::new(1, 0, 0, 1)),
    IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
    IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1001)),
];

/// Whether any server-assigned address has the same IP family as a DNS server.
pub fn masque_dns_family_matches(assigned: &[IpAddr], dns: &[IpAddr]) -> bool {
    assigned.iter().any(|address| {
        dns.iter()
            .any(|server| address.is_ipv4() == server.is_ipv4())
    })
}

fn dns_ip_is_unsafe(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() || ip.is_link_local()
        }
        IpAddr::V6(ip) => {
            ip.is_unspecified()
                || ip.is_loopback()
                || ip.is_multicast()
                || (ip.segments()[0] & 0xffc0 == 0xfe80)
                || ip
                    .to_ipv4_mapped()
                    .is_some_and(|mapped| dns_ip_is_unsafe(IpAddr::V4(mapped)))
        }
    }
}

fn remote_dns_bootstrap_host(address: &str) -> Option<Option<String>> {
    if address.contains('#') {
        return None;
    }
    if let Ok(ip) = address.parse::<IpAddr>() {
        return (!dns_ip_is_unsafe(ip)).then_some(None);
    }
    let uri: http::Uri = address.parse().ok()?;
    let scheme = uri.scheme_str()?;
    if !matches!(scheme, "https" | "tls") || uri.query().is_some() {
        return None;
    }
    let authority = uri.authority()?;
    if authority.as_str().contains('@') || (scheme == "tls" && !matches!(uri.path(), "" | "/")) {
        return None;
    }
    let host = authority.host();
    let port = authority.as_str().strip_prefix(host)?;
    if !port.is_empty()
        && port
            .strip_prefix(':')
            .and_then(|value| value.parse::<u16>().ok())
            .is_none_or(|value| value == 0)
    {
        return None;
    }
    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = host.parse::<IpAddr>() {
        return (!dns_ip_is_unsafe(ip)).then_some(None);
    }
    let endpoint = core_ir::Endpoint::new(host, 1).ok()?;
    let normalized = endpoint.address();
    if normalized == "localhost" || normalized.ends_with(".localhost") {
        return None;
    }
    Some(Some(normalized.to_owned()))
}

/// Validates the restricted DNS model without accepting raw Xray JSON.
pub fn validate_dns_settings(settings: &plugin_sdk::public_dto::DnsSettingsDto) -> bool {
    if settings.direct_servers.is_empty()
        || settings.direct_servers.len() > 8
        || settings.remote_servers.len() > 8
    {
        return false;
    }
    let direct_ok = settings.direct_servers.iter().all(|server| {
        (server.address == "localhost"
            || server
                .address
                .parse::<IpAddr>()
                .is_ok_and(|ip| !dns_ip_is_unsafe(ip)))
            && server.domains.len() <= 256
            && server.domains.iter().all(|domain| {
                core_ir::Endpoint::new(domain, 1)
                    .is_ok_and(|endpoint| endpoint.address().parse::<IpAddr>().is_err())
            })
    });
    direct_ok
        && settings
            .remote_servers
            .iter()
            .all(|address| address.len() <= 2048 && remote_dns_bootstrap_host(address).is_some())
}

#[derive(Message)]
struct GeoList {
    #[prost(message, repeated, tag = "1")]
    entries: Vec<GeoEntry>,
}

#[derive(Message)]
struct GeoEntry {
    #[prost(string, tag = "1")]
    code: String,
}

/// Reads GeoIP and GeoSite category names, qualified by their asset type.
pub fn load_geo_labels(asset_dir: &Path) -> io::Result<BTreeSet<String>> {
    const LIMIT: u64 = 64 * 1024 * 1024;
    let mut labels = BTreeSet::new();
    for (name, kind) in [("geoip.dat", "geoip"), ("geosite.dat", "geosite")] {
        let file = match std::fs::File::open(asset_dir.join(name)) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        let mut bytes = Vec::new();
        file.take(LIMIT + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > LIMIT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "geo asset too large",
            ));
        }
        let list = GeoList::decode(bytes.as_slice())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid geo asset"))?;
        if list.entries.len() > 100_000 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "too many geo labels",
            ));
        }
        for entry in list.entries {
            if entry.code.is_empty() || entry.code.len() > 128 || !entry.code.is_ascii() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid geo label",
                ));
            }
            labels.insert(format!("{kind}:{}", entry.code.to_ascii_lowercase()));
        }
    }
    Ok(labels)
}

/// Ordered system outbounds for inclusion in a startup configuration.
pub fn system_outbounds() -> [Value; 2] {
    [
        json!({
            "tag": "sys/reject",
            "protocol": "blackhole",
            "settings": { "response": { "type": "none" } }
        }),
        json!({
            "tag": "sys/direct",
            "protocol": "freedom",
            "settings": { "domainStrategy": "AsIs" }
        }),
    ]
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum RuntimePlatform {
    Windows,
    Linux,
    Android,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum InboundProtocol {
    Socks,
    Http,
    Tun,
}

#[derive(Clone)]
pub struct InboundSpec {
    pub tag: String,
    pub listen: IpAddr,
    pub port: Option<u16>,
    pub protocol: InboundProtocol,
    pub sniffing: bool,
    pub probe_only: bool,
    pub probe_credentials: Option<(SecretRef, SecretRef)>,
    pub auth_credentials: Option<(SecretRef, SecretRef)>,
}

#[derive(Clone)]
pub struct ProbeSpec {
    pub inbound_tag: String,
    pub node_id: NodeId,
}

#[derive(Clone)]
pub struct BuildContext {
    pub platform: RuntimePlatform,
    pub allow_lan: bool,
    pub inbound_options: InboundOptions,
    pub outbound_defaults: OutboundDefaults,
    pub inbounds: Vec<InboundSpec>,
    pub probe: Option<ProbeSpec>,
    /// Asset-qualified lower-case labels, e.g. `geoip:cn` or `geosite:cn`.
    pub geo_labels: BTreeSet<String>,
    pub scheduling: SchedulingInput,
}

#[derive(Clone, Default)]
pub struct OutboundDefaults {
    pub fingerprint: Option<String>,
    pub user_agent: Option<String>,
    pub mux_enabled: bool,
    pub mux_concurrency: u16,
    pub mux_xudp_concurrency: u16,
    pub domain_strategy: plugin_sdk::public_dto::DomainStrategy,
    pub dns: plugin_sdk::public_dto::DnsSettingsDto,
    pub dns_target: Option<Action>,
}

#[derive(Clone)]
pub struct InboundOptions {
    pub enable_udp: bool,
    pub sniff_dest_override: Vec<core_ir::SniffProtocol>,
    pub sniff_route_only: bool,
}

impl Default for InboundOptions {
    fn default() -> Self {
        Self {
            enable_udp: true,
            sniff_dest_override: vec![core_ir::SniffProtocol::Http, core_ir::SniffProtocol::Tls],
            sniff_route_only: false,
        }
    }
}

#[derive(Clone, Default)]
pub struct SchedulingInput {
    pub rr_active: BTreeMap<GroupId, Vec<NodeId>>,
    pub failover_winner: BTreeMap<GroupId, NodeId>,
}

#[derive(Clone, PartialEq, Eq)]
pub enum BuildError {
    InvalidInbound(&'static str),
    InvalidProbe(&'static str),
    MissingNode(NodeId),
    MissingGeoLabel(String),
    MissingSchedulingState(GroupId),
    MissingGroup(GroupId),
    EmptyGroup(GroupId),
    NestedGroup(GroupId, GroupId),
    InvalidSchedulingMember(GroupId, NodeId),
    InvalidSchedulingGroup(GroupId),
    InvalidSelector(String),
    DuplicateBalancerTag(String),
    DuplicateOutboundTag(String),
    InvalidRoutingTarget(String),
    SecretUnavailable,
    InvalidSecretEncoding,
    UnsupportedConfiguration(NodeId, &'static str),
}

impl BuildError {
    fn node(node: &Node, reason: &'static str) -> Self {
        Self::UnsupportedConfiguration(node.id, reason)
    }
}

impl fmt::Display for BuildError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInbound(field) => write!(formatter, "invalid inbound field: {field}"),
            Self::InvalidProbe(field) => write!(formatter, "invalid probe field: {field}"),
            Self::MissingNode(id) => write!(formatter, "missing node {}", id.0),
            Self::MissingGeoLabel(label) => write!(formatter, "missing Geo label: {label}"),
            Self::MissingSchedulingState(id) => {
                write!(formatter, "group {}: missing scheduling state", id.0)
            }
            Self::MissingGroup(id) => write!(formatter, "missing group {}", id.0),
            Self::EmptyGroup(id) => write!(formatter, "group {}: empty members", id.0),
            Self::NestedGroup(id, nested) => {
                write!(
                    formatter,
                    "group {}: nested group {} is unsupported",
                    id.0, nested.0
                )
            }
            Self::InvalidSchedulingMember(group, node) => {
                write!(
                    formatter,
                    "group {}: invalid scheduling node {}",
                    group.0, node.0
                )
            }
            Self::InvalidSchedulingGroup(id) => {
                write!(formatter, "group {}: invalid scheduling input", id.0)
            }
            Self::InvalidSelector(selector) => write!(formatter, "invalid selector: {selector}"),
            Self::DuplicateBalancerTag(tag) => write!(formatter, "duplicate balancer tag: {tag}"),
            Self::DuplicateOutboundTag(tag) => write!(formatter, "duplicate outbound tag: {tag}"),
            Self::InvalidRoutingTarget(tag) => write!(formatter, "invalid routing target: {tag}"),
            Self::SecretUnavailable => formatter.write_str("required secret is unavailable"),
            Self::InvalidSecretEncoding => {
                formatter.write_str("required secret is not valid UTF-8")
            }
            Self::UnsupportedConfiguration(id, field) => {
                write!(formatter, "node {}: unsupported field {field}", id.0)
            }
        }
    }
}

impl fmt::Debug for BuildError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, formatter)
    }
}

impl std::error::Error for BuildError {}

pub fn build_startup_config<S: SecretStore>(
    snapshot: &ValidatedSnapshot,
    context: &BuildContext,
    secrets: &S,
) -> Result<Value, BuildError> {
    let snapshot = snapshot.as_snapshot();
    let probe_inbounds = context
        .inbounds
        .iter()
        .filter(|inbound| inbound.probe_only)
        .collect::<Vec<_>>();
    match (&context.probe, probe_inbounds.as_slice()) {
        (None, []) | (None, [_]) => {}
        (Some(probe), [inbound]) if probe.inbound_tag == inbound.tag => {}
        (None, _) => return Err(BuildError::InvalidProbe("multiple-probe-inbounds")),
        (Some(_), _) => return Err(BuildError::InvalidProbe("probe-inbound-mismatch")),
    }
    let inbounds = build_inbounds(
        &context.inbounds,
        context.platform,
        context.allow_lan,
        &context.inbound_options,
        secrets,
    )?;
    let mut outbounds = system_outbounds().to_vec();

    let mut balancers =
        build_group_outbounds(snapshot, &context.scheduling, secrets, &mut outbounds)?;
    build_single_node_outbounds(snapshot, secrets, &mut outbounds, &mut balancers)?;
    if let Some(probe) = &context.probe {
        let node = snapshot
            .nodes
            .iter()
            .find(|node| node.id == probe.node_id)
            .ok_or(BuildError::MissingNode(probe.node_id))?;
        let mut outbound = build_node_outbound(node, secrets)?;
        outbound["tag"] = Value::String(probe_outbound_tag(node.id, snapshot.revision.get()));
        outbounds.push(outbound);
    }
    for outbound in &mut outbounds {
        apply_outbound_defaults(outbound, &context.outbound_defaults);
    }
    let mut rules = build_routing(snapshot, context)?;
    let dns = build_dns(snapshot, &context.outbound_defaults, &mut rules)?;
    if let Some(probe) = &context.probe {
        let inbound = probe_inbounds
            .first()
            .ok_or(BuildError::InvalidProbe("probe-inbound-mismatch"))?;
        let (username, _) = inbound
            .probe_credentials
            .ok_or(BuildError::InvalidProbe("probe-socks-credentials"))?;
        let username = Zeroizing::new(read_secret_text(secrets, username)?);
        rules.insert(
            0,
            json!({
                "type": "field",
                "inboundTag": [probe.inbound_tag],
                "user": [probe_username(&username, 0)],
                "outboundTag": probe_outbound_tag(probe.node_id, snapshot.revision.get())
            }),
        );
    }
    validate_generated_routing(&outbounds, &balancers, &rules)?;
    Ok(json!({
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": {
            "domainStrategy": match context.outbound_defaults.domain_strategy {
                plugin_sdk::public_dto::DomainStrategy::AsIs => "AsIs",
                plugin_sdk::public_dto::DomainStrategy::IPIfNonMatch => "IPIfNonMatch",
                plugin_sdk::public_dto::DomainStrategy::IPOnDemand => "IPOnDemand",
            },
            "rules": rules,
            "balancers": balancers
        },
        "dns": dns
    }))
}

fn build_dns(
    snapshot: &Snapshot,
    defaults: &OutboundDefaults,
    rules: &mut Vec<Value>,
) -> Result<Value, BuildError> {
    use plugin_sdk::public_dto::{DnsQueryStrategy, DnsSettingsDto};

    let settings = &defaults.dns;
    if !validate_dns_settings(settings) {
        return Err(BuildError::InvalidRoutingTarget("dns settings".to_owned()));
    }
    if settings == &DnsSettingsDto::default() {
        return Ok(json!({ "servers": ["localhost"] }));
    }
    let has_remote = !settings.remote_servers.is_empty();
    let mut bootstrap = BTreeSet::new();
    if has_remote {
        for address in &settings.remote_servers {
            if let Some(Some(host)) = remote_dns_bootstrap_host(address) {
                bootstrap.insert(format!("full:{host}"));
            }
        }
    }
    let mut servers = Vec::new();
    for server in &settings.direct_servers {
        let mut domains = bootstrap.clone();
        for domain in &server.domains {
            let endpoint = core_ir::Endpoint::new(domain, 1)
                .map_err(|_| BuildError::InvalidRoutingTarget("dns domain".to_owned()))?;
            domains.insert(format!("domain:{}", endpoint.address()));
        }
        let mut entry = json!({
            "address": server.address,
            "tag": "sys/dns-direct",
            "skipFallback": has_remote
        });
        if !domains.is_empty() {
            entry["domains"] = json!(domains);
        }
        servers.push(entry);
    }
    for address in &settings.remote_servers {
        servers.push(json!({ "address": address, "tag": "sys/dns-remote" }));
    }
    if settings
        .direct_servers
        .iter()
        .any(|server| server.address != "localhost")
    {
        rules.insert(
            0,
            json!({
                "type": "field", "inboundTag": ["sys/dns-direct"], "outboundTag": "sys/direct"
            }),
        );
    }
    if has_remote {
        let mut route = json!({ "type": "field", "inboundTag": ["sys/dns-remote"] });
        match defaults.dns_target.unwrap_or(Action::Reject) {
            Action::Reject => route["outboundTag"] = json!("sys/reject"),
            Action::Node(node) => {
                if !snapshot.nodes.iter().any(|entry| entry.id == node) {
                    return Err(BuildError::MissingNode(node));
                }
                route["balancerTag"] = json!(single_node_balancer_tag(node));
            }
            Action::Group(group) => {
                if !snapshot.groups.iter().any(|entry| entry.id == group) {
                    return Err(BuildError::MissingGroup(group));
                }
                route["balancerTag"] = json!(group_tag(group));
            }
            Action::Direct => {
                return Err(BuildError::InvalidRoutingTarget("dns target".to_owned()));
            }
        }
        rules.insert(0, route);
    }
    Ok(json!({
        "servers": servers,
        "queryStrategy": match settings.query_strategy {
            DnsQueryStrategy::UseIP => "UseIP",
            DnsQueryStrategy::UseIPv4 => "UseIPv4",
            DnsQueryStrategy::UseIPv6 => "UseIPv6",
        },
        "disableCache": settings.disable_cache,
        "disableFallbackIfMatch": has_remote
    }))
}

fn apply_outbound_defaults(outbound: &mut Value, defaults: &OutboundDefaults) {
    if defaults.mux_enabled
        && matches!(
            outbound["protocol"].as_str(),
            Some("vless" | "vmess" | "trojan" | "shadowsocks" | "hysteria")
        )
        && !(outbound["protocol"] == "vless"
            && outbound["settings"]["vnext"]
                .as_array()
                .is_some_and(|servers| {
                    servers.iter().any(|server| {
                        server["users"].as_array().is_some_and(|users| {
                            users.iter().any(|user| user["flow"] == "xtls-rprx-vision")
                        })
                    })
                }))
    {
        outbound["mux"] = json!({
            "enabled": true,
            "concurrency": defaults.mux_concurrency,
            "xudpConcurrency": defaults.mux_xudp_concurrency
        });
    }
    let Some(stream) = outbound.get_mut("streamSettings") else {
        return;
    };
    if let Some(fingerprint) = defaults
        .fingerprint
        .as_deref()
        .filter(|value| !value.is_empty())
    {
        let security = stream["security"].as_str().unwrap_or_default();
        let key = match security {
            "tls" => Some("tlsSettings"),
            "reality" => Some("realitySettings"),
            _ => None,
        };
        if let Some(key) = key
            && stream[key]["fingerprint"]
                .as_str()
                .is_none_or(str::is_empty)
        {
            stream[key]["fingerprint"] = json!(fingerprint);
        }
    }
    if stream["security"] == "reality"
        && stream["realitySettings"]["fingerprint"]
            .as_str()
            .is_none_or(str::is_empty)
    {
        stream["realitySettings"]["fingerprint"] = json!("chrome");
    }
    if let Some(user_agent) = defaults
        .user_agent
        .as_deref()
        .filter(|value| !value.is_empty())
    {
        let key = match stream["network"].as_str() {
            Some("websocket") => Some("wsSettings"),
            Some("httpupgrade") => Some("httpupgradeSettings"),
            Some("splithttp") => Some("splithttpSettings"),
            _ => None,
        };
        if let Some(key) = key
            && !stream[key]["headers"].as_object().is_some_and(|headers| {
                headers
                    .keys()
                    .any(|name| name.eq_ignore_ascii_case("user-agent"))
            })
        {
            stream[key]["headers"]["User-Agent"] = json!(user_agent);
        }
    }
}

fn build_inbounds<S: SecretStore>(
    inbounds: &[InboundSpec],
    platform: RuntimePlatform,
    allow_lan: bool,
    options: &InboundOptions,
    secrets: &S,
) -> Result<Vec<Value>, BuildError> {
    let mut sniff_dest_override = Vec::new();
    for item in &options.sniff_dest_override {
        let value = match item {
            core_ir::SniffProtocol::Http => "http",
            core_ir::SniffProtocol::Tls => "tls",
            core_ir::SniffProtocol::Quic => "quic",
            core_ir::SniffProtocol::BitTorrent => {
                return Err(BuildError::InvalidInbound("sniff-destination"));
            }
        };
        if sniff_dest_override.contains(&value) {
            return Err(BuildError::InvalidInbound("sniff-destination"));
        }
        sniff_dest_override.push(value);
    }
    let mut tags = BTreeSet::new();
    let mut result = Vec::with_capacity(inbounds.len());
    for inbound in inbounds {
        if inbound.tag.is_empty()
            || inbound.tag.starts_with("sys/")
            || inbound.tag.starts_with("pool/")
            || inbound.tag.starts_with("probe/")
            || !tags.insert(inbound.tag.as_str())
        {
            return Err(BuildError::InvalidInbound("tag"));
        }
        let (protocol, settings) = match inbound.protocol {
            InboundProtocol::Socks | InboundProtocol::Http => {
                let loopback = matches!(
                    inbound.listen,
                    IpAddr::V4(Ipv4Addr::LOCALHOST) | IpAddr::V6(Ipv6Addr::LOCALHOST)
                );
                let lan = allow_lan
                    && !inbound.probe_only
                    && inbound.listen == IpAddr::V4(Ipv4Addr::UNSPECIFIED);
                if (!loopback && !lan) || inbound.port.is_none_or(|port| port == 0) {
                    return Err(BuildError::InvalidInbound("listener"));
                }
                if inbound.probe_credentials.is_some()
                    && (!inbound.probe_only || inbound.protocol != InboundProtocol::Socks)
                {
                    return Err(BuildError::InvalidInbound("probe-socks-credentials"));
                }
                if inbound.auth_credentials.is_some() && inbound.probe_only {
                    return Err(BuildError::InvalidInbound("business-auth-credentials"));
                }
                if inbound.probe_only
                    && (inbound.protocol != InboundProtocol::Socks
                        || inbound.probe_credentials.is_none())
                {
                    return Err(BuildError::InvalidInbound("probe-socks-credentials"));
                }
                let mut settings = if let Some((user, pass)) = inbound.probe_credentials {
                    let username = Zeroizing::new(read_secret_text(secrets, user)?);
                    let password = Zeroizing::new(read_secret_text(secrets, pass)?);
                    if username.is_empty() || password.is_empty() {
                        return Err(BuildError::InvalidProbe("empty-credentials"));
                    }
                    json!({
                        "auth": "password",
                        "accounts": (0..PROBE_SLOT_LIMIT)
                            .map(|slot| json!({
                                "user": probe_username(&username, slot),
                                "pass": password.as_str()
                            }))
                            .collect::<Vec<_>>()
                    })
                } else if let Some((user, pass)) = inbound.auth_credentials {
                    let username = Zeroizing::new(read_secret_text(secrets, user)?);
                    let password = Zeroizing::new(read_secret_text(secrets, pass)?);
                    if username.is_empty()
                        || password.is_empty()
                        || username.len() > 255
                        || password.len() > 255
                        || username.bytes().any(|byte| byte.is_ascii_control())
                        || password.bytes().any(|byte| byte.is_ascii_control())
                    {
                        return Err(BuildError::InvalidInbound("business-auth-credentials"));
                    }
                    let mut settings = json!({
                        "accounts": [{ "user": username.as_str(), "pass": password.as_str() }]
                    });
                    if inbound.protocol == InboundProtocol::Socks {
                        settings["auth"] = json!("password");
                    }
                    settings
                } else {
                    json!({})
                };
                if inbound.protocol == InboundProtocol::Socks {
                    settings["udp"] = json!(options.enable_udp && !inbound.probe_only);
                }
                (
                    if inbound.protocol == InboundProtocol::Socks {
                        "socks"
                    } else {
                        "http"
                    },
                    settings,
                )
            }
            InboundProtocol::Tun => {
                if inbound.probe_only
                    || inbound.probe_credentials.is_some()
                    || inbound.auth_credentials.is_some()
                {
                    return Err(BuildError::InvalidInbound("probe-socks-credentials"));
                }
                if platform == RuntimePlatform::Windows {
                    return Err(BuildError::InvalidInbound("tun-unsupported"));
                }
                if !inbound.sniffing || inbound.port.is_some() {
                    return Err(BuildError::InvalidInbound("tun-sniffing-or-port"));
                }
                ("tun", json!({}))
            }
        };
        let mut value = json!({
            "tag": inbound.tag,
            "protocol": protocol,
            "settings": settings
        });
        if let Some(port) = inbound.port {
            value["port"] = json!(port);
        }
        if inbound.protocol != InboundProtocol::Tun {
            value["listen"] = json!(inbound.listen.to_string());
        }
        if inbound.sniffing {
            if sniff_dest_override.is_empty() {
                return Err(BuildError::InvalidInbound("sniff-destination"));
            }
            value["sniffing"] = json!({
                "enabled": true,
                "routeOnly": inbound.protocol == InboundProtocol::Tun || options.sniff_route_only,
                "destOverride": sniff_dest_override
            });
        }
        result.push(value);
    }
    if let Some(probe) = inbounds.iter().find(|inbound| inbound.probe_only)
        && probe.probe_credentials.is_none()
    {
        return Err(BuildError::InvalidProbe("missing-credentials"));
    }
    Ok(result)
}

fn build_node_outbound<S: SecretStore>(node: &Node, secrets: &S) -> Result<Value, BuildError> {
    let tag = format!("node/{}", node.id.0);
    if node.has_missing_secrets() {
        return Ok(json!({ "tag": tag, "protocol": "blackhole" }));
    }
    let address = node.endpoint.address();
    let port = node.endpoint.port().get();
    if matches!(
        &node.options,
        ProtocolOptions::Hysteria2(_) | ProtocolOptions::Masque(_)
    ) && (node.link.transport != Transport::Native
        || !matches!(&node.link.transport_options, TransportOptions::Native))
    {
        return Err(BuildError::node(node, "non-native-transport"));
    }
    validate_tls_security(node)?;
    let settings = match &node.options {
        ProtocolOptions::Vless(options) => {
            let id = read_node_credential(node, secrets)?;
            let (flow, encryption) = (
                match options.flow {
                    VlessFlow::None => "",
                    VlessFlow::XtlsRprxVision => "xtls-rprx-vision",
                },
                match &options.encryption {
                    VlessEncryption::None => "none",
                    VlessEncryption::Native(value) => value.as_str(),
                },
            );
            json!({
                "vnext": [{
                    "address": address,
                    "port": port,
                    "users": [{ "id": id, "encryption": encryption, "flow": flow }]
                }]
            })
        }
        ProtocolOptions::Vmess(options) => {
            let id = read_node_credential(node, secrets)?;
            let security = match options.cipher {
                VmessCipher::Auto => "auto",
                VmessCipher::Aes128Gcm => "aes-128-gcm",
                VmessCipher::Chacha20Poly1305 => "chacha20-poly1305",
                VmessCipher::Zero => "none",
            };
            json!({
                "vnext": [{
                    "address": address,
                    "port": port,
                    "users": [{ "id": id, "alterId": options.alter_id, "security": security }]
                }]
            })
        }
        ProtocolOptions::Trojan => json!({
            "servers": [{
                "address": address,
                "port": port,
                "password": read_node_credential(node, secrets)?
            }]
        }),
        ProtocolOptions::Shadowsocks(options) => {
            let method = match options.cipher {
                core_ir::ShadowsocksCipher::Aes128Gcm => "aes-128-gcm",
                core_ir::ShadowsocksCipher::Aes256Gcm => "aes-256-gcm",
                core_ir::ShadowsocksCipher::Chacha20Poly1305 => "chacha20-poly1305",
                core_ir::ShadowsocksCipher::Ss2022Blake3Aes128Gcm => "2022-blake3-aes-128-gcm",
                core_ir::ShadowsocksCipher::Ss2022Blake3Aes256Gcm => "2022-blake3-aes-256-gcm",
                core_ir::ShadowsocksCipher::Ss2022Blake3Chacha20Poly1305 => {
                    "2022-blake3-chacha20-poly1305"
                }
            };
            json!({
                "servers": [{
                    "address": address,
                    "port": port,
                    "method": method,
                    "password": read_node_credential(node, secrets)?
                }]
            })
        }
        ProtocolOptions::Hysteria2(options) => {
            if node.link.security != core_ir::Security::Tls
                || !matches!(&node.link.security_options, SecurityOptions::Tls(_))
            {
                return Err(BuildError::node(node, "security"));
            }
            // Without brutalUp the core silently falls back to BBR; it ignores hopInterval.
            if options.congestion_control != CongestionControl::Bbr {
                return Err(BuildError::node(node, "congestion_control"));
            }
            if options.hop_interval_seconds.is_some() {
                return Err(BuildError::node(node, "hop_interval_seconds"));
            }
            json!({
                "version": 2,
                "address": address,
                "port": port
            })
        }
        ProtocolOptions::WireGuard(options) => {
            let config = options
                .config()
                .ok_or_else(|| BuildError::node(node, "wireguard-reentry-required"))?;
            let private_key = read_wireguard_key(node, secrets, config.private_key, "private_key")?;
            let peers = config
                .peers
                .iter()
                .map(|peer| {
                    let preshared_key = peer
                        .preshared_key
                        .map(|reference| read_wireguard_key(node, secrets, reference, "preshared_key"))
                        .transpose()?;
                    Ok(json!({
                        "publicKey": hex(&peer.public_key),
                        "preSharedKey": preshared_key.unwrap_or_default(),
                        "endpoint": endpoint_authority(peer.endpoint.address(), peer.endpoint.port().get()),
                        "keepAlive": peer.keep_alive_seconds,
                        "allowedIPs": peer.allowed_ips.iter().map(cidr_string).collect::<Vec<_>>()
                    }))
                })
                .collect::<Result<Vec<_>, BuildError>>()?;
            json!({
                "isClient": true,
                "noKernelTun": true,
                "secretKey": private_key,
                "address": config.addresses.iter().map(cidr_string).collect::<Vec<_>>(),
                "peers": peers,
                "mtu": config.mtu.unwrap_or(1420),
                "reserved": config.reserved.map(|value| value.to_vec()).unwrap_or_default()
            })
        }
        ProtocolOptions::Masque(options) => {
            match (&node.link.security, &node.link.security_options) {
                (core_ir::Security::Tls, SecurityOptions::Tls(_)) => {}
                (core_ir::Security::Reality, _) => {
                    return Err(BuildError::node(node, "masque-reality-unsupported"));
                }
                _ => return Err(BuildError::node(node, "masque-none-security")),
            }
            if node
                .link
                .final_mask
                .as_ref()
                .is_some_and(|masks| !masks.is_empty())
            {
                return Err(BuildError::node(node, "masque-finalmask-unsupported"));
            }
            if let Some(path) = node.link.path_or_service_name.as_deref()
                && !path.is_empty()
                && (!path.starts_with('/')
                    || path.len() > 2048
                    || !path
                        .bytes()
                        .all(|byte| (0x21..=0x7e).contains(&byte) && byte != b'#'))
            {
                return Err(BuildError::node(node, "masque-path"));
            }
            let (user, pass) = match options.authentication {
                MasqueAuthentication::Legacy => {
                    return Err(BuildError::node(node, "masque-reentry-required"));
                }
                MasqueAuthentication::Basic { user, pass } => (
                    read_secret_text(secrets, user)?,
                    read_secret_text(secrets, pass)?,
                ),
            };
            json!({
                "address": address,
                "port": port,
                "remoteDNS": if options.remote_dns.is_empty() {
                    MASQUE_DEFAULT_REMOTE_DNS.iter().map(ToString::to_string).collect::<Vec<_>>()
                } else {
                    options.remote_dns.iter().map(ToString::to_string).collect::<Vec<_>>()
                },
                "_user": user,
                "_pass": pass
            })
        }
    };
    let (protocol, settings) = match node.protocol {
        Protocol::Vless => ("vless", settings),
        Protocol::Vmess => ("vmess", settings),
        Protocol::Trojan => ("trojan", settings),
        Protocol::Shadowsocks => ("shadowsocks", settings),
        Protocol::Hysteria2 => ("hysteria", settings),
        Protocol::WireGuard => ("wireguard", settings),
        Protocol::Masque => ("masque", settings),
    };
    let mut outbound = json!({ "tag": tag, "protocol": protocol, "settings": settings });
    if let ProtocolOptions::Masque(_) = &node.options {
        let user = outbound["settings"]["_user"].take();
        let pass = outbound["settings"]["_pass"].take();
        outbound["settings"]
            .as_object_mut()
            .unwrap()
            .remove("_user");
        outbound["settings"]
            .as_object_mut()
            .unwrap()
            .remove("_pass");
        let mut stream = json!({ "network": "masque" });
        build_security_settings(node, &mut stream)?;
        let mut settings = json!({
            "user": user,
            "pass": pass,
            "host": node.link.sni
        });
        if let Some(path) = node.link.path_or_service_name.as_deref()
            && !path.is_empty()
        {
            settings["path"] = json!(path);
        }
        stream["masqueSettings"] = settings;
        outbound["streamSettings"] = stream;
    } else if let ProtocolOptions::Hysteria2(options) = &node.options {
        let auth = read_node_credential(node, secrets)?;
        let mut stream = json!({ "network": "hysteria" });
        build_security_settings(node, &mut stream)?;
        stream["hysteriaSettings"] = json!({
            "version": 2,
            "auth": auth
        });
        if let Some(masks) = &node.link.final_mask {
            let (tcp, udp) = build_final_masks(node, masks, secrets)?;
            stream["finalmask"] = json!({ "tcp": tcp, "udp": udp });
        }
        if options.congestion_control == CongestionControl::Bbr {
            if stream.get("finalmask").is_none() {
                stream["finalmask"] = json!({});
            }
            stream["finalmask"]["quicParams"] = json!({
                "congestion": "bbr",
                "bbrProfile": "standard"
            });
        }
        outbound["streamSettings"] = stream;
    } else {
        outbound["streamSettings"] = build_stream_settings(node, secrets)?;
    }
    Ok(outbound)
}

fn build_stream_settings<S: SecretStore>(node: &Node, secrets: &S) -> Result<Value, BuildError> {
    let network = match node.link.transport {
        Transport::Raw => "tcp",
        Transport::XHttp => "splithttp",
        Transport::WebSocket => "websocket",
        Transport::HttpUpgrade => "httpupgrade",
        Transport::Grpc => "grpc",
        Transport::Quic => return Err(BuildError::node(node, "removed-quic-transport")),
        Transport::Native => "tcp",
    };
    let mut stream = json!({ "network": network });
    match &node.link.transport_options {
        TransportOptions::Raw | TransportOptions::Native => {
            stream["rawSettings"] = json!({});
        }
        TransportOptions::XHttp {
            mode,
            keep_alive_period_ms,
        } => {
            let mode = match mode {
                core_ir::XHttpMode::Auto => "auto",
                core_ir::XHttpMode::PacketUp => "packet-up",
                core_ir::XHttpMode::StreamUp => "stream-up",
                core_ir::XHttpMode::StreamOne => "stream-one",
            };
            let mut settings = json!({ "mode": mode });
            if let Some(path) = &node.link.path_or_service_name {
                settings["path"] = json!(path);
            }
            if let Some(period) = keep_alive_period_ms {
                if *period > 0 && *period < 1000 {
                    return Err(BuildError::node(node, "keep_alive_period_ms"));
                }
                if *period >= 1000 {
                    settings["xmux"] = json!({ "hKeepAlivePeriod": period / 1000 });
                }
            }
            stream["splithttpSettings"] = settings;
        }
        TransportOptions::WebSocket {
            max_early_data,
            early_data_header,
        } => {
            if early_data_header
                .as_ref()
                .is_some_and(|header| !header.is_empty())
            {
                return Err(BuildError::node(node, "early_data_header"));
            }
            let mut settings = json!({});
            if *max_early_data > 0 {
                settings["path"] = json!(websocket_path_with_early_data(
                    node.link.path_or_service_name.as_deref().unwrap_or(""),
                    *max_early_data
                ));
            } else if let Some(path) = &node.link.path_or_service_name {
                settings["path"] = json!(path);
            }
            if let Some(sni) = &node.link.sni {
                settings["host"] = json!(sni);
            }
            stream["wsSettings"] = settings;
        }
        TransportOptions::HttpUpgrade => {
            let mut settings = json!({});
            if let Some(path) = &node.link.path_or_service_name {
                settings["path"] = json!(path);
            }
            if let Some(host) = &node.link.sni {
                settings["host"] = json!(host);
            }
            stream["httpupgradeSettings"] = settings;
        }
        TransportOptions::Grpc { multi_mode } => {
            let mut settings = json!({ "multiMode": multi_mode });
            if let Some(service_name) = &node.link.path_or_service_name {
                settings["serviceName"] = json!(service_name);
            }
            stream["grpcSettings"] = settings;
        }
        TransportOptions::Quic => return Err(BuildError::node(node, "removed-quic-transport")),
    }
    build_security_settings(node, &mut stream)?;
    if let Some(masks) = &node.link.final_mask {
        let (tcp, udp) = build_final_masks(node, masks, secrets)?;
        stream["finalmask"] = json!({ "tcp": tcp, "udp": udp });
    }
    Ok(stream)
}

fn build_security_settings(node: &Node, stream: &mut Value) -> Result<(), BuildError> {
    validate_tls_security(node)?;
    match &node.link.security_options {
        SecurityOptions::None => {
            stream["security"] = json!("none");
        }
        SecurityOptions::Tls(options) => {
            stream["security"] = json!("tls");
            let mut settings = json!({});
            if let Some(name) = &node.link.sni {
                settings["serverName"] = json!(name);
            }
            if !options.alpn.is_empty() {
                settings["alpn"] = json!(options.alpn);
            }
            if let Some(fingerprint) = &options.fingerprint {
                settings["fingerprint"] = json!(fingerprint);
            }
            stream["tlsSettings"] = settings;
        }
        SecurityOptions::Reality(options) => {
            stream["security"] = json!("reality");
            let mut settings = json!({
                "publicKey": base64_url(&options.public_key),
                "shortId": hex(&options.short_id)
            });
            if let Some(name) = &node.link.sni {
                settings["serverName"] = json!(name);
            }
            if let Some(spider_x) = &options.spider_x {
                settings["spiderX"] = json!(spider_x);
            }
            if let Some(fingerprint) = &options.fingerprint {
                settings["fingerprint"] = json!(fingerprint);
            }
            if let Some(mldsa65_verify) = &options.mldsa65_verify {
                settings["mldsa65Verify"] = json!(mldsa65_verify);
            }
            stream["realitySettings"] = settings;
        }
    }
    Ok(())
}

fn validate_tls_security(node: &Node) -> Result<(), BuildError> {
    if matches!(&node.link.security_options, SecurityOptions::Tls(options) if options.allow_insecure)
    {
        return Err(BuildError::node(node, "allow_insecure"));
    }
    Ok(())
}

fn build_final_masks<S: SecretStore>(
    node: &Node,
    masks: &[FinalMaskOption],
    secrets: &S,
) -> Result<(Vec<Value>, Vec<Value>), BuildError> {
    let mut tcp = Vec::new();
    let mut udp = Vec::new();
    for mask in masks {
        match mask {
            FinalMaskOption::None => {}
            FinalMaskOption::Header { .. } => {
                return Err(BuildError::node(node, "legacy-finalmask-header"));
            }
            FinalMaskOption::RedactedHeader { .. }
            | FinalMaskOption::RedactedTcpXmc { .. }
            | FinalMaskOption::RedactedUdpNoise { .. } => {
                return Err(BuildError::SecretUnavailable);
            }
            FinalMaskOption::TcpFragment {
                packets,
                length,
                delay,
                max_split,
            } => {
                if length.from < 1 || length.from > length.to {
                    return Err(BuildError::node(node, "fragment-length"));
                }
                let packets = match packets {
                    FragmentPackets::All => "1-".to_owned(),
                    FragmentPackets::TlsHello => "tlshello".to_owned(),
                    FragmentPackets::Range { from, to } => {
                        if *from <= 0 || from > to {
                            return Err(BuildError::node(node, "fragment-packets"));
                        }
                        format!("{from}-{to}")
                    }
                };
                tcp.push(json!({
                    "type": "fragment",
                    "settings": {
                        "packets": packets,
                        "length": range_json(*length),
                        "delay": range_json(*delay),
                        "maxSplit": range_json(*max_split)
                    }
                }));
            }
            FinalMaskOption::TcpSudoku(mask) => {
                let password = read_mask_password(node, secrets, mask.password, 1)?;
                let mut value = json!({
                    "type": "sudoku",
                    "settings": {
                        "password": password,
                        "ascii": ascii_name(mask.ascii),
                        "paddingMin": mask.padding_min,
                        "paddingMax": mask.padding_max
                    }
                });
                if let Some(table) = mask.custom_table {
                    value["settings"]["customTable"] = json!(String::from_utf8_lossy(&table));
                }
                tcp.push(value);
            }
            FinalMaskOption::UdpSudoku(mask) => {
                let password = read_mask_password(node, secrets, mask.password, 1)?;
                let mut value = json!({
                    "type": "sudoku",
                    "settings": {
                        "password": password,
                        "ascii": ascii_name(mask.ascii),
                        "paddingMin": mask.padding_min,
                        "paddingMax": mask.padding_max
                    }
                });
                if let Some(table) = mask.custom_table {
                    value["settings"]["customTable"] = json!(String::from_utf8_lossy(&table));
                }
                udp.push(value);
            }
            FinalMaskOption::TcpXmc {
                password,
                hostname,
                profiles,
            } => {
                let password = read_mask_password(node, secrets, *password, 1)?;
                let profiles = profiles
                    .iter()
                    .map(|profile| {
                        json!({
                            "username": profile.username,
                            "uuid": uuid_string(&profile.uuid),
                            "texturesValue": profile.textures_value,
                            "texturesSignature": profile.textures_signature
                        })
                    })
                    .collect::<Vec<_>>();
                tcp.push(json!({
                    "type": "xmc",
                    "settings": {
                        "password": password,
                        "hostname": hostname,
                        "profiles": profiles
                    }
                }));
            }
            FinalMaskOption::UdpMkcpAes128Gcm { password } => {
                let password = read_mask_password(node, secrets, *password, 1)?;
                udp.push(json!({
                    "type": "mkcp-legacy",
                    "settings": { "value": password }
                }));
            }
            FinalMaskOption::UdpMkcpHeader { id, domain } => {
                let header = match id {
                    0 => "dns",
                    1 => "dtls",
                    2 => "srtp",
                    3 => "utp",
                    4 => "wechat",
                    5 => "wireguard",
                    _ => return Err(BuildError::node(node, "mkcp-header-id")),
                };
                let mut settings = json!({ "header": header });
                if let Some(domain) = domain {
                    settings["value"] = json!(domain);
                }
                udp.push(json!({ "type": "mkcp-legacy", "settings": settings }));
            }
            FinalMaskOption::UdpMkcpOriginal => {
                udp.push(json!({ "type": "mkcp-legacy", "settings": {} }));
            }
            FinalMaskOption::UdpNoise { reset, items } => {
                if !(1..=32).contains(&items.len()) {
                    return Err(BuildError::node(node, "noise-items"));
                }
                let mut configs = Vec::with_capacity(items.len());
                for item in items {
                    let (kind, packet) = match &item.packet {
                        NoisePacket::None => ("", None),
                        NoisePacket::Bytes(bytes) => ("hex", Some(json!(hex(bytes)))),
                        NoisePacket::Segments(segments) => {
                            if segments.is_empty() {
                                return Err(BuildError::node(node, "noise-segments-empty"));
                            }
                            ("exp", Some(json!(noise_expression(segments)?)))
                        }
                    };
                    let rand = if matches!(&item.packet, NoisePacket::None) {
                        range_json(item.rand)
                    } else {
                        Value::Null
                    };
                    let output_length = noise_output_length(&item.packet, item.rand.to)
                        .ok_or_else(|| BuildError::node(node, "noise-range"))?;
                    if output_length > 2048 {
                        return Err(BuildError::node(node, "noise-output-limit"));
                    }
                    let mut config = json!({
                        "rand": rand,
                        "type": kind,
                        "delay": range_json(item.delay)
                    });
                    if let Some(packet_value) = packet {
                        config["packet"] = packet_value;
                    }
                    if let Some(range) = item.rand_range {
                        config["randRange"] = range_json(range);
                    }
                    configs.push(config);
                }
                udp.push(json!({
                    "type": "noise",
                    "settings": { "reset": range_json(*reset), "noise": configs }
                }));
            }
            FinalMaskOption::UdpSalamander { password } => {
                let password = read_mask_password(node, secrets, *password, 4)?;
                udp.push(json!({
                    "type": "salamander",
                    "settings": { "password": password }
                }));
            }
            FinalMaskOption::UdpSalamanderGecko {
                password,
                min_packet_size,
                max_packet_size,
            } => {
                let password = read_mask_password(node, secrets, *password, 4)?;
                udp.push(json!({
                    "type": "salamander",
                    "settings": {
                        "password": password,
                        "packetSize": { "from": min_packet_size, "to": max_packet_size }
                    }
                }));
            }
        }
    }
    Ok((tcp, udp))
}

fn build_routing(snapshot: &Snapshot, context: &BuildContext) -> Result<Vec<Value>, BuildError> {
    let mut rules = Vec::new();
    for rule in &snapshot.rules {
        if !rule.enabled {
            continue;
        }
        let mut condition = MapBuilder::default();
        for domain in &rule.when.domains {
            let value = match domain {
                core_ir::DomainMatch::Exact(value) => format!("full:{value}"),
                core_ir::DomainMatch::Suffix(value) => format!("domain:{value}"),
                core_ir::DomainMatch::Keyword(value) => format!("keyword:{value}"),
                core_ir::DomainMatch::GeoSite(value) => {
                    if !context.geo_labels.contains(&format!("geosite:{value}")) {
                        return Err(BuildError::MissingGeoLabel(value.clone()));
                    }
                    format!("geosite:{value}")
                }
            };
            condition.domains.push(value);
        }
        for ip in &rule.when.ips {
            match ip {
                IpMatch::Cidr(cidr) => condition.ips.push(cidr_string(cidr)),
                IpMatch::GeoIp(value) => {
                    if !context.geo_labels.contains(&format!("geoip:{value}")) {
                        return Err(BuildError::MissingGeoLabel(value.clone()));
                    }
                    condition.ips.push(format!("geoip:{value}"));
                }
            }
        }
        if !rule.when.ports.is_empty() {
            condition.ports = rule
                .when
                .ports
                .iter()
                .map(|range| {
                    if range.first() == range.last() {
                        range.first().to_string()
                    } else {
                        format!("{}-{}", range.first(), range.last())
                    }
                })
                .collect();
        }
        if !rule.when.networks.is_empty() {
            condition.networks = rule
                .when
                .networks
                .iter()
                .map(|network| match network {
                    core_ir::Network::Tcp => "tcp",
                    core_ir::Network::Udp => "udp",
                })
                .collect();
        } else if rule.when.is_empty() {
            condition.networks = vec!["tcp", "udp"];
        }
        if !rule.when.sniff.is_empty() {
            condition.protocols = rule
                .when
                .sniff
                .iter()
                .map(|protocol| match protocol {
                    SniffProtocol::Http => "http",
                    SniffProtocol::Tls => "tls",
                    SniffProtocol::Quic => "quic",
                    SniffProtocol::BitTorrent => "bittorrent",
                })
                .collect();
        }
        let mut result = json!({ "type": "field" });
        condition.insert(&mut result);
        match rule.action {
            Action::Direct => result["outboundTag"] = json!("sys/direct"),
            Action::Reject => result["outboundTag"] = json!("sys/reject"),
            Action::Node(node) => result["balancerTag"] = json!(single_node_balancer_tag(node)),
            Action::Group(group) => {
                if !snapshot.groups.iter().any(|entry| entry.id == group) {
                    return Err(BuildError::MissingGroup(group));
                }
                result["balancerTag"] = json!(group_tag(group));
            }
        }
        rules.push(result);
    }
    Ok(rules)
}

fn build_single_node_outbounds<S: SecretStore>(
    snapshot: &Snapshot,
    secrets: &S,
    outbounds: &mut Vec<Value>,
    balancers: &mut Vec<Value>,
) -> Result<(), BuildError> {
    let nodes = snapshot
        .rules
        .iter()
        .filter(|rule| rule.enabled)
        .filter_map(|rule| match rule.action {
            Action::Node(id) => Some(id),
            _ => None,
        })
        .collect::<BTreeSet<_>>();
    for id in nodes {
        let node = snapshot
            .nodes
            .iter()
            .find(|node| node.id == id)
            .ok_or(BuildError::MissingNode(id))?;
        let mut outbound = build_node_outbound(node, secrets)?;
        outbound["tag"] = json!(format!("pool/node-{0}/{0}/{1}", id.0, snapshot.revision));
        outbounds.push(outbound);
        balancers.push(json!({
            "tag": single_node_balancer_tag(id),
            "selector": [format!("pool/node-{}/", id.0)],
            "strategy": { "type": "roundrobin" },
            "fallbackTag": ""
        }));
    }
    Ok(())
}

fn valid_selector(selector: &str) -> bool {
    let Some(segment) = selector
        .strip_prefix("pool/")
        .and_then(|value| value.strip_suffix('/'))
    else {
        return false;
    };
    let digits = segment.strip_prefix("node-").unwrap_or(segment);
    !digits.is_empty()
        && digits.bytes().all(|byte| byte.is_ascii_digit())
        && digits
            .parse::<u64>()
            .is_ok_and(|value| value.to_string() == digits)
}

fn validate_generated_routing(
    outbounds: &[Value],
    balancers: &[Value],
    rules: &[Value],
) -> Result<(), BuildError> {
    let mut outbound_tags = BTreeSet::new();
    for outbound in outbounds {
        let tag = outbound["tag"]
            .as_str()
            .ok_or_else(|| BuildError::InvalidRoutingTarget("outbound tag".to_owned()))?;
        if !outbound_tags.insert(tag) {
            return Err(BuildError::DuplicateOutboundTag(tag.to_owned()));
        }
    }
    let mut balancer_tags = BTreeSet::new();
    for balancer in balancers {
        let tag = balancer["tag"]
            .as_str()
            .ok_or_else(|| BuildError::InvalidRoutingTarget("balancer tag".to_owned()))?;
        if !balancer_tags.insert(tag) {
            return Err(BuildError::DuplicateBalancerTag(tag.to_owned()));
        }
        let selectors = balancer["selector"]
            .as_array()
            .ok_or_else(|| BuildError::InvalidSelector(tag.to_owned()))?;
        let expected = tag
            .strip_prefix("pool/group/")
            .map(|id| format!("pool/{id}/"));
        if selectors.len() != 1 {
            return Err(BuildError::InvalidSelector(tag.to_owned()));
        }
        let selector = selectors[0]
            .as_str()
            .ok_or_else(|| BuildError::InvalidSelector(tag.to_owned()))?;
        if !valid_selector(selector) || expected.as_deref() != Some(selector) {
            return Err(BuildError::InvalidSelector(selector.to_owned()));
        }
        let is_rr = balancer.get("strategy").is_some();
        if balancer["fallbackTag"] != "" || (is_rr && balancer["strategy"]["type"] != "roundrobin")
        {
            return Err(BuildError::InvalidRoutingTarget(tag.to_owned()));
        }
        if !is_rr
            && !outbound_tags
                .iter()
                .any(|outbound| outbound.starts_with(selector))
        {
            return Err(BuildError::InvalidSelector(selector.to_owned()));
        }
    }
    for rule in rules {
        if rule.get("outboundTag").is_some() && rule.get("balancerTag").is_some() {
            return Err(BuildError::InvalidRoutingTarget(rule.to_string()));
        }
        let outbound = rule.get("outboundTag").and_then(Value::as_str);
        let balancer = rule.get("balancerTag").and_then(Value::as_str);
        match (outbound, balancer) {
            (Some(tag), None) if outbound_tags.contains(tag) => {}
            (None, Some(tag)) if balancer_tags.contains(tag) => {}
            _ => return Err(BuildError::InvalidRoutingTarget(rule.to_string())),
        }
    }
    Ok(())
}

#[derive(Default)]
struct MapBuilder {
    domains: Vec<String>,
    ips: Vec<String>,
    ports: Vec<String>,
    networks: Vec<&'static str>,
    protocols: Vec<&'static str>,
}

impl MapBuilder {
    fn insert(self, value: &mut Value) {
        if !self.domains.is_empty() {
            value["domain"] = json!(self.domains);
        }
        if !self.ips.is_empty() {
            value["ip"] = json!(self.ips);
        }
        if !self.ports.is_empty() {
            value["port"] = json!(self.ports.join(","));
        }
        if !self.networks.is_empty() {
            value["network"] = json!(self.networks.join(","));
        }
        if !self.protocols.is_empty() {
            value["protocol"] = json!(self.protocols);
        }
    }
}

fn build_group_outbounds<S: SecretStore>(
    snapshot: &Snapshot,
    scheduling: &SchedulingInput,
    secrets: &S,
    outbounds: &mut Vec<Value>,
) -> Result<Vec<Value>, BuildError> {
    for (group_id, is_rr) in scheduling
        .rr_active
        .keys()
        .map(|id| (*id, true))
        .chain(scheduling.failover_winner.keys().map(|id| (*id, false)))
    {
        let group = snapshot
            .groups
            .iter()
            .find(|group| group.id == group_id)
            .ok_or(BuildError::MissingGroup(group_id))?;
        if matches!(group.strategy, core_ir::Strategy::RoundRobin) != is_rr {
            return Err(BuildError::InvalidSchedulingGroup(group_id));
        }
    }

    snapshot
        .groups
        .iter()
        .map(|group| {
            let selected = scheduled_members(group, scheduling)?;
            for id in selected {
                let node = snapshot
                    .nodes
                    .iter()
                    .find(|node| node.id == id)
                    .ok_or(BuildError::InvalidSchedulingMember(group.id, id))?;
                let mut outbound = build_node_outbound(node, secrets)?;
                outbound["tag"] = json!(pool_outbound_tag(group.id, id, snapshot.revision.get()));
                outbounds.push(outbound);
            }
            let mut balancer = json!({
                "tag": group_tag(group.id),
                "selector": [format!("pool/{}/", group.id.0)],
                "fallbackTag": ""
            });
            // Non-RR groups emit a single candidate; fail-closed relies on the core default
            // outbound being sys/reject. PC-04c runtime override will pin the winner.
            if matches!(group.strategy, core_ir::Strategy::RoundRobin) {
                balancer["strategy"] = json!({ "type": "roundrobin" });
            }
            Ok(balancer)
        })
        .collect()
}

fn scheduled_members(
    group: &ProxyGroup,
    scheduling: &SchedulingInput,
) -> Result<Vec<NodeId>, BuildError> {
    if group.members.is_empty() {
        return Err(BuildError::EmptyGroup(group.id));
    }
    let mut members = BTreeSet::new();
    for member in &group.members {
        match member {
            core_ir::Member::Node(id) => {
                members.insert(*id);
            }
            core_ir::Member::Group(id) => return Err(BuildError::NestedGroup(group.id, *id)),
        }
    }
    let selected = match group.strategy {
        core_ir::Strategy::RoundRobin => scheduling
            .rr_active
            .get(&group.id)
            .cloned()
            .unwrap_or_default(),
        core_ir::Strategy::Failover | core_ir::Strategy::LowestLatency { .. } => vec![
            *scheduling
                .failover_winner
                .get(&group.id)
                .ok_or(BuildError::MissingSchedulingState(group.id))?,
        ],
    };
    let mut unique = BTreeSet::new();
    for id in &selected {
        if !members.contains(id) || !unique.insert(*id) {
            return Err(BuildError::InvalidSchedulingMember(group.id, *id));
        }
    }
    Ok(selected)
}

fn read_node_credential<S: SecretStore>(node: &Node, secrets: &S) -> Result<String, BuildError> {
    read_secret_text(secrets, node.credentials)
}

fn read_mask_password<S: SecretStore>(
    node: &Node,
    secrets: &S,
    reference: SecretRef,
    minimum: usize,
) -> Result<String, BuildError> {
    let value = read_secret_text(secrets, reference)?;
    // Human decision: bounded resource consumption.
    if !(minimum..=256).contains(&value.len()) {
        return Err(BuildError::node(node, "finalmask-password-length"));
    }
    Ok(value)
}

fn read_wireguard_key<S: SecretStore>(
    node: &Node,
    secrets: &S,
    reference: SecretRef,
    field: &'static str,
) -> Result<String, BuildError> {
    let value = read_secret_text(secrets, reference)?;
    if !valid_wireguard_key(&value) {
        return Err(BuildError::node(node, field));
    }
    Ok(value)
}

pub fn valid_wireguard_key(value: &str) -> bool {
    if value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return true;
    }
    let raw = value.strip_suffix('=').unwrap_or(value);
    if raw.len() != 43 {
        return false;
    }
    let standard = raw.contains(['+', '/']);
    let mut last = 0u8;
    for byte in raw.bytes() {
        last = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' if standard => 62,
            b'/' if standard => 63,
            b'-' if !standard => 62,
            b'_' if !standard => 63,
            _ => return false,
        };
    }
    last & 3 == 0
}

fn read_secret_text<S: SecretStore>(
    secrets: &S,
    reference: SecretRef,
) -> Result<String, BuildError> {
    secrets
        .with_secret(reference, |bytes| {
            std::str::from_utf8(bytes)
                .map(str::to_owned)
                .map_err(|_| BuildError::InvalidSecretEncoding)
        })
        .map_err(|_| BuildError::SecretUnavailable)?
}

fn range_json(range: core_ir::MaskRange) -> Value {
    json!({ "from": range.from, "to": range.to })
}

fn ascii_name(value: SudokuAscii) -> &'static str {
    match value {
        SudokuAscii::Default => "",
        SudokuAscii::Entropy => "entropy",
        SudokuAscii::PreferEntropy => "prefer_entropy",
        SudokuAscii::Ascii => "ascii",
        SudokuAscii::PreferAscii => "prefer_ascii",
    }
}

fn noise_output_length(packet: &NoisePacket, random_max: i32) -> Option<usize> {
    match packet {
        NoisePacket::None => usize::try_from(random_max).ok(),
        NoisePacket::Bytes(bytes) => Some(bytes.len()),
        NoisePacket::Segments(segments) => segments.iter().try_fold(0usize, |size, segment| {
            let segment_size = match segment {
                NoiseSegment::Bytes(bytes) => bytes.len(),
                NoiseSegment::Random(range)
                | NoiseSegment::RandomAscii(range)
                | NoiseSegment::RandomDigit(range) => usize::try_from(range.to).ok()?,
                NoiseSegment::Timestamp | NoiseSegment::Counter => 4,
                NoiseSegment::Nonce => 8,
            };
            size.checked_add(segment_size)
        }),
    }
}

fn noise_expression(segments: &[NoiseSegment]) -> Result<String, BuildError> {
    let mut parts = Vec::with_capacity(segments.len());
    for segment in segments {
        parts.push(match segment {
            NoiseSegment::Bytes(bytes) if !bytes.is_empty() => format!("<b {}>", hex(bytes)),
            NoiseSegment::Bytes(_) => return Err(BuildError::InvalidInbound("empty-noise-bytes")),
            NoiseSegment::Random(range) => format!("<r {}-{}>", range.from, range.to),
            NoiseSegment::RandomAscii(range) => {
                format!("<rc {}-{}>", range.from, range.to)
            }
            NoiseSegment::RandomDigit(range) => {
                format!("<rd {}-{}>", range.from, range.to)
            }
            NoiseSegment::Timestamp => "<t>".to_owned(),
            NoiseSegment::Counter => "<c>".to_owned(),
            NoiseSegment::Nonce => "<n>".to_owned(),
        });
    }
    Ok(parts.join(""))
}

fn cidr_string(cidr: &core_ir::IpCidr) -> String {
    format!("{}/{}", cidr.network(), cidr.prefix_len())
}

fn endpoint_authority(address: &str, port: u16) -> String {
    if address.parse::<IpAddr>().is_ok_and(|value| value.is_ipv6()) {
        format!("[{address}]:{port}")
    } else {
        format!("{address}:{port}")
    }
}

fn websocket_path_with_early_data(path: &str, max_early_data: u32) -> String {
    let (path_query, fragment) = path
        .split_once('#')
        .map_or((path, None), |(path, frag)| (path, Some(frag)));
    let (base, query) = path_query
        .split_once('?')
        .map_or((path_query, ""), |(base, query)| (base, query));
    let base = if base.is_empty() { "/" } else { base };
    let mut parameters = query
        .split('&')
        .filter(|part| !part.is_empty())
        .filter(|part| !is_early_data_query_key(part.split('=').next().unwrap_or("")))
        .map(str::to_owned)
        .collect::<Vec<_>>();
    parameters.push(format!("ed={max_early_data}"));
    let fragment = fragment.map_or_else(String::new, |fragment| format!("#{fragment}"));
    format!("{base}?{}{fragment}", parameters.join("&"))
}

fn is_early_data_query_key(key: &str) -> bool {
    let mut decoded = Vec::new();
    let mut bytes = key.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let Some(high) = bytes.next().and_then(|byte| (byte as char).to_digit(16)) else {
                return false;
            };
            let Some(low) = bytes.next().and_then(|byte| (byte as char).to_digit(16)) else {
                return false;
            };
            decoded.push((high * 16 + low) as u8);
        } else {
            decoded.push(if byte == b'+' { b' ' } else { byte });
        }
    }
    decoded == b"ed"
}

fn single_node_balancer_tag(node: NodeId) -> String {
    format!("pool/group/node-{}", node.0)
}

fn pool_outbound_tag(group: GroupId, node: NodeId, revision: u64) -> String {
    format!("pool/{}/{}/{revision}", group.0, node.0)
}

fn probe_outbound_tag(node: NodeId, revision: u64) -> String {
    format!("probe/{}/{revision}", node.0)
}

pub(crate) const PROBE_SLOT_LIMIT: usize = 16;

pub(crate) fn probe_username(prefix: &str, slot: usize) -> String {
    format!("{prefix}/{slot}")
}

fn group_tag(group: core_ir::GroupId) -> String {
    format!("pool/group/{}", group.0)
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut result = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        result.push(DIGITS[(byte >> 4) as usize] as char);
        result.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    result
}

fn base64_url(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut result = String::new();
    for chunk in bytes.chunks(3) {
        let a = chunk[0];
        let b = *chunk.get(1).unwrap_or(&0);
        let c = *chunk.get(2).unwrap_or(&0);
        result.push(TABLE[(a >> 2) as usize] as char);
        result.push(TABLE[(((a & 3) << 4) | (b >> 4)) as usize] as char);
        if chunk.len() > 1 {
            result.push(TABLE[(((b & 15) << 2) | (c >> 6)) as usize] as char);
        }
        if chunk.len() > 2 {
            result.push(TABLE[(c & 63) as usize] as char);
        }
    }
    result
}

fn uuid_string(bytes: &[u8; 16]) -> String {
    let encoded = hex(bytes);
    format!(
        "{}-{}-{}-{}-{}",
        &encoded[0..8],
        &encoded[8..12],
        &encoded[12..16],
        &encoded[16..20],
        &encoded[20..32]
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::num::{NonZeroU16, NonZeroU64};

    struct DummySecrets;
    struct EmptySecrets;

    #[test]
    fn dns_model_rejects_recursive_and_unstructured_servers() {
        use plugin_sdk::public_dto::{DirectDnsServerDto, DnsSettingsDto};

        let mut settings = DnsSettingsDto::default();
        assert!(validate_dns_settings(&settings));
        settings.remote_servers = vec![
            "https://dns.example.invalid/dns-query".to_owned(),
            "tls://dns.example.invalid:853".to_owned(),
        ];
        settings.direct_servers[0].domains = vec!["internal.example.invalid".to_owned()];
        assert!(validate_dns_settings(&settings));
        for invalid in [
            "http://dns.example.invalid",
            "https://user:password@dns.example.invalid/",
            "https://dns.example.invalid/?secret=value",
            "https://dns.example.invalid/#fragment",
            "tls://dns.example.invalid/path",
            "https://localhost/dns-query",
            "127.0.0.1",
            "tls://[::1]:853",
            "tls://dns.example.invalid:0",
        ] {
            settings.remote_servers = vec![invalid.to_owned()];
            assert!(!validate_dns_settings(&settings), "{invalid}");
        }
        settings.remote_servers.clear();
        settings.direct_servers = vec![DirectDnsServerDto {
            address: "localhost".to_owned(),
            domains: vec!["http://bad.invalid".to_owned()],
        }];
        assert!(!validate_dns_settings(&settings));
    }

    #[test]
    fn remote_dns_uses_proxy_only_and_bootstraps_explicit_hosts() {
        use plugin_sdk::public_dto::{DirectDnsServerDto, DnsQueryStrategy, DnsSettingsDto};

        let defaults = OutboundDefaults {
            dns: DnsSettingsDto {
                direct_servers: vec![DirectDnsServerDto {
                    address: "localhost".to_owned(),
                    domains: vec!["internal.example.invalid".to_owned()],
                }],
                remote_servers: vec!["https://dns.example.invalid/dns-query".to_owned()],
                query_strategy: DnsQueryStrategy::UseIPv6,
                disable_cache: true,
            },
            dns_target: None,
            ..Default::default()
        };
        let mut snapshot = Snapshot {
            revision: NonZeroU64::new(1).unwrap(),
            nodes: vec![],
            groups: vec![],
            rules: vec![],
        };
        let mut rules = vec![json!({"type": "field", "outboundTag": "sys/direct"})];
        let dns = build_dns(&snapshot, &defaults, &mut rules).unwrap();
        assert_eq!(rules[0]["inboundTag"], json!(["sys/dns-remote"]));
        assert_eq!(rules[0]["outboundTag"], "sys/reject");
        assert_eq!(dns["servers"][0]["skipFallback"], true);
        assert_eq!(
            dns["servers"][0]["domains"],
            json!([
                "domain:internal.example.invalid",
                "full:dns.example.invalid"
            ])
        );
        assert_eq!(dns["servers"][1]["tag"], "sys/dns-remote");
        assert_eq!(dns["disableFallbackIfMatch"], true);
        assert_eq!(dns["queryStrategy"], "UseIPv6");
        assert_eq!(dns["disableCache"], true);

        let mut configured = defaults;
        configured.dns_target = Some(Action::Node(NodeId(7)));
        let mut rules = vec![];
        assert!(matches!(
            build_dns(&snapshot, &configured, &mut rules),
            Err(BuildError::MissingNode(NodeId(7)))
        ));
        let mut node = hysteria_node(CongestionControl::Cubic, None);
        node.id = NodeId(7);
        snapshot.nodes.push(node);
        build_dns(&snapshot, &configured, &mut rules).unwrap();
        assert_eq!(rules[0]["balancerTag"], single_node_balancer_tag(NodeId(7)));
        assert!(rules[0].get("outboundTag").is_none());
    }

    #[test]
    #[ignore = "requires PC07_XRAY_BIN pointing to the pinned Xray core"]
    fn pinned_core_accepts_structured_dns_and_reject_route() {
        use std::io::Write;
        use std::process::{Command, Stdio};

        let snapshot = core_ir::validate_snapshot(Snapshot {
            revision: NonZeroU64::new(1).unwrap(),
            nodes: vec![],
            groups: vec![],
            rules: vec![],
        })
        .unwrap();
        let mut defaults = OutboundDefaults::default();
        defaults.dns.remote_servers = vec!["https://dns.example.invalid/dns-query".to_owned()];
        let context = BuildContext {
            platform: RuntimePlatform::Windows,
            allow_lan: false,
            inbound_options: InboundOptions::default(),
            outbound_defaults: defaults,
            inbounds: vec![],
            probe: None,
            geo_labels: BTreeSet::new(),
            scheduling: SchedulingInput::default(),
        };
        let config = build_startup_config(&snapshot, &context, &EmptySecrets).unwrap();
        let mut child = Command::new(std::env::var("PC07_XRAY_BIN").unwrap())
            .args(["run", "-c", "stdin:", "-test"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(&serde_json::to_vec(&config).unwrap())
            .unwrap();
        assert!(child.wait().unwrap().success());
    }

    #[test]
    #[ignore = "requires PC07_XRAY_BIN pointing to the pinned Xray core"]
    fn pinned_dns_never_falls_back_to_direct_when_proxy_rejects() {
        use std::io::{Read, Write};
        use std::net::{Ipv4Addr, TcpListener, TcpStream, UdpSocket};
        use std::process::{Child, Command, Stdio};
        use std::time::{Duration, Instant};

        struct TestCore(Child);
        impl Drop for TestCore {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        for remote_is_direct in [true, false] {
            let direct = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let remote = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            direct
                .set_read_timeout(Some(Duration::from_secs(4)))
                .unwrap();
            remote
                .set_read_timeout(Some(Duration::from_secs(4)))
                .unwrap();
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let socks_port = listener.local_addr().unwrap().port();
            drop(listener);

            let snapshot = core_ir::validate_snapshot(Snapshot {
                revision: NonZeroU64::new(1).unwrap(),
                nodes: vec![],
                groups: vec![],
                rules: vec![],
            })
            .unwrap();
            let mut defaults = OutboundDefaults::default();
            defaults.dns.direct_servers[0].address = "198.51.100.1".to_owned();
            defaults.dns.direct_servers[0].domains = vec!["local.example.invalid".to_owned()];
            defaults.dns.remote_servers = vec!["198.51.100.2".to_owned()];
            defaults.dns.query_strategy = plugin_sdk::public_dto::DnsQueryStrategy::UseIPv4;
            defaults.domain_strategy = plugin_sdk::public_dto::DomainStrategy::IPOnDemand;
            let context = BuildContext {
                platform: RuntimePlatform::Windows,
                allow_lan: false,
                inbound_options: InboundOptions::default(),
                outbound_defaults: defaults,
                inbounds: vec![],
                probe: None,
                geo_labels: BTreeSet::new(),
                scheduling: SchedulingInput::default(),
            };
            let mut config = build_startup_config(&snapshot, &context, &EmptySecrets).unwrap();
            config["inbounds"] = json!([{
                "tag": "fixture/socks", "listen": "127.0.0.1", "port": socks_port,
                "protocol": "socks", "settings": {"auth": "noauth", "udp": false}
            }]);
            config["dns"]["servers"][0]["address"] = json!("127.0.0.1");
            config["dns"]["servers"][0]["port"] = json!(direct.local_addr().unwrap().port());
            config["dns"]["servers"][1]["address"] = json!("127.0.0.1");
            config["dns"]["servers"][1]["port"] = json!(remote.local_addr().unwrap().port());
            if remote_is_direct {
                config["routing"]["rules"][0]["outboundTag"] = json!("sys/direct");
            }
            config["routing"]["rules"]
                .as_array_mut()
                .unwrap()
                .push(json!({
                    "type": "field", "ip": ["198.51.100.0/24"], "outboundTag": "sys/reject"
                }));
            let mut child = Command::new(std::env::var("PC07_XRAY_BIN").unwrap())
                .args(["run", "-c", "stdin:"])
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            child
                .stdin
                .take()
                .unwrap()
                .write_all(&serde_json::to_vec(&config).unwrap())
                .unwrap();
            let _core = TestCore(child);
            let deadline = Instant::now() + Duration::from_secs(10);
            let mut stream = loop {
                match TcpStream::connect((Ipv4Addr::LOCALHOST, socks_port)) {
                    Ok(stream) => break stream,
                    Err(_) if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(20))
                    }
                    Err(error) => panic!("fixture SOCKS listener failed: {error}"),
                }
            };
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            stream.write_all(&[5, 1, 0]).unwrap();
            let mut response = [0; 2];
            stream.read_exact(&mut response).unwrap();
            assert_eq!(response, [5, 0]);
            let name = b"unmatched.example.invalid";
            let mut request = vec![5, 1, 0, 3, name.len() as u8];
            request.extend_from_slice(name);
            request.extend_from_slice(&80u16.to_be_bytes());
            stream.write_all(&request).unwrap();

            let mut packet = [0; 1024];
            let received = remote.recv_from(&mut packet);
            if remote_is_direct {
                assert!(received.is_ok(), "fixture remote DNS was not queried");
            } else {
                assert!(received.is_err(), "rejected remote DNS was reached");
            }
            assert!(
                direct.recv_from(&mut packet).is_err(),
                "remote DNS failure fell back to the direct DNS server"
            );
        }
    }

    #[test]
    fn geo_asset_index_loads_labels_and_rejects_malformed_data() {
        let path = std::env::temp_dir().join(format!(
            "pcryoxy-geo-index-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&path).unwrap();
        let list = GeoList {
            entries: vec![
                GeoEntry {
                    code: "CN".to_owned(),
                },
                GeoEntry {
                    code: "PRIVATE".to_owned(),
                },
            ],
        };
        std::fs::write(path.join("geoip.dat"), list.encode_to_vec()).unwrap();
        let labels = load_geo_labels(&path).unwrap();
        assert!(labels.contains("geoip:cn") && labels.contains("geoip:private"));
        assert!(!labels.contains("geosite:cn"));
        assert_eq!(labels.len(), 2);
        std::fs::write(path.join("geosite.dat"), [0xff]).unwrap();
        assert!(load_geo_labels(&path).is_err());
        std::fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn routing_requires_geo_label_in_matching_asset() {
        let context = BuildContext {
            platform: RuntimePlatform::Windows,
            allow_lan: false,
            inbound_options: InboundOptions::default(),
            outbound_defaults: OutboundDefaults::default(),
            inbounds: vec![],
            probe: None,
            geo_labels: BTreeSet::from(["geoip:fixture".to_owned()]),
            scheduling: SchedulingInput::default(),
        };
        let mut snapshot = Snapshot {
            revision: NonZeroU64::new(1).unwrap(),
            nodes: vec![],
            groups: vec![],
            rules: vec![core_ir::RoutingRule {
                id: core_ir::RuleId(1),
                enabled: true,
                when: core_ir::Match {
                    domains: vec![core_ir::DomainMatch::GeoSite("fixture".to_owned())],
                    ..Default::default()
                },
                action: Action::Direct,
            }],
        };
        assert!(matches!(
            build_routing(&snapshot, &context),
            Err(BuildError::MissingGeoLabel(_))
        ));
        snapshot.rules[0].when.domains.clear();
        snapshot.rules[0].when.ips = vec![IpMatch::GeoIp("fixture".to_owned())];
        assert!(build_routing(&snapshot, &context).is_ok());

        let mut context = context;
        context.geo_labels = BTreeSet::from(["geosite:fixture".to_owned()]);
        assert!(matches!(
            build_routing(&snapshot, &context),
            Err(BuildError::MissingGeoLabel(_))
        ));
        snapshot.rules[0].when.ips.clear();
        snapshot.rules[0].when.domains = vec![core_ir::DomainMatch::GeoSite("fixture".to_owned())];
        assert!(build_routing(&snapshot, &context).is_ok());
    }

    #[test]
    fn routing_domain_strategy_uses_official_xray_values() {
        let snapshot = core_ir::validate_snapshot(Snapshot {
            revision: NonZeroU64::new(1).unwrap(),
            nodes: Vec::new(),
            groups: Vec::new(),
            rules: Vec::new(),
        })
        .unwrap();
        let mut context = BuildContext {
            platform: RuntimePlatform::Windows,
            allow_lan: false,
            inbound_options: Default::default(),
            outbound_defaults: Default::default(),
            inbounds: Vec::new(),
            probe: None,
            geo_labels: BTreeSet::new(),
            scheduling: SchedulingInput::default(),
        };
        use plugin_sdk::public_dto::DomainStrategy;
        for (strategy, expected) in [
            (DomainStrategy::AsIs, "AsIs"),
            (DomainStrategy::IPIfNonMatch, "IPIfNonMatch"),
            (DomainStrategy::IPOnDemand, "IPOnDemand"),
        ] {
            context.outbound_defaults.domain_strategy = strategy;
            let config = build_startup_config(&snapshot, &context, &EmptySecrets).unwrap();
            assert_eq!(config["routing"]["domainStrategy"], expected);
        }
    }

    impl SecretStore for DummySecrets {
        type Error = ();

        fn put(&mut self, _: &[u8]) -> Result<SecretRef, Self::Error> {
            Err(())
        }

        fn with_secret<T>(
            &self,
            _: SecretRef,
            f: impl FnOnce(&[u8]) -> T,
        ) -> Result<T, Self::Error> {
            Ok(f(b"x"))
        }
    }

    impl SecretStore for EmptySecrets {
        type Error = ();

        fn put(&mut self, _: &[u8]) -> Result<SecretRef, Self::Error> {
            Err(())
        }

        fn with_secret<T>(
            &self,
            _: SecretRef,
            f: impl FnOnce(&[u8]) -> T,
        ) -> Result<T, Self::Error> {
            Ok(f(b""))
        }
    }

    #[test]
    fn business_auth_is_rendered_and_cannot_be_used_for_probe() {
        let mut inbound = InboundSpec {
            tag: "user-lan".to_owned(),
            listen: Ipv4Addr::UNSPECIFIED.into(),
            port: Some(10812),
            protocol: InboundProtocol::Socks,
            sniffing: false,
            probe_only: false,
            probe_credentials: None,
            auth_credentials: Some((SecretRef::from_stored(1), SecretRef::from_stored(2))),
        };
        let values = build_inbounds(
            &[inbound.clone()],
            RuntimePlatform::Windows,
            true,
            &InboundOptions::default(),
            &DummySecrets,
        )
        .unwrap();
        assert_eq!(values[0]["settings"]["auth"], "password");
        assert_eq!(values[0]["settings"]["accounts"][0]["user"], "x");
        assert_eq!(values[0]["settings"]["accounts"][0]["pass"], "x");
        inbound.listen = Ipv4Addr::LOCALHOST.into();
        inbound.probe_only = true;
        inbound.probe_credentials = Some((SecretRef::from_stored(1), SecretRef::from_stored(2)));
        assert!(
            build_inbounds(
                &[inbound],
                RuntimePlatform::Windows,
                true,
                &InboundOptions::default(),
                &DummySecrets,
            )
            .is_err()
        );
    }

    fn hysteria_node(congestion_control: CongestionControl, hop_interval: Option<u16>) -> Node {
        let endpoint = core_ir::Endpoint::new("example.invalid", 443).unwrap();
        let credential_id = core_ir::CredentialId::from_bytes([7; 32]);
        let link = core_ir::LinkOptions {
            transport: Transport::Native,
            security: core_ir::Security::Tls,
            sni: None,
            path_or_service_name: None,
            transport_options: TransportOptions::Native,
            security_options: SecurityOptions::Tls(core_ir::TlsOptions {
                alpn: Vec::new(),
                fingerprint: None,
                allow_insecure: false,
            }),
            final_mask: None,
        };
        let fingerprint = core_ir::Fingerprint::compute(&core_ir::CanonicalNodeKey {
            protocol: Protocol::Hysteria2,
            address: endpoint.address(),
            port: endpoint.port().get(),
            credential_id: credential_id.as_bytes(),
            transport: link.transport,
            security: link.security,
            sni: None,
            path_or_service_name: None,
        })
        .unwrap();
        Node {
            id: NodeId(9),
            display_name: core_ir::DisplayName::new("hysteria").unwrap(),
            endpoint,
            protocol: Protocol::Hysteria2,
            options: ProtocolOptions::Hysteria2(core_ir::Hysteria2Options {
                congestion_control,
                hop_interval_seconds: hop_interval.and_then(NonZeroU16::new),
            }),
            credentials: SecretRef::from_stored(1),
            credential_id,
            link,
            fingerprint,
            state: core_ir::NodeState::Unknown,
        }
    }

    #[test]
    fn missing_primary_or_nested_secret_builds_a_blackhole() {
        let mut node = hysteria_node(CongestionControl::Bbr, None);
        node.credentials = SecretRef::Missing;
        let outbound = build_node_outbound(&node, &DummySecrets).unwrap();
        assert_eq!(outbound["tag"], "node/9");
        assert_eq!(outbound["protocol"], "blackhole");
        node.credentials = SecretRef::from_stored(1);
        node.link.final_mask = Some(vec![FinalMaskOption::UdpSalamander {
            password: SecretRef::Missing,
        }]);
        let outbound = build_node_outbound(&node, &DummySecrets).unwrap();
        assert_eq!(outbound["protocol"], "blackhole");
    }

    #[test]
    #[ignore = "requires PC07_XRAY_BIN pointing to the pinned Xray core"]
    fn pinned_core_accepts_redacted_node_route_as_blackhole() {
        use std::io::Write;
        use std::process::{Command, Stdio};

        let mut node = hysteria_node(CongestionControl::Bbr, None);
        node.credentials = SecretRef::Missing;
        let snapshot = core_ir::validate_snapshot(Snapshot {
            revision: NonZeroU64::new(1).unwrap(),
            nodes: vec![node],
            groups: vec![],
            rules: vec![node_rule(1, 9)],
        })
        .unwrap();
        let context = BuildContext {
            platform: RuntimePlatform::Windows,
            allow_lan: false,
            inbound_options: InboundOptions::default(),
            outbound_defaults: OutboundDefaults::default(),
            inbounds: vec![],
            probe: None,
            geo_labels: BTreeSet::new(),
            scheduling: SchedulingInput::default(),
        };
        let config = build_startup_config(&snapshot, &context, &EmptySecrets).unwrap();
        let selected = config["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|outbound| outbound["tag"] == "pool/node-9/9/1")
            .unwrap();
        assert_eq!(selected["protocol"], "blackhole");
        let mut child = Command::new(std::env::var("PC07_XRAY_BIN").unwrap())
            .args(["run", "-c", "stdin:", "-test"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(&serde_json::to_vec(&config).unwrap())
            .unwrap();
        assert!(child.wait().unwrap().success());
    }

    #[test]
    fn reality_verification_value_is_mapped_to_xray() {
        let mut node = hysteria_node(CongestionControl::Cubic, None);
        node.link.security = core_ir::Security::Reality;
        node.link.security_options = SecurityOptions::Reality(core_ir::RealityOptions {
            public_key: [0; 32],
            short_id: Vec::new(),
            spider_x: None,
            fingerprint: None,
            mldsa65_verify: Some("fixture-verifier".to_owned()),
        });
        let mut stream = json!({});
        build_security_settings(&node, &mut stream).unwrap();
        assert_eq!(
            stream["realitySettings"]["mldsa65Verify"],
            "fixture-verifier"
        );
    }

    #[test]
    fn outbound_defaults_respect_node_fingerprints_and_http_transports() {
        let defaults = OutboundDefaults {
            fingerprint: Some("firefox".to_owned()),
            user_agent: Some("fixture-agent".to_owned()),
            ..Default::default()
        };
        for (security, settings) in [("tls", "tlsSettings"), ("reality", "realitySettings")] {
            for (network, transport) in [
                ("websocket", "wsSettings"),
                ("httpupgrade", "httpupgradeSettings"),
                ("splithttp", "splithttpSettings"),
            ] {
                let mut outbound = json!({"streamSettings": {
                    "security": security, (settings): {}, "network": network, (transport): {}
                }});
                apply_outbound_defaults(&mut outbound, &defaults);
                assert_eq!(
                    outbound["streamSettings"][settings]["fingerprint"],
                    "firefox"
                );
                assert_eq!(
                    outbound["streamSettings"][transport]["headers"]["User-Agent"],
                    "fixture-agent"
                );
                outbound["streamSettings"][settings]["fingerprint"] = json!("chrome");
                outbound["streamSettings"][transport]["headers"] =
                    json!({"user-agent": "node-agent"});
                apply_outbound_defaults(&mut outbound, &defaults);
                assert_eq!(
                    outbound["streamSettings"][settings]["fingerprint"],
                    "chrome"
                );
                assert_eq!(
                    outbound["streamSettings"][transport]["headers"]["user-agent"],
                    "node-agent"
                );
                assert!(
                    outbound["streamSettings"][transport]["headers"]
                        .get("User-Agent")
                        .is_none()
                );
            }
        }
        let mut raw = json!({"protocol": "vless", "streamSettings": {
            "security": "none", "network": "tcp", "rawSettings": {}
        }});
        let before = raw.clone();
        apply_outbound_defaults(&mut raw, &defaults);
        assert_eq!(raw, before);
        let defaults = OutboundDefaults {
            mux_enabled: true,
            mux_concurrency: 8,
            mux_xudp_concurrency: 16,
            ..defaults
        };
        apply_outbound_defaults(&mut raw, &defaults);
        assert_eq!(
            raw["mux"],
            json!({"enabled": true, "concurrency": 8, "xudpConcurrency": 16})
        );
        let mut direct = json!({"tag": "sys/direct", "protocol": "freedom"});
        apply_outbound_defaults(&mut direct, &defaults);
        assert!(direct.get("mux").is_none());
        for protocol in ["wireguard", "masque"] {
            let mut native = json!({"protocol": protocol, "streamSettings": {}});
            apply_outbound_defaults(&mut native, &defaults);
            assert!(native.get("mux").is_none());
        }
    }

    #[test]
    fn reality_fingerprint_falls_back_after_global_defaults() {
        for (global, node, expected) in [
            (None, None, "chrome"),
            (Some(""), None, "chrome"),
            (Some("firefox"), None, "firefox"),
            (Some("firefox"), Some("safari"), "safari"),
        ] {
            let mut outbound = json!({"streamSettings": {
                "security": "reality", "realitySettings": {"fingerprint": node}
            }});
            apply_outbound_defaults(
                &mut outbound,
                &OutboundDefaults {
                    fingerprint: global.map(str::to_owned),
                    ..Default::default()
                },
            );
            assert_eq!(
                outbound["streamSettings"]["realitySettings"]["fingerprint"],
                expected
            );
        }
    }

    #[test]
    fn vision_vless_does_not_inherit_mux() {
        let defaults = OutboundDefaults {
            mux_enabled: true,
            ..Default::default()
        };
        let mut outbound = json!({"protocol": "vless", "settings": {
            "vnext": [{"users": [{"flow": "xtls-rprx-vision"}]}]
        }});
        apply_outbound_defaults(&mut outbound, &defaults);
        assert!(outbound.get("mux").is_none());
        outbound["settings"]["vnext"][0]["users"][0]["flow"] = json!("");
        apply_outbound_defaults(&mut outbound, &defaults);
        assert_eq!(outbound["mux"]["enabled"], true);
    }

    #[test]
    #[ignore = "requires PC07_XRAY_BIN pointing to the pinned Xray core"]
    fn pinned_core_accepts_default_fingerprint_and_user_agent() {
        use std::io::Write;
        use std::process::{Command, Stdio};

        let binary = std::env::var("PC07_XRAY_BIN").unwrap();
        let defaults = OutboundDefaults {
            fingerprint: Some("firefox".to_owned()),
            user_agent: Some("fixture-agent".to_owned()),
            mux_enabled: true,
            mux_concurrency: 8,
            mux_xudp_concurrency: 16,
            ..Default::default()
        };
        for (network, transport) in [
            ("websocket", "wsSettings"),
            ("httpupgrade", "httpupgradeSettings"),
            ("splithttp", "splithttpSettings"),
        ] {
            let mut outbound = json!({
                "tag": "fixture",
                "protocol": "vless",
                "settings": {"vnext": [{
                    "address": "fixture.invalid", "port": 443,
                    "users": [{"id": "fixture-credential", "encryption": "none"}]
                }]},
                "streamSettings": {
                    "security": "tls", "tlsSettings": {},
                    "network": network, (transport): {}
                }
            });
            apply_outbound_defaults(&mut outbound, &defaults);
            let config = json!({"outbounds": [outbound]});
            let mut child = Command::new(&binary)
                .args(["run", "-c", "stdin:", "-test"])
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            child
                .stdin
                .take()
                .unwrap()
                .write_all(&serde_json::to_vec(&config).unwrap())
                .unwrap();
            assert!(
                child.wait().unwrap().success(),
                "core rejected {network} defaults"
            );
        }
    }

    fn masque_node() -> Node {
        let mut node = hysteria_node(CongestionControl::Bbr, None);
        node.protocol = Protocol::Masque;
        node.options = ProtocolOptions::Masque(core_ir::MasqueOptions {
            congestion_control: CongestionControl::Bbr,
            authentication: MasqueAuthentication::Basic {
                user: SecretRef::from_stored(1),
                pass: SecretRef::from_stored(2),
            },
            remote_dns: Vec::new(),
        });
        node.link.sni = Some("example.invalid".to_owned());
        node
    }

    fn node_rule(id: u64, node: u64) -> core_ir::RoutingRule {
        core_ir::RoutingRule {
            id: core_ir::RuleId(id),
            enabled: true,
            when: core_ir::Match {
                networks: vec![core_ir::Network::Tcp],
                ..core_ir::Match::default()
            },
            action: Action::Node(NodeId(node)),
        }
    }

    #[test]
    fn system_outbounds_place_blackhole_before_freedom() {
        let outbounds = system_outbounds();
        assert_eq!(outbounds[0]["tag"], "sys/reject");
        assert_eq!(outbounds[0]["protocol"], "blackhole");
        assert_eq!(outbounds[0]["settings"]["response"]["type"], "none");
        assert_eq!(outbounds[1]["tag"], "sys/direct");
        assert_eq!(outbounds[1]["protocol"], "freedom");
        assert_eq!(outbounds[1]["settings"]["domainStrategy"], "AsIs");
    }

    #[test]
    fn masque_dns_family_requires_at_least_one_match() {
        let ipv4: IpAddr = "192.0.2.1".parse().unwrap();
        let ipv6: IpAddr = "2001:db8::1".parse().unwrap();
        assert!(masque_dns_family_matches(&[ipv4], &[ipv6, ipv4]));
        assert!(masque_dns_family_matches(&[ipv6], &[ipv6]));
        assert!(!masque_dns_family_matches(&[ipv4], &[ipv6]));
        assert!(!masque_dns_family_matches(&[], &[ipv4]));
        assert!(!masque_dns_family_matches(&[ipv4], &[]));
    }

    #[test]
    fn wireguard_secrets_require_a_32_byte_encoded_key() {
        assert!(valid_wireguard_key(&"ab".repeat(32)));
        assert!(valid_wireguard_key(&format!("{}=", "A".repeat(43))));
        assert!(valid_wireguard_key(&"A".repeat(43)));
        assert!(!valid_wireguard_key(&"A".repeat(42)));
        assert!(!valid_wireguard_key(&format!("{}B", "A".repeat(42))));
        assert!(!valid_wireguard_key(&format!("{}==", "A".repeat(43))));
        assert!(!valid_wireguard_key(&format!("+-{}", "A".repeat(41))));
        assert!(!valid_wireguard_key(&"z".repeat(64)));
    }

    #[test]
    fn finalmask_password_limits_apply_after_secret_lookup() {
        struct TestSecrets(Vec<u8>);
        impl SecretStore for TestSecrets {
            type Error = ();

            fn put(&mut self, _: &[u8]) -> Result<SecretRef, Self::Error> {
                Err(())
            }

            fn with_secret<T>(
                &self,
                _: SecretRef,
                f: impl FnOnce(&[u8]) -> T,
            ) -> Result<T, Self::Error> {
                Ok(f(&self.0))
            }
        }
        let node = hysteria_node(CongestionControl::Bbr, None);
        let mkcp = [FinalMaskOption::UdpMkcpAes128Gcm {
            password: SecretRef::from_stored(1),
        }];
        let salamander = [FinalMaskOption::UdpSalamander {
            password: SecretRef::from_stored(1),
        }];
        for (size, permitted) in [(0, false), (1, true), (256, true), (257, false)] {
            assert_eq!(
                build_final_masks(&node, &mkcp, &TestSecrets(vec![b'x'; size])).is_ok(),
                permitted
            );
        }
        for (size, permitted) in [(3, false), (4, true), (256, true), (257, false)] {
            assert_eq!(
                build_final_masks(&node, &salamander, &TestSecrets(vec![b'x'; size])).is_ok(),
                permitted
            );
        }
    }

    #[test]
    fn hysteria2_bbr_uses_the_pinned_quic_params_mapping() {
        let outbound =
            build_node_outbound(&hysteria_node(CongestionControl::Bbr, None), &DummySecrets)
                .unwrap();
        assert_eq!(outbound["protocol"], "hysteria");
        assert_eq!(
            outbound["settings"],
            json!({
                "version": 2,
                "address": "example.invalid",
                "port": 443
            })
        );
        assert_eq!(
            outbound["streamSettings"]["finalmask"]["quicParams"],
            json!({
                "congestion": "bbr",
                "bbrProfile": "standard"
            })
        );
        assert_eq!(outbound["streamSettings"]["network"], "hysteria");
        assert_eq!(outbound["streamSettings"]["hysteriaSettings"]["version"], 2);
        assert_eq!(outbound["streamSettings"]["hysteriaSettings"]["auth"], "x");
    }

    #[test]
    fn hysteria2_final_mask_is_preserved() {
        let mut node = hysteria_node(CongestionControl::Bbr, None);
        node.link.final_mask = Some(vec![FinalMaskOption::TcpFragment {
            packets: FragmentPackets::All,
            length: core_ir::MaskRange { from: 1, to: 2 },
            delay: core_ir::MaskRange { from: 0, to: 0 },
            max_split: core_ir::MaskRange { from: 1, to: 1 },
        }]);
        let outbound = build_node_outbound(&node, &DummySecrets).unwrap();
        let masks = outbound["streamSettings"]["finalmask"]["tcp"]
            .as_array()
            .unwrap();
        assert_eq!(masks.len(), 1);
        assert_eq!(masks[0]["type"], "fragment");
    }

    #[test]
    fn hysteria2_rejects_unmapped_congestion_and_hop_fields() {
        for (congestion, hop, field) in [
            (CongestionControl::Cubic, None, "congestion_control"),
            (CongestionControl::Brutal, None, "congestion_control"),
            (CongestionControl::Bbr, Some(1), "hop_interval_seconds"),
        ] {
            let error = build_node_outbound(&hysteria_node(congestion, hop), &DummySecrets)
                .expect_err("unmappable Hysteria2 option must be rejected");
            assert!(matches!(
                &error,
                BuildError::UnsupportedConfiguration(NodeId(9), actual) if *actual == field
            ));
            assert_eq!(
                error.to_string(),
                format!("node 9: unsupported field {field}")
            );
        }
    }

    #[test]
    fn hysteria2_tls_security_is_preserved() {
        let outbound =
            build_node_outbound(&hysteria_node(CongestionControl::Bbr, None), &DummySecrets)
                .unwrap();
        assert_eq!(outbound["streamSettings"]["security"], "tls");
        assert!(
            outbound["streamSettings"]["tlsSettings"]
                .get("allowInsecure")
                .is_none()
        );
    }

    #[test]
    fn native_protocol_streams_have_only_allowed_keys() {
        for (node, expected) in [
            (
                hysteria_node(CongestionControl::Bbr, None),
                vec![
                    "finalmask",
                    "hysteriaSettings",
                    "network",
                    "security",
                    "tlsSettings",
                ],
            ),
            (
                masque_node(),
                vec!["masqueSettings", "network", "security", "tlsSettings"],
            ),
        ] {
            let outbound = build_node_outbound(&node, &DummySecrets).unwrap();
            let keys = outbound["streamSettings"]
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect::<BTreeSet<_>>();
            assert_eq!(keys, expected.into_iter().collect());
        }
    }

    #[test]
    fn native_protocols_reject_non_native_transport_options() {
        for mut node in [hysteria_node(CongestionControl::Bbr, None), masque_node()] {
            for (transport, options) in [
                (
                    Transport::WebSocket,
                    TransportOptions::WebSocket {
                        max_early_data: 0,
                        early_data_header: None,
                    },
                ),
                (
                    Transport::XHttp,
                    TransportOptions::XHttp {
                        mode: core_ir::XHttpMode::Auto,
                        keep_alive_period_ms: None,
                    },
                ),
                (Transport::HttpUpgrade, TransportOptions::HttpUpgrade),
                (
                    Transport::Grpc,
                    TransportOptions::Grpc { multi_mode: false },
                ),
                (Transport::Native, TransportOptions::Raw),
            ] {
                node.link.transport = transport;
                node.link.transport_options = options;
                let error = build_node_outbound(&node, &DummySecrets).unwrap_err();
                assert!(matches!(
                    error,
                    BuildError::UnsupportedConfiguration(NodeId(9), "non-native-transport")
                ));
                assert_eq!(
                    error.to_string(),
                    "node 9: unsupported field non-native-transport"
                );
            }
        }
    }

    #[test]
    fn allow_insecure_is_rejected_without_rewriting() {
        for mut node in [hysteria_node(CongestionControl::Bbr, None), masque_node()] {
            let SecurityOptions::Tls(options) = &mut node.link.security_options else {
                panic!("expected TLS");
            };
            options.allow_insecure = true;
            let error = build_node_outbound(&node, &DummySecrets).unwrap_err();
            assert!(matches!(
                error,
                BuildError::UnsupportedConfiguration(NodeId(9), "allow_insecure")
            ));
            assert_eq!(
                error.to_string(),
                "node 9: unsupported field allow_insecure"
            );
        }
        for options in [
            ProtocolOptions::Trojan,
            ProtocolOptions::Vless(core_ir::VlessOptions {
                flow: VlessFlow::None,
                encryption: VlessEncryption::None,
            }),
        ] {
            let mut node = hysteria_node(CongestionControl::Bbr, None);
            node.protocol = options.protocol();
            node.options = options;
            let SecurityOptions::Tls(options) = &mut node.link.security_options else {
                panic!("expected TLS");
            };
            options.allow_insecure = true;
            let error = build_node_outbound(&node, &DummySecrets).unwrap_err();
            assert!(matches!(
                error,
                BuildError::UnsupportedConfiguration(NodeId(9), "allow_insecure")
            ));
            assert_eq!(
                error.to_string(),
                "node 9: unsupported field allow_insecure"
            );
        }
    }

    #[test]
    fn masque_requires_tls_and_rejects_finalmask() {
        let mut node = masque_node();
        for (security, options, field) in [
            (
                core_ir::Security::None,
                SecurityOptions::None,
                "masque-none-security",
            ),
            (
                core_ir::Security::Reality,
                SecurityOptions::Reality(core_ir::RealityOptions {
                    public_key: [0; 32],
                    short_id: Vec::new(),
                    spider_x: None,
                    fingerprint: None,
                    mldsa65_verify: None,
                }),
                "masque-reality-unsupported",
            ),
        ] {
            node.link.security = security;
            node.link.security_options = options;
            let error = build_node_outbound(&node, &DummySecrets).unwrap_err();
            assert!(matches!(
                &error,
                BuildError::UnsupportedConfiguration(NodeId(9), actual) if *actual == field
            ));
            assert_eq!(
                error.to_string(),
                format!("node 9: unsupported field {field}")
            );
        }
        let mut node = masque_node();
        node.link.final_mask = Some(vec![FinalMaskOption::None]);
        let error = build_node_outbound(&node, &DummySecrets).unwrap_err();
        assert!(matches!(
            error,
            BuildError::UnsupportedConfiguration(NodeId(9), "masque-finalmask-unsupported")
        ));
        assert_eq!(
            error.to_string(),
            "node 9: unsupported field masque-finalmask-unsupported"
        );
    }

    #[test]
    fn masque_path_is_validated_and_default_is_omitted() {
        let mut node = masque_node();
        let default = build_node_outbound(&node, &DummySecrets).unwrap();
        assert!(
            default["streamSettings"]["masqueSettings"]
                .get("path")
                .is_none()
        );
        assert_eq!(
            default["streamSettings"]["tlsSettings"]["serverName"],
            "example.invalid"
        );
        node.link.path_or_service_name = Some(String::new());
        let empty = build_node_outbound(&node, &DummySecrets).unwrap();
        assert!(
            empty["streamSettings"]["masqueSettings"]
                .get("path")
                .is_none()
        );
        for valid in ["/".to_owned(), format!("/{}", "a".repeat(2047))] {
            node.link.path_or_service_name = Some(valid.clone());
            let outbound = build_node_outbound(&node, &DummySecrets).unwrap();
            assert_eq!(outbound["streamSettings"]["masqueSettings"]["path"], valid);
        }
        for invalid in [
            "relative".to_owned(),
            "/with space".to_owned(),
            "/fragment#x".to_owned(),
            "/é".to_owned(),
            format!("/{}", "a".repeat(2048)),
        ] {
            node.link.path_or_service_name = Some(invalid);
            let error = build_node_outbound(&node, &DummySecrets).unwrap_err();
            assert!(matches!(
                error,
                BuildError::UnsupportedConfiguration(NodeId(9), "masque-path")
            ));
            assert_eq!(error.to_string(), "node 9: unsupported field masque-path");
        }
    }

    #[test]
    fn hysteria2_none_security_is_rejected() {
        let mut node = hysteria_node(CongestionControl::Bbr, None);
        node.link.security = core_ir::Security::None;
        node.link.security_options = SecurityOptions::None;
        let error = build_node_outbound(&node, &DummySecrets).unwrap_err();
        assert!(matches!(
            &error,
            BuildError::UnsupportedConfiguration(NodeId(9), "security")
        ));
        assert_eq!(error.to_string(), "node 9: unsupported field security");
    }

    #[test]
    fn hysteria2_reality_security_is_rejected() {
        let mut node = hysteria_node(CongestionControl::Bbr, None);
        node.link.security = core_ir::Security::Reality;
        node.link.security_options = SecurityOptions::Reality(core_ir::RealityOptions {
            public_key: [0; 32],
            short_id: Vec::new(),
            spider_x: None,
            fingerprint: None,
            mldsa65_verify: None,
        });
        let error = build_node_outbound(&node, &DummySecrets).unwrap_err();
        assert!(matches!(
            &error,
            BuildError::UnsupportedConfiguration(NodeId(9), "security")
        ));
        assert_eq!(error.to_string(), "node 9: unsupported field security");
    }

    #[test]
    fn websocket_early_data_uses_path_query_without_duplicate_keys() {
        let mut node = hysteria_node(CongestionControl::Bbr, None);
        node.link.transport = Transport::WebSocket;
        node.link.transport_options = TransportOptions::WebSocket {
            max_early_data: 0,
            early_data_header: None,
        };
        let settings = build_stream_settings(&node, &DummySecrets).unwrap();
        assert!(settings["wsSettings"].get("path").is_none());
        assert!(settings["wsSettings"].get("ed").is_none());
        assert!(settings["wsSettings"].get("earlyDataHeaderName").is_none());

        node.link.transport_options = TransportOptions::WebSocket {
            max_early_data: 2048,
            early_data_header: None,
        };
        let settings = build_stream_settings(&node, &DummySecrets).unwrap();
        assert_eq!(settings["wsSettings"]["path"], "/?ed=2048");
        assert!(settings["wsSettings"].get("ed").is_none());

        node.link.path_or_service_name = Some("/ws?a=1&ed=17&e%64=3&b=2#frag".to_owned());
        let settings = build_stream_settings(&node, &DummySecrets).unwrap();
        assert_eq!(settings["wsSettings"]["path"], "/ws?a=1&b=2&ed=2048#frag");
    }

    #[test]
    fn websocket_custom_early_data_header_is_rejected() {
        let mut node = hysteria_node(CongestionControl::Bbr, None);
        node.link.transport = Transport::WebSocket;
        node.link.transport_options = TransportOptions::WebSocket {
            max_early_data: 2048,
            early_data_header: Some("example".to_owned()),
        };
        let error = build_stream_settings(&node, &DummySecrets).unwrap_err();
        assert!(matches!(
            &error,
            BuildError::UnsupportedConfiguration(NodeId(9), "early_data_header")
        ));
        assert_eq!(
            error.to_string(),
            "node 9: unsupported field early_data_header"
        );
    }

    #[test]
    fn xhttp_keep_alive_is_mapped_to_whole_seconds() {
        let mut node = hysteria_node(CongestionControl::Bbr, None);
        node.link.transport = Transport::XHttp;
        for (millis, expected) in [
            (0, None),
            (1500, Some(1)),
            (2000, Some(2)),
            (30000, Some(30)),
        ] {
            node.link.transport_options = TransportOptions::XHttp {
                mode: core_ir::XHttpMode::Auto,
                keep_alive_period_ms: Some(millis),
            };
            let settings = build_stream_settings(&node, &DummySecrets).unwrap();
            let split = &settings["splithttpSettings"];
            assert!(split.get("keepAlivePeriod").is_none());
            match expected {
                Some(seconds) => assert_eq!(split["xmux"]["hKeepAlivePeriod"], seconds),
                None => assert!(split.get("xmux").is_none()),
            }
        }
        node.link.transport_options = TransportOptions::XHttp {
            mode: core_ir::XHttpMode::Auto,
            keep_alive_period_ms: Some(500),
        };
        let error = build_stream_settings(&node, &DummySecrets).unwrap_err();
        assert!(matches!(
            &error,
            BuildError::UnsupportedConfiguration(NodeId(9), "keep_alive_period_ms")
        ));
        assert_eq!(
            error.to_string(),
            "node 9: unsupported field keep_alive_period_ms"
        );
    }

    #[test]
    fn hysteria2_complete_startup_fixture() {
        let snapshot = core_ir::validate_snapshot(Snapshot {
            revision: NonZeroU64::new(1).unwrap(),
            nodes: vec![hysteria_node(CongestionControl::Bbr, None)],
            groups: Vec::new(),
            rules: vec![node_rule(1, 9)],
        })
        .unwrap();
        let context = BuildContext {
            platform: RuntimePlatform::Linux,
            allow_lan: false,
            inbound_options: Default::default(),
            outbound_defaults: Default::default(),
            inbounds: vec![InboundSpec {
                tag: "local-socks".to_owned(),
                listen: "127.0.0.1".parse().unwrap(),
                port: Some(19090),
                protocol: InboundProtocol::Socks,
                sniffing: false,
                probe_only: false,
                probe_credentials: None,
                auth_credentials: None,
            }],
            probe: None,
            geo_labels: BTreeSet::new(),
            scheduling: SchedulingInput::default(),
        };
        let config = build_startup_config(&snapshot, &context, &EmptySecrets).unwrap();
        assert_eq!(config["outbounds"][0]["tag"], "sys/reject");
        assert_eq!(config["outbounds"][2]["streamSettings"]["security"], "tls");
        println!("PC07_CORE_CONFIG={config}");
    }

    #[test]
    fn tun_inbound_is_platform_gated_and_requires_route_only_sniffing() {
        let inbound = |sniffing| InboundSpec {
            tag: "tun".to_owned(),
            listen: "127.0.0.1".parse().unwrap(),
            port: None,
            protocol: InboundProtocol::Tun,
            sniffing,
            probe_only: false,
            probe_credentials: None,
            auth_credentials: None,
        };
        assert!(matches!(
            build_inbounds(
                &[inbound(true)],
                RuntimePlatform::Windows,
                false,
                &InboundOptions::default(),
                &DummySecrets
            ),
            Err(BuildError::InvalidInbound("tun-unsupported"))
        ));
        assert!(matches!(
            build_inbounds(
                &[inbound(false)],
                RuntimePlatform::Linux,
                false,
                &InboundOptions::default(),
                &DummySecrets
            ),
            Err(BuildError::InvalidInbound("tun-sniffing-or-port"))
        ));
        let built = build_inbounds(
            &[inbound(true)],
            RuntimePlatform::Android,
            false,
            &InboundOptions::default(),
            &DummySecrets,
        )
        .expect("TUN with route-only sniffing is supported on Android");
        assert_eq!(built[0]["protocol"], "tun");
        assert_eq!(built[0]["sniffing"]["routeOnly"], true);
    }

    #[test]
    fn lan_listeners_require_explicit_permission_and_never_include_probe() {
        let inbound = |listen, probe_only| InboundSpec {
            tag: "fixture".to_owned(),
            listen,
            port: Some(10810),
            protocol: InboundProtocol::Socks,
            sniffing: false,
            probe_only,
            probe_credentials: None,
            auth_credentials: None,
        };
        let lan = Ipv4Addr::UNSPECIFIED.into();
        assert!(matches!(
            build_inbounds(
                &[inbound(lan, false)],
                RuntimePlatform::Windows,
                false,
                &InboundOptions::default(),
                &DummySecrets
            ),
            Err(BuildError::InvalidInbound("listener"))
        ));
        let built = build_inbounds(
            &[inbound(lan, false)],
            RuntimePlatform::Windows,
            true,
            &InboundOptions::default(),
            &DummySecrets,
        )
        .unwrap();
        assert_eq!(built[0]["listen"], "0.0.0.0");
        assert!(matches!(
            build_inbounds(
                &[inbound(lan, true)],
                RuntimePlatform::Windows,
                true,
                &InboundOptions::default(),
                &DummySecrets
            ),
            Err(BuildError::InvalidInbound("listener"))
        ));
        assert!(matches!(
            build_inbounds(
                &[inbound(Ipv6Addr::UNSPECIFIED.into(), false)],
                RuntimePlatform::Windows,
                true,
                &InboundOptions::default(),
                &DummySecrets
            ),
            Err(BuildError::InvalidInbound("listener"))
        ));
    }

    #[test]
    fn socks_udp_and_sniffing_options_apply_only_to_business_inbound() {
        let business = InboundSpec {
            tag: "business".to_owned(),
            listen: Ipv4Addr::LOCALHOST.into(),
            port: Some(10810),
            protocol: InboundProtocol::Socks,
            sniffing: true,
            probe_only: false,
            probe_credentials: None,
            auth_credentials: None,
        };
        let probe = InboundSpec {
            tag: "probe-socks".to_owned(),
            listen: Ipv4Addr::LOCALHOST.into(),
            port: Some(10811),
            protocol: InboundProtocol::Socks,
            sniffing: false,
            probe_only: true,
            probe_credentials: Some((SecretRef::from_stored(1), SecretRef::from_stored(2))),
            auth_credentials: None,
        };
        let options = InboundOptions {
            enable_udp: true,
            sniff_dest_override: vec![SniffProtocol::Http, SniffProtocol::Quic],
            sniff_route_only: true,
        };
        let built = build_inbounds(
            &[business.clone(), probe],
            RuntimePlatform::Windows,
            false,
            &options,
            &DummySecrets,
        )
        .unwrap();
        assert_eq!(built[0]["settings"]["udp"], true);
        assert_eq!(built[1]["settings"]["udp"], false);
        assert_eq!(
            built[0]["sniffing"]["destOverride"],
            json!(["http", "quic"])
        );
        assert_eq!(built[0]["sniffing"]["routeOnly"], true);
        let invalid = InboundOptions {
            enable_udp: false,
            sniff_dest_override: vec![SniffProtocol::BitTorrent],
            sniff_route_only: false,
        };
        assert!(matches!(
            build_inbounds(
                &[business],
                RuntimePlatform::Windows,
                false,
                &invalid,
                &DummySecrets
            ),
            Err(BuildError::InvalidInbound("sniff-destination"))
        ));
    }

    #[test]
    fn probe_inbound_requires_isolated_probe_target() {
        let snapshot = core_ir::validate_snapshot(Snapshot {
            revision: NonZeroU64::new(1).unwrap(),
            nodes: vec![hysteria_node(CongestionControl::Bbr, None)],
            groups: Vec::new(),
            rules: Vec::new(),
        })
        .unwrap();
        let inbound = InboundSpec {
            tag: "probe-socks".to_owned(),
            listen: "127.0.0.1".parse().unwrap(),
            port: Some(19090),
            protocol: InboundProtocol::Socks,
            sniffing: false,
            probe_only: true,
            probe_credentials: Some((SecretRef::from_stored(20), SecretRef::from_stored(21))),
            auth_credentials: None,
        };
        let context = BuildContext {
            platform: RuntimePlatform::Linux,
            allow_lan: false,
            inbound_options: Default::default(),
            outbound_defaults: Default::default(),
            inbounds: vec![inbound],
            probe: None,
            geo_labels: BTreeSet::new(),
            scheduling: SchedulingInput::default(),
        };
        let no_routes = build_startup_config(&snapshot, &context, &DummySecrets).unwrap();
        assert_eq!(
            no_routes["inbounds"][0]["settings"]["accounts"]
                .as_array()
                .unwrap()
                .len(),
            PROBE_SLOT_LIMIT
        );
        assert!(no_routes["routing"]["rules"].as_array().unwrap().is_empty());

        let context = BuildContext {
            platform: RuntimePlatform::Linux,
            allow_lan: false,
            inbound_options: Default::default(),
            outbound_defaults: Default::default(),
            inbounds: context.inbounds,
            probe: Some(ProbeSpec {
                inbound_tag: "probe-socks".to_owned(),
                node_id: NodeId(9),
            }),
            geo_labels: BTreeSet::new(),
            scheduling: SchedulingInput::default(),
        };
        let config = build_startup_config(&snapshot, &context, &DummySecrets).unwrap();
        let outbounds = config["outbounds"].as_array().unwrap();
        assert_eq!(outbounds[0]["tag"], "sys/reject");
        assert_eq!(outbounds.len(), 3);
        assert!(
            outbounds
                .iter()
                .any(|outbound| outbound["tag"] == "probe/9/1")
        );
        assert_eq!(
            config["routing"]["rules"][0]["inboundTag"][0],
            "probe-socks"
        );
        assert_eq!(config["routing"]["rules"][0]["user"][0], "x/0");
        assert_eq!(config["routing"]["rules"][0]["outboundTag"], "probe/9/1");
    }

    fn test_group(id: u64, strategy: core_ir::Strategy) -> ProxyGroup {
        ProxyGroup {
            id: GroupId(id),
            name: format!("group-{id}"),
            strategy,
            members: vec![core_ir::Member::Node(NodeId(9))],
        }
    }

    #[test]
    fn round_robin_empty_pool_defaults_to_reject_not_direct() {
        let snapshot = Snapshot {
            revision: NonZeroU64::new(7).unwrap(),
            nodes: vec![hysteria_node(CongestionControl::Bbr, None)],
            groups: vec![test_group(3, core_ir::Strategy::RoundRobin)],
            rules: Vec::new(),
        };
        let mut outbounds = system_outbounds().to_vec();
        let balancers = build_group_outbounds(
            &snapshot,
            &SchedulingInput::default(),
            &DummySecrets,
            &mut outbounds,
        )
        .unwrap();
        assert_eq!(outbounds[0]["tag"], "sys/reject");
        assert_eq!(balancers[0]["selector"], json!(["pool/3/"]));
        assert_eq!(balancers[0]["fallbackTag"], "");
        assert_eq!(balancers[0]["strategy"]["type"], "roundrobin");
        assert!(
            !outbounds
                .iter()
                .any(|outbound| { outbound["tag"].as_str().unwrap().starts_with("pool/3/") })
        );
    }

    #[test]
    fn round_robin_empty_pool_startup_fixture() {
        let snapshot = core_ir::validate_snapshot(Snapshot {
            revision: NonZeroU64::new(7).unwrap(),
            nodes: vec![hysteria_node(CongestionControl::Bbr, None)],
            groups: vec![test_group(3, core_ir::Strategy::RoundRobin)],
            rules: vec![core_ir::RoutingRule {
                id: core_ir::RuleId(1),
                enabled: true,
                when: core_ir::Match {
                    networks: vec![core_ir::Network::Tcp],
                    ..core_ir::Match::default()
                },
                action: Action::Group(GroupId(3)),
            }],
        })
        .unwrap();
        let context = BuildContext {
            platform: RuntimePlatform::Linux,
            allow_lan: false,
            inbound_options: Default::default(),
            outbound_defaults: Default::default(),
            inbounds: vec![InboundSpec {
                tag: "local-socks".to_owned(),
                listen: Ipv4Addr::LOCALHOST.into(),
                port: Some(19090),
                protocol: InboundProtocol::Socks,
                sniffing: false,
                probe_only: false,
                probe_credentials: None,
                auth_credentials: None,
            }],
            probe: None,
            geo_labels: BTreeSet::new(),
            scheduling: SchedulingInput::default(),
        };
        let config = build_startup_config(&snapshot, &context, &DummySecrets).unwrap();
        println!("PC07_EMPTY_RR_CONFIG={config}");
    }

    #[test]
    fn failover_single_candidate_startup_fixture() {
        let mut rule = node_rule(1, 9);
        rule.action = Action::Group(GroupId(3));
        let snapshot = core_ir::validate_snapshot(Snapshot {
            revision: NonZeroU64::new(1).unwrap(),
            nodes: vec![hysteria_node(CongestionControl::Bbr, None)],
            groups: vec![test_group(3, core_ir::Strategy::Failover)],
            rules: vec![rule],
        })
        .unwrap();
        let context = BuildContext {
            platform: RuntimePlatform::Linux,
            allow_lan: false,
            inbound_options: Default::default(),
            outbound_defaults: Default::default(),
            inbounds: vec![InboundSpec {
                tag: "local-socks".to_owned(),
                listen: Ipv4Addr::LOCALHOST.into(),
                port: Some(19090),
                protocol: InboundProtocol::Socks,
                sniffing: false,
                probe_only: false,
                probe_credentials: None,
                auth_credentials: None,
            }],
            probe: None,
            geo_labels: BTreeSet::new(),
            scheduling: SchedulingInput {
                failover_winner: BTreeMap::from([(GroupId(3), NodeId(9))]),
                ..SchedulingInput::default()
            },
        };
        let config = build_startup_config(&snapshot, &context, &EmptySecrets).unwrap();
        println!("PC07_FAILOVER_CONFIG={config}");
    }

    #[test]
    fn scheduled_group_selectors_isolate_pools_and_probe() {
        let make_node = |id| {
            let mut node = hysteria_node(CongestionControl::Bbr, None);
            node.id = NodeId(id);
            node
        };
        let snapshot = Snapshot {
            revision: NonZeroU64::new(7).unwrap(),
            nodes: vec![make_node(1), make_node(2), make_node(10)],
            groups: vec![
                ProxyGroup {
                    id: GroupId(1),
                    name: "one".to_owned(),
                    strategy: core_ir::Strategy::RoundRobin,
                    members: vec![
                        core_ir::Member::Node(NodeId(1)),
                        core_ir::Member::Node(NodeId(2)),
                    ],
                },
                ProxyGroup {
                    id: GroupId(2),
                    name: "two".to_owned(),
                    strategy: core_ir::Strategy::RoundRobin,
                    members: vec![core_ir::Member::Node(NodeId(10))],
                },
            ],
            rules: Vec::new(),
        };
        let scheduling = SchedulingInput {
            rr_active: BTreeMap::from([
                (GroupId(1), vec![NodeId(1), NodeId(2)]),
                (GroupId(2), vec![NodeId(10)]),
            ]),
            failover_winner: BTreeMap::new(),
        };
        let mut outbounds = system_outbounds().to_vec();
        let balancers =
            build_group_outbounds(&snapshot, &scheduling, &DummySecrets, &mut outbounds).unwrap();
        assert_eq!(balancers[0]["selector"], json!(["pool/1/"]));
        assert_eq!(balancers[1]["selector"], json!(["pool/2/"]));
        assert_eq!(balancers[1]["fallbackTag"], "");
        assert_eq!(balancers[1]["strategy"]["type"], "roundrobin");
        assert_eq!(outbounds[2]["tag"], "pool/1/1/7");
        assert_eq!(outbounds[3]["tag"], "pool/1/2/7");
        assert_eq!(outbounds[4]["tag"], "pool/2/10/7");
        let selector = balancers[0]["selector"][0].as_str().unwrap();
        assert!(!outbounds[4]["tag"].as_str().unwrap().starts_with(selector));
        assert!(!probe_outbound_tag(NodeId(9), 7).starts_with(selector));
        assert!(!"pool/node-9/9/7".starts_with(selector));
    }

    #[test]
    fn rr_active_input_is_not_filtered_by_persisted_node_state() {
        let mut node = hysteria_node(CongestionControl::Bbr, None);
        node.state = core_ir::NodeState::Isolated;
        let snapshot = Snapshot {
            revision: NonZeroU64::new(7).unwrap(),
            nodes: vec![node],
            groups: vec![test_group(3, core_ir::Strategy::RoundRobin)],
            rules: Vec::new(),
        };
        let scheduling = SchedulingInput {
            rr_active: BTreeMap::from([(GroupId(3), vec![NodeId(9)])]),
            ..SchedulingInput::default()
        };
        let mut outbounds = system_outbounds().to_vec();
        let balancers =
            build_group_outbounds(&snapshot, &scheduling, &DummySecrets, &mut outbounds).unwrap();
        assert_eq!(outbounds[2]["tag"], "pool/3/9/7");
        assert_eq!(balancers[0]["selector"], json!(["pool/3/"]));
        assert_eq!(balancers[0]["strategy"]["type"], "roundrobin");
    }

    #[test]
    fn single_node_balancers_are_isolated_and_deduplicated() {
        let make_node = |id| {
            let mut node = hysteria_node(CongestionControl::Bbr, None);
            node.id = NodeId(id);
            node
        };
        let snapshot = Snapshot {
            revision: NonZeroU64::new(7).unwrap(),
            nodes: vec![make_node(1), make_node(5), make_node(10)],
            groups: vec![ProxyGroup {
                id: GroupId(5),
                name: "five".to_owned(),
                strategy: core_ir::Strategy::RoundRobin,
                members: vec![core_ir::Member::Node(NodeId(5))],
            }],
            rules: vec![
                node_rule(1, 1),
                node_rule(2, 1),
                node_rule(3, 10),
                node_rule(4, 5),
            ],
        };
        let scheduling = SchedulingInput {
            rr_active: BTreeMap::from([(GroupId(5), vec![NodeId(5)])]),
            ..SchedulingInput::default()
        };
        let mut outbounds = system_outbounds().to_vec();
        let mut balancers =
            build_group_outbounds(&snapshot, &scheduling, &DummySecrets, &mut outbounds).unwrap();
        build_single_node_outbounds(&snapshot, &DummySecrets, &mut outbounds, &mut balancers)
            .unwrap();
        let candidates = |prefix: &str| {
            outbounds
                .iter()
                .filter_map(|outbound| outbound["tag"].as_str())
                .filter(|tag| tag.starts_with(prefix))
                .collect::<Vec<_>>()
        };
        assert_eq!(candidates("pool/node-1/"), vec!["pool/node-1/1/7"]);
        assert_eq!(candidates("pool/node-10/"), vec!["pool/node-10/10/7"]);
        assert_eq!(candidates("pool/5/"), vec!["pool/5/5/7"]);
        assert_eq!(candidates("pool/node-5/"), vec!["pool/node-5/5/7"]);
        assert_eq!(
            balancers
                .iter()
                .filter(|balancer| balancer["tag"] == "pool/group/node-1")
                .count(),
            1
        );
        let single = balancers
            .iter()
            .find(|balancer| balancer["tag"] == "pool/group/node-1")
            .unwrap();
        assert_eq!(single["strategy"]["type"], "roundrobin");
        assert_eq!(single["fallbackTag"], "");
        for balancer in &balancers {
            let selector = balancer["selector"][0].as_str().unwrap();
            assert!(!probe_outbound_tag(NodeId(5), 7).starts_with(selector));
        }
        let context = BuildContext {
            platform: RuntimePlatform::Linux,
            allow_lan: false,
            inbound_options: Default::default(),
            outbound_defaults: Default::default(),
            inbounds: vec![],
            probe: None,
            geo_labels: BTreeSet::new(),
            scheduling,
        };
        let rules = build_routing(&snapshot, &context).unwrap();
        assert_eq!(rules[0]["balancerTag"], "pool/group/node-1");
        assert_eq!(rules[1]["balancerTag"], "pool/group/node-1");
        assert!(rules[0].get("outboundTag").is_none());
        validate_generated_routing(&outbounds, &balancers, &rules).unwrap();
    }

    #[test]
    fn all_balancers_have_empty_fallback_and_isolated_direct_node_is_retained() {
        let mut node = hysteria_node(CongestionControl::Bbr, None);
        node.state = core_ir::NodeState::Isolated;
        let snapshot = core_ir::validate_snapshot(Snapshot {
            revision: NonZeroU64::new(7).unwrap(),
            nodes: vec![node],
            groups: vec![
                test_group(3, core_ir::Strategy::RoundRobin),
                test_group(4, core_ir::Strategy::Failover),
                test_group(
                    5,
                    core_ir::Strategy::LowestLatency {
                        tolerance: std::time::Duration::from_secs(1),
                    },
                ),
            ],
            rules: vec![node_rule(1, 9)],
        })
        .unwrap();
        let context = BuildContext {
            platform: RuntimePlatform::Linux,
            allow_lan: false,
            inbound_options: Default::default(),
            outbound_defaults: Default::default(),
            inbounds: Vec::new(),
            probe: None,
            geo_labels: BTreeSet::new(),
            scheduling: SchedulingInput {
                rr_active: BTreeMap::from([(GroupId(3), vec![NodeId(9)])]),
                failover_winner: BTreeMap::from([(GroupId(4), NodeId(9)), (GroupId(5), NodeId(9))]),
            },
        };
        let config = build_startup_config(&snapshot, &context, &DummySecrets).unwrap();
        let outbounds = config["outbounds"].as_array().unwrap();
        let balancers = config["routing"]["balancers"].as_array().unwrap();
        assert_eq!(outbounds[0]["tag"], "sys/reject");
        assert_eq!(balancers.len(), 4);
        assert!(
            balancers
                .iter()
                .all(|balancer| balancer["fallbackTag"] == "")
        );
        assert!(
            outbounds
                .iter()
                .any(|outbound| outbound["tag"] == "pool/node-9/9/7")
        );
        let single = balancers
            .iter()
            .find(|balancer| balancer["tag"] == "pool/group/node-9")
            .unwrap();
        assert_eq!(single["selector"], json!(["pool/node-9/"]));
        assert_eq!(single["strategy"]["type"], "roundrobin");
        assert!(!config.to_string().contains("override"));

        for index in 0..balancers.len() {
            let mut invalid = balancers.clone();
            invalid[index]["fallbackTag"] = json!("sys/direct");
            assert!(matches!(
                validate_generated_routing(outbounds, &invalid, &[]),
                Err(BuildError::InvalidRoutingTarget(_))
            ));
        }
    }

    #[test]
    fn selectors_reject_invalid_shapes() {
        for selector in [
            "pool/",
            "pool/group/",
            "pool/node-",
            "pool/node-05/",
            "pool/node-5",
        ] {
            assert!(!valid_selector(selector), "{selector}");
        }
        assert!(valid_selector("pool/5/"));
        assert!(valid_selector("pool/node-5/"));
    }

    #[test]
    fn duplicate_balancer_tags_and_invalid_rule_targets_are_rejected() {
        let outbounds = system_outbounds();
        let group = json!({
            "tag": "pool/group/5",
            "selector": ["pool/5/"],
            "strategy": { "type": "roundrobin" },
            "fallbackTag": ""
        });
        let collision = json!({
            "tag": "pool/group/5",
            "selector": ["pool/node-5/"],
            "fallbackTag": ""
        });
        assert!(matches!(
            validate_generated_routing(&outbounds, &[group.clone(), collision], &[]),
            Err(BuildError::DuplicateBalancerTag(tag)) if tag == "pool/group/5"
        ));
        for rule in [
            json!({"balancerTag": "pool/group/6"}),
            json!({"balancerTag": "pool/group/5", "outboundTag": "sys/direct"}),
        ] {
            assert!(matches!(
                validate_generated_routing(&outbounds, std::slice::from_ref(&group), &[rule]),
                Err(BuildError::InvalidRoutingTarget(_))
            ));
        }
        assert!(matches!(
            validate_generated_routing(&[outbounds[0].clone(), outbounds[0].clone()], &[], &[]),
            Err(BuildError::DuplicateOutboundTag(tag)) if tag == "sys/reject"
        ));
    }

    #[test]
    fn groups_reject_missing_or_invalid_scheduling_state() {
        let snapshot = Snapshot {
            revision: NonZeroU64::new(1).unwrap(),
            nodes: vec![hysteria_node(CongestionControl::Bbr, None)],
            groups: vec![test_group(3, core_ir::Strategy::Failover)],
            rules: Vec::new(),
        };
        let mut outbounds = Vec::new();
        assert!(matches!(
            build_group_outbounds(
                &snapshot,
                &SchedulingInput::default(),
                &DummySecrets,
                &mut outbounds
            ),
            Err(BuildError::MissingSchedulingState(GroupId(3)))
        ));
        let invalid = SchedulingInput {
            failover_winner: BTreeMap::from([(GroupId(3), NodeId(31))]),
            ..SchedulingInput::default()
        };
        assert!(matches!(
            build_group_outbounds(&snapshot, &invalid, &DummySecrets, &mut outbounds),
            Err(BuildError::InvalidSchedulingMember(GroupId(3), NodeId(31)))
        ));
    }

    fn assert_single_winner_balancer(strategy: core_ir::Strategy) {
        let snapshot = Snapshot {
            revision: NonZeroU64::new(1).unwrap(),
            nodes: vec![hysteria_node(CongestionControl::Bbr, None)],
            groups: vec![test_group(3, strategy)],
            rules: Vec::new(),
        };
        let scheduling = SchedulingInput {
            failover_winner: BTreeMap::from([(GroupId(3), NodeId(9))]),
            ..SchedulingInput::default()
        };
        let mut outbounds = system_outbounds().to_vec();
        let balancers =
            build_group_outbounds(&snapshot, &scheduling, &DummySecrets, &mut outbounds).unwrap();
        assert_eq!(outbounds.len(), 3);
        assert_eq!(outbounds[0]["tag"], "sys/reject");
        assert_eq!(outbounds[2]["tag"], "pool/3/9/1");
        assert!(balancers[0].get("strategy").is_none());
        assert_eq!(balancers[0]["fallbackTag"], "");
        assert!(
            !json!({ "outbounds": outbounds, "balancers": balancers })
                .to_string()
                .contains("override")
        );
    }

    #[test]
    fn failover_with_a_winner_uses_one_candidate_and_empty_fallback() {
        assert_single_winner_balancer(core_ir::Strategy::Failover);
    }

    #[test]
    fn lowest_latency_with_a_winner_uses_one_candidate_and_empty_fallback() {
        assert_single_winner_balancer(core_ir::Strategy::LowestLatency {
            tolerance: std::time::Duration::from_secs(1),
        });
    }
}
