use std::collections::HashSet;
use std::num::NonZeroU16;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use core_ir::{
    CongestionControl, Endpoint, FinalMaskOption, Hysteria2Options, LinkOptions, MasqueOptions,
    Protocol, ProtocolOptions, RealityOptions, Security, SecurityOptions, ShadowsocksCipher,
    ShadowsocksOptions, TlsOptions, Transport, TransportOptions, VlessEncryption, VlessFlow,
    VlessOptions, VmessCipher, VmessOptions, WireGuardOptions, XHttpMode,
};
use percent_encoding::percent_decode_str;
use serde::Deserialize;
use url::Url;
use zeroize::Zeroizing;

use crate::{BatchPolicy, LineError, MAX_BATCH_ENTRIES, MAX_INPUT_BYTES, ParseError};

const COMMON_LINK_KEYS: &[&str] = &[
    "type",
    "security",
    "sni",
    "host",
    "path",
    "fp",
    "alpn",
    "allowInsecure",
    "allow_insecure",
];

pub(crate) struct Candidate {
    pub line: usize,
    pub address: String,
    pub port: u16,
    pub credential: Zeroizing<Vec<u8>>,
    pub protocol: Protocol,
    pub protocol_options: ProtocolOptions,
    pub link: LinkOptions,
}

pub(crate) struct ParsedBatch {
    pub candidates: Vec<Candidate>,
    pub errors: Vec<LineError>,
}

pub(crate) fn parse_batch(input: &[u8], policy: BatchPolicy) -> Result<ParsedBatch, ParseError> {
    if input.len() > MAX_INPUT_BYTES {
        return Err(ParseError::InputTooLarge);
    }
    let mut text = match std::str::from_utf8(input) {
        Ok(text) => Some(text.to_owned()),
        Err(_) => match STANDARD
            .decode(input)
            .or_else(|_| URL_SAFE_NO_PAD.decode(input))
        {
            Ok(decoded) => String::from_utf8(decoded).ok(),
            Err(_) => None,
        },
    }
    .ok_or(ParseError::InvalidEncoding)?;
    if !text.contains("://")
        && let Ok(decoded) = decode_base64(text.trim())
        && let Ok(decoded) = String::from_utf8(decoded)
        && decoded.lines().any(|line| line.contains("://"))
    {
        text = decoded;
    }
    let lines: Vec<_> = text
        .lines()
        .enumerate()
        .filter_map(|(index, line)| {
            let line = line.trim();
            (!line.is_empty() && !line.starts_with('#')).then_some((index + 1, line))
        })
        .collect();
    if lines.is_empty() {
        return Err(ParseError::EmptyInput);
    }
    if lines.len() > MAX_BATCH_ENTRIES {
        return Err(ParseError::TooManyEntries);
    }

    let mut candidates = Vec::new();
    let mut errors = Vec::new();
    for (line, raw) in lines {
        match parse_link(raw) {
            Ok(mut candidate) => {
                candidate.line = line;
                candidates.push(candidate);
            }
            Err(error) => errors.push(LineError {
                line,
                code: error_code(&error),
            }),
        }
    }
    if errors.is_empty() {
        return Ok(ParsedBatch { candidates, errors });
    }
    match policy {
        BatchPolicy::Atomic => Err(ParseError::BatchRejected(errors)),
        BatchPolicy::ValidOnly if candidates.is_empty() => Err(ParseError::BatchRejected(errors)),
        BatchPolicy::ValidOnly => Ok(ParsedBatch { candidates, errors }),
    }
}

fn parse_link(raw: &str) -> Result<Candidate, ParseError> {
    let scheme = raw
        .split_once(':')
        .map(|(scheme, _)| scheme.to_ascii_lowercase())
        .ok_or(ParseError::UnsupportedScheme)?;
    match scheme.as_str() {
        "vless" => parse_vless(raw),
        "vmess" => parse_vmess(raw),
        "trojan" => parse_trojan(raw),
        "ss" => parse_shadowsocks(raw),
        "hy2" | "hysteria2" => parse_hysteria2(raw),
        "wg" | "wireguard" => parse_wireguard(raw),
        "masque" => parse_masque(raw),
        _ => Err(ParseError::UnsupportedScheme),
    }
}

fn parse_vless(raw: &str) -> Result<Candidate, ParseError> {
    let parsed = Url::parse(raw).map_err(|_| ParseError::InvalidEncoding)?;
    reject_query_keys(
        &parsed,
        &[
            "type",
            "security",
            "sni",
            "host",
            "path",
            "serviceName",
            "flow",
            "encryption",
            "fp",
            "alpn",
            "pbk",
            "sid",
            "spx",
            "allowInsecure",
            "allow_insecure",
            "mode",
            "maxEarlyData",
            "ed",
            "earlyDataHeaderName",
            "multiMode",
        ],
    )?;
    let credential = normalize_uuid(&decoded_user(parsed.username())?)?;
    if credential.is_empty() {
        return Err(ParseError::MissingField("uuid"));
    }
    if parsed.password().is_some() {
        return Err(ParseError::InvalidField("vless-userinfo"));
    }
    let flow = match parsed
        .query_pairs()
        .find(|(key, _)| key == "flow")
        .map(|(_, value)| value.into_owned())
        .as_deref()
    {
        None | Some("") | Some("none") => VlessFlow::None,
        Some("xtls-rprx-vision") => VlessFlow::XtlsRprxVision,
        Some(_) => return Err(ParseError::UnsupportedCapability("vless-flow")),
    };
    let encryption = match parsed
        .query_pairs()
        .find(|(key, _)| key == "encryption")
        .map(|(_, value)| value.into_owned())
        .as_deref()
    {
        None | Some("") | Some("none") => VlessEncryption::None,
        Some(value) => VlessEncryption::Native(value.to_owned()),
    };
    candidate_from_url(
        parsed,
        Zeroizing::new(credential.into_bytes()),
        ProtocolOptions::Vless(VlessOptions { flow, encryption }),
    )
}

fn parse_trojan(raw: &str) -> Result<Candidate, ParseError> {
    let parsed = Url::parse(raw).map_err(|_| ParseError::InvalidEncoding)?;
    reject_query_keys(
        &parsed,
        &[
            "type",
            "security",
            "sni",
            "host",
            "path",
            "serviceName",
            "fp",
            "alpn",
            "allowInsecure",
            "allow_insecure",
            "mode",
            "maxEarlyData",
            "ed",
            "earlyDataHeaderName",
            "multiMode",
        ],
    )?;
    let credential = decoded_user(parsed.username())?;
    if credential.is_empty() || parsed.password().is_some() {
        return Err(ParseError::InvalidField("trojan-credential"));
    }
    candidate_from_url(
        parsed,
        Zeroizing::new(credential.into_bytes()),
        ProtocolOptions::Trojan,
    )
}

fn parse_hysteria2(raw: &str) -> Result<Candidate, ParseError> {
    let parsed = Url::parse(raw).map_err(|_| ParseError::InvalidEncoding)?;
    reject_query_keys(
        &parsed,
        &[
            "sni",
            "insecure",
            "alpn",
            "cc",
            "hopInterval",
            "hop_interval",
        ],
    )?;
    reject_parameter_aliases(&parsed, "hopInterval", "hop_interval")?;
    let credential = if let Some(password) = parsed.password() {
        decoded_user(password)?
    } else if !parsed.username().is_empty() {
        decoded_user(parsed.username())?
    } else {
        return Err(ParseError::MissingField("hysteria2-auth"));
    };
    let congestion_control = match query_value(&parsed, "cc").as_deref() {
        None | Some("bbr") => CongestionControl::Bbr,
        Some("cubic") => CongestionControl::Cubic,
        Some("brutal") => CongestionControl::Brutal,
        Some(_) => return Err(ParseError::UnsupportedCapability("congestion-control")),
    };
    let hop_interval_seconds = query_value(&parsed, "hopInterval")
        .or_else(|| query_value(&parsed, "hop_interval"))
        .map(|value| {
            value
                .parse::<u16>()
                .ok()
                .and_then(NonZeroU16::new)
                .ok_or(ParseError::InvalidField("hop-interval"))
        })
        .transpose()?;
    let options = ProtocolOptions::Hysteria2(Hysteria2Options {
        congestion_control,
        hop_interval_seconds,
    });
    candidate_from_url(parsed, Zeroizing::new(credential.into_bytes()), options)
}

fn parse_wireguard(raw: &str) -> Result<Candidate, ParseError> {
    let parsed = Url::parse(raw).map_err(|_| ParseError::InvalidEncoding)?;
    reject_query_keys(&parsed, &["peer", "peers", "reserved", "private-key"])?;
    let credential = parsed
        .password()
        .map(decoded_user)
        .transpose()?
        .or_else(|| query_value(&parsed, "private-key"))
        .or_else(|| {
            (!parsed.username().is_empty())
                .then(|| decoded_user(parsed.username()).ok())
                .flatten()
        })
        .ok_or(ParseError::MissingField("wireguard-private-key"))?;
    let peers = parsed
        .query_pairs()
        .filter(|(key, _)| key == "peer" || key == "peers")
        .flat_map(|(_, value)| value.split(',').map(str::to_owned).collect::<Vec<_>>())
        .map(|value| {
            value
                .parse()
                .map_err(|_| ParseError::InvalidField("wireguard-peer"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let reserved = query_value(&parsed, "reserved")
        .map(|value| decode_hex_3(&value))
        .transpose()?;
    candidate_from_url(
        parsed,
        Zeroizing::new(credential.into_bytes()),
        ProtocolOptions::WireGuard(WireGuardOptions { peers, reserved }),
    )
}

fn parse_masque(raw: &str) -> Result<Candidate, ParseError> {
    let parsed = Url::parse(raw).map_err(|_| ParseError::InvalidEncoding)?;
    reject_query_keys(
        &parsed,
        &[
            "security",
            "sni",
            "fp",
            "alpn",
            "allowInsecure",
            "allow_insecure",
            "cc",
        ],
    )?;
    let credential = parsed
        .password()
        .map(decoded_user)
        .transpose()?
        .or_else(|| {
            (!parsed.username().is_empty())
                .then(|| decoded_user(parsed.username()).ok())
                .flatten()
        })
        .ok_or(ParseError::MissingField("masque-token"))?;
    let congestion_control = match query_value(&parsed, "cc").as_deref() {
        None | Some("cubic") => CongestionControl::Cubic,
        Some("bbr") => CongestionControl::Bbr,
        Some("brutal") => CongestionControl::Brutal,
        Some(_) => return Err(ParseError::UnsupportedCapability("congestion-control")),
    };
    candidate_from_url(
        parsed,
        Zeroizing::new(credential.into_bytes()),
        ProtocolOptions::Masque(MasqueOptions { congestion_control }),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VmessJson {
    #[serde(default, rename = "v")]
    _version: String,
    #[serde(default, rename = "ps")]
    _label: String,
    #[serde(rename = "add")]
    address: String,
    port: VmessPort,
    #[serde(rename = "id")]
    credential: String,
    #[serde(default, rename = "aid")]
    alter_id: VmessNumber,
    #[serde(default, rename = "scy")]
    cipher: String,
    #[serde(default, rename = "net")]
    transport: String,
    #[serde(default, rename = "type")]
    transport_type: String,
    #[serde(default, rename = "host")]
    host: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    tls: String,
    #[serde(default)]
    sni: String,
    #[serde(default)]
    alpn: String,
    #[serde(default)]
    fp: String,
    #[serde(rename = "allowInsecure", default)]
    allow_insecure: VmessBool,
}

#[derive(Deserialize, Default)]
#[serde(untagged)]
enum VmessPort {
    #[default]
    Missing,
    Number(u16),
    Text(String),
}

impl VmessPort {
    fn get(self) -> Result<u16, ParseError> {
        match self {
            Self::Missing => Err(ParseError::MissingField("vmess-port")),
            Self::Number(value) => Ok(value),
            Self::Text(value) => value
                .parse()
                .map_err(|_| ParseError::InvalidField("vmess-port")),
        }
    }
}

#[derive(Deserialize, Default)]
#[serde(untagged)]
enum VmessNumber {
    #[default]
    Missing,
    Number(u16),
    Text(String),
}

impl VmessNumber {
    fn get(self) -> Result<u16, ParseError> {
        match self {
            Self::Missing => Ok(0),
            Self::Number(value) => Ok(value),
            Self::Text(value) => value
                .parse()
                .map_err(|_| ParseError::InvalidField("vmess-alter-id")),
        }
    }
}

#[derive(Deserialize, Default)]
#[serde(untagged)]
enum VmessBool {
    #[default]
    Missing,
    Bool(bool),
    Number(u8),
    Text(String),
}

impl VmessBool {
    fn get(self) -> Result<bool, ParseError> {
        match self {
            Self::Missing => Ok(false),
            Self::Bool(value) => Ok(value),
            Self::Number(0) => Ok(false),
            Self::Number(1) => Ok(true),
            Self::Number(_) => Err(ParseError::InvalidField("vmess-allow-insecure")),
            Self::Text(value) => match value.as_str() {
                "" | "0" | "false" => Ok(false),
                "1" | "true" => Ok(true),
                _ => Err(ParseError::InvalidField("vmess-allow-insecure")),
            },
        }
    }
}

fn parse_vmess(raw: &str) -> Result<Candidate, ParseError> {
    let encoded = raw
        .strip_prefix("vmess://")
        .ok_or(ParseError::InvalidEncoding)?;
    let json = decode_base64(encoded.trim())?;
    let value: VmessJson = serde_json::from_slice(&json).map_err(|_| ParseError::InvalidJson)?;
    if value.credential.is_empty() {
        return Err(ParseError::MissingField("vmess-credential"));
    }
    if value.credential.len() > 256 {
        return Err(ParseError::InvalidField("vmess-credential"));
    }
    let cipher = match value.cipher.as_str() {
        "" | "auto" => VmessCipher::Auto,
        "aes-128-gcm" => VmessCipher::Aes128Gcm,
        "chacha20-poly1305" => VmessCipher::Chacha20Poly1305,
        "zero" => VmessCipher::Zero,
        _ => return Err(ParseError::UnsupportedCapability("vmess-cipher")),
    };
    let transport = transport_from_values(
        &value.transport,
        &value.transport_type,
        "",
        "",
        if value.transport == "grpc" && value.transport_type == "multi" {
            "true"
        } else {
            ""
        },
        "",
    )?;
    if !value.transport_type.is_empty() && value.transport_type != "none" {
        let representable = value.transport == "grpc" && value.transport_type == "multi";
        let tcp_header =
            matches!(value.transport.as_str(), "tcp" | "raw") && value.transport_type == "http";
        if !representable && !tcp_header {
            return Err(ParseError::UnsupportedCapability("transport-type"));
        }
        if tcp_header {
            return Err(ParseError::UnsupportedCapability("tcp-header"));
        }
    }
    let security = if value.tls.is_empty() || value.tls == "none" {
        SecurityOptions::None
    } else if value.tls == "tls" {
        SecurityOptions::Tls(TlsOptions {
            alpn: split_list(&value.alpn),
            fingerprint: nonempty(&value.fp),
            allow_insecure: value.allow_insecure.get()?,
        })
    } else {
        return Err(ParseError::UnsupportedCapability("vmess-security"));
    };
    if value.transport == "ws"
        && !value.host.is_empty()
        && (security.security() == Security::None
            || value.sni.is_empty()
            || !value.host.eq_ignore_ascii_case(&value.sni))
    {
        return Err(ParseError::UnsupportedCapability("websocket-host"));
    }
    if !value.host.is_empty()
        && !value.sni.is_empty()
        && !value.host.eq_ignore_ascii_case(&value.sni)
    {
        return Err(ParseError::UnsupportedCapability("separate-http-host"));
    }
    let link = LinkOptions {
        transport: transport.0,
        security: security.security(),
        sni: normalize_sni(
            optional_nonempty(value.sni)
                .or_else(|| optional_nonempty(value.host.clone()))
                .or_else(|| optional_nonempty(value.address.clone()))
                .filter(|_| security.security() != Security::None),
        )?,
        path_or_service_name: normalize_path_name(optional_nonempty(value.path.clone()))?.or_else(
            || {
                (transport.0 == Transport::Grpc || transport.0 == Transport::HttpUpgrade)
                    .then_some(value.host.clone())
                    .filter(|value| !value.is_empty())
            },
        ),
        transport_options: transport.1,
        security_options: security,
        final_mask: None,
    };
    Ok(Candidate {
        line: 0,
        address: value.address,
        port: value.port.get()?,
        credential: Zeroizing::new(normalize_uuid(&value.credential)?.into_bytes()),
        protocol: Protocol::Vmess,
        protocol_options: ProtocolOptions::Vmess(VmessOptions {
            alter_id: value.alter_id.get()?,
            cipher,
        }),
        link,
    })
}

fn parse_shadowsocks(raw: &str) -> Result<Candidate, ParseError> {
    let remainder = raw
        .strip_prefix("ss://")
        .ok_or(ParseError::InvalidEncoding)?;
    let without_fragment = remainder
        .split_once('#')
        .map_or(remainder, |(body, _)| body);
    let (userinfo, authority, query) = if let Some((left, right)) = without_fragment.split_once('@')
    {
        let (authority, query) = split_query(right);
        (decode_ss_userinfo(left)?, authority.to_owned(), query)
    } else {
        let decoded = String::from_utf8(decode_base64(without_fragment)?)
            .map_err(|_| ParseError::InvalidEncoding)?;
        let (before_fragment, _) = decoded.split_once('#').unwrap_or((&decoded, ""));
        let (left, right) = before_fragment
            .split_once('@')
            .ok_or(ParseError::InvalidEncoding)?;
        (left.to_owned(), right.to_owned(), "")
    };
    let (method, password) = userinfo
        .split_once(':')
        .ok_or(ParseError::InvalidField("ss-userinfo"))?;
    let cipher = match method {
        "aes-128-gcm" => ShadowsocksCipher::Aes128Gcm,
        "aes-256-gcm" => ShadowsocksCipher::Aes256Gcm,
        "chacha20-ietf-poly1305" | "chacha20-poly1305" => ShadowsocksCipher::Chacha20Poly1305,
        "2022-blake3-aes-128-gcm" => ShadowsocksCipher::Ss2022Blake3Aes128Gcm,
        "2022-blake3-aes-256-gcm" => ShadowsocksCipher::Ss2022Blake3Aes256Gcm,
        "2022-blake3-chacha20-poly1305" => ShadowsocksCipher::Ss2022Blake3Chacha20Poly1305,
        _ => return Err(ParseError::UnsupportedCapability("ss-cipher")),
    };
    let url = Url::parse(&format!("ss://{authority}?{query}"))
        .map_err(|_| ParseError::InvalidEncoding)?;
    reject_query_keys(&url, &["plugin"])?;
    if query_value(&url, "plugin").is_some() {
        return Err(ParseError::UnsupportedCapability("ss-plugin"));
    }
    endpoint_candidate(
        url,
        Zeroizing::new(password.as_bytes().to_vec()),
        ProtocolOptions::Shadowsocks(ShadowsocksOptions { cipher }),
        LinkOptions {
            transport: Transport::Raw,
            security: Security::None,
            sni: None,
            path_or_service_name: None,
            transport_options: TransportOptions::Raw,
            security_options: SecurityOptions::None,
            final_mask: None,
        },
    )
}

fn candidate_from_url(
    url: Url,
    credential: Zeroizing<Vec<u8>>,
    options: ProtocolOptions,
) -> Result<Candidate, ParseError> {
    let protocol = options.protocol();
    let transport = transport_from_url(&url, &protocol)?;
    let security_options = security_from_url(&url, protocol)?;
    let security = security_options.security();
    reject_parameter_aliases(&url, "maxEarlyData", "ed")?;
    reject_parameter_aliases(&url, "allowInsecure", "allow_insecure")?;
    reject_inapplicable_transport_parameters(&url, transport.0)?;
    reject_inapplicable_security_parameters(&url, security)?;
    let explicit_sni = query_value(&url, "sni");
    let host_header = query_value(&url, "host");
    if host_header.as_deref().is_some_and(|host| {
        transport.0 != Transport::WebSocket
            || security == Security::None
            || explicit_sni
                .as_deref()
                .is_none_or(|sni| !sni.eq_ignore_ascii_case(host))
    }) {
        return Err(ParseError::UnsupportedCapability("websocket-host"));
    }
    let sni = normalize_sni(
        explicit_sni
            .or_else(|| url.host_str().map(str::to_owned))
            .filter(|_| security != Security::None),
    )?;
    let path_or_service_name = normalize_path_name(match transport.0 {
        Transport::Grpc => query_value(&url, "serviceName"),
        _ => query_value(&url, "path"),
    })?;
    let final_mask = parse_final_mask(&url)?;
    endpoint_candidate(
        url,
        credential,
        options,
        LinkOptions {
            transport: transport.0,
            security,
            sni,
            path_or_service_name,
            transport_options: transport.1,
            security_options,
            final_mask,
        },
    )
}

fn endpoint_candidate(
    url: Url,
    credential: Zeroizing<Vec<u8>>,
    protocol_options: ProtocolOptions,
    link: LinkOptions,
) -> Result<Candidate, ParseError> {
    let host = url.host_str().ok_or(ParseError::MissingField("address"))?;
    let address = host
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(host)
        .to_owned();
    let port = url.port().ok_or(ParseError::MissingField("port"))?;
    if credential.is_empty() {
        return Err(ParseError::MissingField("credential"));
    }
    Ok(Candidate {
        line: 0,
        address,
        port,
        credential,
        protocol: protocol_options.protocol(),
        protocol_options,
        link,
    })
}

fn transport_from_url(
    url: &Url,
    protocol: &Protocol,
) -> Result<(Transport, TransportOptions), ParseError> {
    let value = query_value(url, "type").unwrap_or_else(|| match protocol {
        Protocol::Hysteria2 | Protocol::WireGuard | Protocol::Masque => "native".to_owned(),
        _ => "raw".to_owned(),
    });
    transport_from_values(
        &value,
        &query_value(url, "mode").unwrap_or_default(),
        &query_value(url, "maxEarlyData")
            .or_else(|| query_value(url, "ed"))
            .unwrap_or_default(),
        &query_value(url, "earlyDataHeaderName").unwrap_or_default(),
        &query_value(url, "multiMode").unwrap_or_default(),
        &query_value(url, "path").unwrap_or_default(),
    )
}

fn transport_from_values(
    value: &str,
    mode: &str,
    max_early_data: &str,
    early_header: &str,
    multi_mode: &str,
    _path: &str,
) -> Result<(Transport, TransportOptions), ParseError> {
    match if value.is_empty() { "raw" } else { value } {
        "tcp" | "raw" => Ok((Transport::Raw, TransportOptions::Raw)),
        "xhttp" => {
            let mode = match mode {
                "" | "auto" => XHttpMode::Auto,
                "packet-up" => XHttpMode::PacketUp,
                "stream-up" => XHttpMode::StreamUp,
                "stream-one" => XHttpMode::StreamOne,
                _ => return Err(ParseError::UnsupportedCapability("xhttp-mode")),
            };
            Ok((
                Transport::XHttp,
                TransportOptions::XHttp {
                    mode,
                    keep_alive_period_ms: None,
                },
            ))
        }
        "ws" => {
            let max_early_data = if max_early_data.is_empty() {
                0
            } else {
                max_early_data
                    .parse()
                    .map_err(|_| ParseError::InvalidField("max-early-data"))?
            };
            Ok((
                Transport::WebSocket,
                TransportOptions::WebSocket {
                    max_early_data,
                    early_data_header: nonempty(early_header),
                },
            ))
        }
        "httpupgrade" => Ok((Transport::HttpUpgrade, TransportOptions::HttpUpgrade)),
        "grpc" => Ok((
            Transport::Grpc,
            TransportOptions::Grpc {
                multi_mode: parse_bool(multi_mode, false)?,
            },
        )),
        "quic" => Ok((Transport::Quic, TransportOptions::Quic)),
        "native" => Ok((Transport::Native, TransportOptions::Native)),
        _ => Err(ParseError::UnsupportedCapability("transport")),
    }
}

fn security_from_url(url: &Url, protocol: Protocol) -> Result<SecurityOptions, ParseError> {
    if matches!(protocol, Protocol::Hysteria2 | Protocol::Masque)
        && !query_value(url, "security").is_some_and(|value| !value.is_empty())
    {
        return Ok(if protocol == Protocol::Masque {
            SecurityOptions::Tls(TlsOptions {
                alpn: split_list(&query_value(url, "alpn").unwrap_or_default()),
                fingerprint: query_value(url, "fp"),
                allow_insecure: query_value(url, "allowInsecure")
                    .or_else(|| query_value(url, "allow_insecure"))
                    .map(|value| parse_bool(&value, false))
                    .transpose()?
                    .unwrap_or(false),
            })
        } else {
            SecurityOptions::Tls(TlsOptions {
                alpn: split_list(&query_value(url, "alpn").unwrap_or_default()),
                fingerprint: query_value(url, "fp"),
                allow_insecure: query_value(url, "insecure")
                    .map(|value| parse_bool(&value, false))
                    .transpose()?
                    .unwrap_or(false),
            })
        });
    }
    match query_value(url, "security").as_deref().unwrap_or({
        if matches!(protocol, Protocol::Hysteria2) {
            "tls"
        } else {
            "none"
        }
    }) {
        "" | "none" => Ok(SecurityOptions::None),
        "tls" => Ok(SecurityOptions::Tls(TlsOptions {
            alpn: split_list(&query_value(url, "alpn").unwrap_or_default()),
            fingerprint: query_value(url, "fp"),
            allow_insecure: query_value(url, "allowInsecure")
                .or_else(|| query_value(url, "allow_insecure"))
                .map(|value| parse_bool(&value, false))
                .transpose()?
                .unwrap_or(false),
        })),
        "reality" => {
            let public_key =
                query_value(url, "pbk").ok_or(ParseError::MissingField("reality-public-key"))?;
            let public_key = decode_base64_url_bytes(&public_key)?;
            let public_key: [u8; 32] = public_key
                .try_into()
                .map_err(|_| ParseError::InvalidField("reality-public-key"))?;
            let short_id = query_value(url, "sid")
                .map(|value| decode_hex(&value))
                .transpose()?
                .unwrap_or_default();
            if short_id.len() > 8 {
                return Err(ParseError::InvalidField("reality-short-id"));
            }
            Ok(SecurityOptions::Reality(RealityOptions {
                public_key,
                short_id,
                spider_x: query_value(url, "spx"),
            }))
        }
        _ => Err(ParseError::UnsupportedCapability("security")),
    }
}

fn parse_final_mask(_url: &Url) -> Result<Option<Vec<FinalMaskOption>>, ParseError> {
    Ok(None)
}

fn query_value(url: &Url, key: &str) -> Option<String> {
    url.query_pairs()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.into_owned())
}

fn reject_query_keys(url: &Url, allowed: &[&str]) -> Result<(), ParseError> {
    let allowed: HashSet<_> = allowed
        .iter()
        .chain(COMMON_LINK_KEYS.iter())
        .copied()
        .collect();
    let mut seen = HashSet::new();
    for (key, _) in url.query_pairs() {
        if !allowed.contains(key.as_ref()) {
            return Err(ParseError::UnsupportedCapability("query-field"));
        }
        if !seen.insert(key.into_owned()) {
            return Err(ParseError::InvalidField("duplicate-query-field"));
        }
    }
    Ok(())
}

fn reject_parameter_aliases(url: &Url, first: &str, second: &str) -> Result<(), ParseError> {
    if query_value(url, first).is_some() && query_value(url, second).is_some() {
        return Err(ParseError::InvalidField("conflicting-parameter-aliases"));
    }
    Ok(())
}

fn reject_inapplicable_transport_parameters(
    url: &Url,
    transport: Transport,
) -> Result<(), ParseError> {
    let only = [
        ("mode", matches!(transport, Transport::XHttp)),
        ("maxEarlyData", matches!(transport, Transport::WebSocket)),
        ("ed", matches!(transport, Transport::WebSocket)),
        (
            "earlyDataHeaderName",
            matches!(transport, Transport::WebSocket),
        ),
        ("multiMode", matches!(transport, Transport::Grpc)),
        ("serviceName", matches!(transport, Transport::Grpc)),
    ];
    for (name, allowed) in only {
        if !allowed && query_value(url, name).is_some() {
            return Err(ParseError::UnsupportedCapability("transport-parameter"));
        }
    }
    if matches!(transport, Transport::Grpc) && query_value(url, "path").is_some() {
        return Err(ParseError::UnsupportedCapability("grpc-path"));
    }
    if !matches!(
        transport,
        Transport::XHttp | Transport::WebSocket | Transport::HttpUpgrade
    ) && query_value(url, "path").is_some()
    {
        return Err(ParseError::UnsupportedCapability("path-parameter"));
    }
    Ok(())
}

fn reject_inapplicable_security_parameters(
    url: &Url,
    security: Security,
) -> Result<(), ParseError> {
    if security != Security::Reality
        && ["pbk", "sid", "spx"]
            .iter()
            .any(|name| query_value(url, name).is_some())
    {
        return Err(ParseError::UnsupportedCapability("reality-parameter"));
    }
    if security != Security::Tls
        && ["fp", "alpn", "allowInsecure", "allow_insecure"]
            .iter()
            .any(|name| query_value(url, name).is_some())
    {
        return Err(ParseError::UnsupportedCapability("tls-parameter"));
    }
    Ok(())
}

fn decoded_user(value: &str) -> Result<String, ParseError> {
    percent_decode_str(value)
        .decode_utf8()
        .map(|value| value.into_owned())
        .map_err(|_| ParseError::InvalidEncoding)
}

fn decode_ss_userinfo(value: &str) -> Result<String, ParseError> {
    if value.contains(':') {
        return decoded_user(value);
    }
    String::from_utf8(decode_base64(value)?).map_err(|_| ParseError::InvalidEncoding)
}

fn decode_base64(value: &str) -> Result<Vec<u8>, ParseError> {
    STANDARD
        .decode(value)
        .or_else(|_| URL_SAFE_NO_PAD.decode(value))
        .or_else(|_| URL_SAFE.decode(value))
        .map_err(|_| ParseError::InvalidEncoding)
}

fn decode_base64_url_bytes(value: &str) -> Result<Vec<u8>, ParseError> {
    URL_SAFE_NO_PAD
        .decode(value)
        .or_else(|_| URL_SAFE.decode(value))
        .or_else(|_| STANDARD.decode(value))
        .map_err(|_| ParseError::InvalidEncoding)
}

fn decode_hex(value: &str) -> Result<Vec<u8>, ParseError> {
    if !value.len().is_multiple_of(2) {
        return Err(ParseError::InvalidEncoding);
    }
    (0..value.len())
        .step_by(2)
        .map(|index| {
            u8::from_str_radix(&value[index..index + 2], 16)
                .map_err(|_| ParseError::InvalidEncoding)
        })
        .collect()
}

fn decode_hex_3(value: &str) -> Result<[u8; 3], ParseError> {
    let bytes = decode_hex(value)?;
    bytes
        .try_into()
        .map_err(|_| ParseError::InvalidField("wireguard-reserved"))
}

fn split_query(value: &str) -> (&str, &str) {
    value.split_once('?').unwrap_or((value, ""))
}

fn split_list(value: &str) -> Vec<String> {
    value
        .split(',')
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .collect()
}

fn nonempty(value: &str) -> Option<String> {
    (!value.is_empty()).then(|| value.to_owned())
}

fn optional_nonempty(value: String) -> Option<String> {
    (!value.is_empty()).then_some(value)
}

fn normalize_sni(value: Option<String>) -> Result<Option<String>, ParseError> {
    value
        .map(|sni| {
            Endpoint::new(sni, 443)
                .map(|endpoint| endpoint.address().to_owned())
                .map_err(|_| ParseError::InvalidField("sni"))
        })
        .transpose()
}

fn normalize_path_name(value: Option<String>) -> Result<Option<String>, ParseError> {
    value
        .map(|value| {
            if value.chars().any(char::is_control) {
                return Err(ParseError::InvalidField("path"));
            }
            Ok(value)
        })
        .transpose()
}

fn normalize_uuid(value: &str) -> Result<String, ParseError> {
    if value.len() != 36 {
        return Ok(value.to_owned());
    }
    if !value.bytes().enumerate().all(|(index, byte)| match index {
        8 | 13 | 18 | 23 => byte == b'-',
        _ => byte.is_ascii_hexdigit(),
    }) {
        return Err(ParseError::InvalidField("uuid"));
    }
    Ok(value.to_ascii_lowercase())
}

fn parse_bool(value: &str, default: bool) -> Result<bool, ParseError> {
    match value {
        "" => Ok(default),
        "0" | "false" => Ok(false),
        "1" | "true" => Ok(true),
        _ => Err(ParseError::InvalidField("boolean")),
    }
}

fn error_code(error: &ParseError) -> &'static str {
    match error {
        ParseError::UnsupportedScheme => "unsupported_scheme",
        ParseError::InvalidEncoding => "invalid_encoding",
        ParseError::InvalidJson => "invalid_json",
        ParseError::MissingField(_) => "missing_field",
        ParseError::InvalidField(_) => "invalid_field",
        ParseError::UnsupportedCapability(_) => "unsupported_capability",
        ParseError::SubscriptionFetch => "subscription_fetch",
        ParseError::Validation => "validation",
        _ => "parse_error",
    }
}
