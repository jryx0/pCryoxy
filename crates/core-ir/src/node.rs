use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroU16;

use crate::routing::IpCidr;

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NodeId(pub u64);

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum SecretRef {
    Present(std::num::NonZeroU64),
    Missing,
}

impl SecretRef {
    pub fn from_stored(value: u64) -> Self {
        std::num::NonZeroU64::new(value).map_or(Self::Missing, Self::Present)
    }

    pub fn stored(self) -> u64 {
        match self {
            Self::Present(value) => value.get(),
            Self::Missing => 0,
        }
    }

    pub fn is_missing(self) -> bool {
        matches!(self, Self::Missing)
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
pub struct CredentialId([u8; 32]);

impl CredentialId {
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
pub struct DisplayName(String);

impl DisplayName {
    pub fn new(value: impl Into<String>) -> Result<Self, InputFieldError> {
        let value = value.into();
        if value.is_empty() {
            return Err(InputFieldError::EmptyDisplayName);
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Endpoint {
    address: String,
    port: NonZeroU16,
}

impl Endpoint {
    pub fn new(address: impl Into<String>, port: u16) -> Result<Self, InputFieldError> {
        let port = NonZeroU16::new(port).ok_or(InputFieldError::InvalidPort)?;
        let address = normalize_address(&address.into())?;
        Ok(Self { address, port })
    }

    pub fn address(&self) -> &str {
        &self.address
    }

    pub const fn port(&self) -> NonZeroU16 {
        self.port
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum Protocol {
    Vless,
    Vmess,
    Trojan,
    Shadowsocks,
    Hysteria2,
    WireGuard,
    Masque,
}

impl Protocol {
    const fn as_key(self) -> &'static str {
        match self {
            Self::Vless => "vless",
            Self::Vmess => "vmess",
            Self::Trojan => "trojan",
            Self::Shadowsocks => "shadowsocks",
            Self::Hysteria2 => "hysteria2",
            Self::WireGuard => "wireguard",
            Self::Masque => "masque",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum VlessFlow {
    None,
    XtlsRprxVision,
}

#[derive(Clone, PartialEq, Eq)]
pub enum VlessEncryption {
    None,
    Native(String),
}

#[derive(Clone, PartialEq, Eq)]
pub struct VlessOptions {
    pub flow: VlessFlow,
    pub encryption: VlessEncryption,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum VmessCipher {
    Auto,
    Aes128Gcm,
    Chacha20Poly1305,
    Zero,
}

#[derive(Clone, PartialEq, Eq)]
pub struct VmessOptions {
    pub alter_id: u16,
    pub cipher: VmessCipher,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum ShadowsocksCipher {
    Aes128Gcm,
    Aes256Gcm,
    Chacha20Poly1305,
    Ss2022Blake3Aes128Gcm,
    Ss2022Blake3Aes256Gcm,
    Ss2022Blake3Chacha20Poly1305,
}

#[derive(Clone, PartialEq, Eq)]
pub struct ShadowsocksOptions {
    pub cipher: ShadowsocksCipher,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum CongestionControl {
    Cubic,
    Bbr,
    Brutal,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Hysteria2Options {
    pub congestion_control: CongestionControl,
    pub hop_interval_seconds: Option<NonZeroU16>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct WireGuardPeer {
    pub public_key: [u8; 32],
    pub endpoint: Endpoint,
    pub allowed_ips: Vec<IpCidr>,
    pub preshared_key: Option<SecretRef>,
    pub keep_alive_seconds: u16,
}

#[derive(Clone, PartialEq, Eq)]
pub struct WireGuardConfig {
    pub private_key: SecretRef,
    pub addresses: Vec<IpCidr>,
    pub peers: Vec<WireGuardPeer>,
    pub mtu: Option<u16>,
    pub reserved: Option<[u8; 3]>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct WireGuardOptions {
    config: Option<WireGuardConfig>,
    legacy: Option<(Vec<IpAddr>, Option<[u8; 3]>)>,
}

impl WireGuardOptions {
    pub fn configured(config: WireGuardConfig) -> Self {
        Self {
            config: Some(config),
            legacy: None,
        }
    }

    pub fn config(&self) -> Option<&WireGuardConfig> {
        self.config.as_ref()
    }

    pub fn legacy_peer_ips(&self) -> Option<&[IpAddr]> {
        self.legacy.as_ref().map(|(peers, _)| peers.as_slice())
    }

    pub(crate) fn from_legacy(peers: Vec<IpAddr>, reserved: Option<[u8; 3]>) -> Self {
        Self {
            config: None,
            legacy: Some((peers, reserved)),
        }
    }

    pub fn legacy_reserved(&self) -> Option<[u8; 3]> {
        self.legacy.as_ref().and_then(|(_, reserved)| *reserved)
    }
}

#[derive(Clone, PartialEq, Eq)]
pub enum MasqueAuthentication {
    Legacy,
    Basic { user: SecretRef, pass: SecretRef },
}

#[derive(Clone, PartialEq, Eq)]
pub struct MasqueOptions {
    pub congestion_control: CongestionControl,
    pub authentication: MasqueAuthentication,
    pub remote_dns: Vec<IpAddr>,
}

#[derive(Clone, PartialEq, Eq)]
pub enum ProtocolOptions {
    Vless(VlessOptions),
    Vmess(VmessOptions),
    Trojan,
    Shadowsocks(ShadowsocksOptions),
    Hysteria2(Hysteria2Options),
    WireGuard(WireGuardOptions),
    Masque(MasqueOptions),
}

impl ProtocolOptions {
    pub const fn protocol(&self) -> Protocol {
        match self {
            Self::Vless(_) => Protocol::Vless,
            Self::Vmess(_) => Protocol::Vmess,
            Self::Trojan => Protocol::Trojan,
            Self::Shadowsocks(_) => Protocol::Shadowsocks,
            Self::Hysteria2(_) => Protocol::Hysteria2,
            Self::WireGuard(_) => Protocol::WireGuard,
            Self::Masque(_) => Protocol::Masque,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum Transport {
    Raw,
    XHttp,
    WebSocket,
    HttpUpgrade,
    Grpc,
    Quic,
    Native,
}

impl Transport {
    const fn as_key(self) -> &'static str {
        match self {
            Self::Raw => "raw",
            Self::XHttp => "xhttp",
            Self::WebSocket => "websocket",
            Self::HttpUpgrade => "httpupgrade",
            Self::Grpc => "grpc",
            Self::Quic => "quic",
            Self::Native => "native",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum XHttpMode {
    Auto,
    PacketUp,
    StreamUp,
    StreamOne,
}

#[derive(Clone, PartialEq, Eq)]
pub enum TransportOptions {
    Raw,
    XHttp {
        mode: XHttpMode,
        keep_alive_period_ms: Option<u32>,
    },
    WebSocket {
        max_early_data: u32,
        early_data_header: Option<String>,
    },
    HttpUpgrade,
    Grpc {
        multi_mode: bool,
    },
    Quic,
    Native,
}

impl TransportOptions {
    pub const fn transport(&self) -> Transport {
        match self {
            Self::Raw => Transport::Raw,
            Self::XHttp { .. } => Transport::XHttp,
            Self::WebSocket { .. } => Transport::WebSocket,
            Self::HttpUpgrade => Transport::HttpUpgrade,
            Self::Grpc { .. } => Transport::Grpc,
            Self::Quic => Transport::Quic,
            Self::Native => Transport::Native,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum Security {
    None,
    Tls,
    Reality,
}

impl Security {
    const fn as_key(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Tls => "tls",
            Self::Reality => "reality",
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct TlsOptions {
    pub alpn: Vec<String>,
    pub fingerprint: Option<String>,
    pub allow_insecure: bool,
}

#[derive(Clone, PartialEq, Eq)]
pub struct RealityOptions {
    pub public_key: [u8; 32],
    pub short_id: Vec<u8>,
    pub spider_x: Option<String>,
    pub fingerprint: Option<String>,
    pub mldsa65_verify: Option<String>,
}

#[derive(Clone, PartialEq, Eq)]
pub enum SecurityOptions {
    None,
    Tls(TlsOptions),
    Reality(RealityOptions),
}

impl SecurityOptions {
    pub const fn security(&self) -> Security {
        match self {
            Self::None => Security::None,
            Self::Tls(_) => Security::Tls,
            Self::Reality(_) => Security::Reality,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct LinkOptions {
    pub transport: Transport,
    pub security: Security,
    pub sni: Option<String>,
    pub path_or_service_name: Option<String>,
    pub transport_options: TransportOptions,
    pub security_options: SecurityOptions,
    pub final_mask: Option<Vec<FinalMaskOption>>,
}

impl LinkOptions {
    pub(crate) fn normalized_sni(&self) -> Result<Option<String>, InputFieldError> {
        self.sni.as_deref().map(normalize_domain).transpose()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub enum FinalMaskOption {
    None,
    Header {
        name: String,
        value: String,
    },
    RedactedHeader {
        name: String,
    },
    TcpFragment {
        packets: FragmentPackets,
        length: MaskRange,
        delay: MaskRange,
        max_split: MaskRange,
    },
    TcpSudoku(SudokuMask),
    TcpXmc {
        password: SecretRef,
        hostname: String,
        profiles: Vec<XmcProfile>,
    },
    RedactedTcpXmc {
        hostname: String,
    },
    UdpMkcpAes128Gcm {
        password: SecretRef,
    },
    UdpMkcpHeader {
        id: u8,
        domain: Option<String>,
    },
    UdpMkcpOriginal,
    UdpNoise {
        reset: MaskRange,
        items: Vec<NoiseItem>,
    },
    RedactedUdpNoise {
        reset: MaskRange,
    },
    UdpSalamander {
        password: SecretRef,
    },
    UdpSalamanderGecko {
        password: SecretRef,
        min_packet_size: u16,
        max_packet_size: u16,
    },
    UdpSudoku(SudokuMask),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct MaskRange {
    pub from: i32,
    pub to: i32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum FragmentPackets {
    All,
    TlsHello,
    Range { from: i64, to: i64 },
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SudokuAscii {
    Default,
    Entropy,
    PreferEntropy,
    Ascii,
    PreferAscii,
}

#[derive(Clone, PartialEq, Eq)]
pub struct SudokuMask {
    pub password: SecretRef,
    pub ascii: SudokuAscii,
    pub custom_table: Option<[u8; 8]>,
    pub padding_min: u8,
    pub padding_max: u8,
}

#[derive(Clone, PartialEq, Eq)]
pub struct XmcProfile {
    pub username: String,
    pub uuid: [u8; 16],
    pub textures_value: String,
    pub textures_signature: String,
}

#[derive(Clone, PartialEq, Eq)]
pub struct NoiseItem {
    pub rand: MaskRange,
    pub rand_range: Option<MaskRange>,
    pub packet: NoisePacket,
    pub delay: MaskRange,
}

#[derive(Clone, PartialEq, Eq)]
pub enum NoisePacket {
    None,
    Bytes(Vec<u8>),
    Segments(Vec<NoiseSegment>),
}

#[derive(Clone, PartialEq, Eq)]
pub enum NoiseSegment {
    Bytes(Vec<u8>),
    Random(MaskRange),
    RandomAscii(MaskRange),
    RandomDigit(MaskRange),
    Timestamp,
    Counter,
    Nonce,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum NodeState {
    Unknown,
    Active,
    Degraded,
    Isolated,
    Recovering,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Node {
    pub id: NodeId,
    pub display_name: DisplayName,
    pub endpoint: Endpoint,
    pub protocol: Protocol,
    pub options: ProtocolOptions,
    pub credentials: SecretRef,
    pub credential_id: CredentialId,
    pub link: LinkOptions,
    pub fingerprint: Fingerprint,
    pub state: NodeState,
}

impl Node {
    pub fn has_missing_secrets(&self) -> bool {
        self.link.final_mask.as_ref().is_some_and(|masks| {
            masks.iter().any(|mask| {
                matches!(
                    mask,
                    FinalMaskOption::RedactedHeader { .. }
                        | FinalMaskOption::RedactedTcpXmc { .. }
                        | FinalMaskOption::RedactedUdpNoise { .. }
                )
            })
        }) || self
            .try_remap_secret_refs(|reference| {
                if reference.is_missing() {
                    Err(())
                } else {
                    Ok(reference)
                }
            })
            .is_err()
    }

    /// Returns a copy with every secret reference remapped.
    pub fn try_remap_secret_refs<E>(
        &self,
        mut map: impl FnMut(SecretRef) -> Result<SecretRef, E>,
    ) -> Result<Self, E> {
        let mut node = self.clone();
        node.credentials = map(node.credentials)?;
        match &mut node.options {
            ProtocolOptions::WireGuard(options) => {
                if let Some(config) = &mut options.config {
                    config.private_key = map(config.private_key)?;
                    for peer in &mut config.peers {
                        if let Some(key) = &mut peer.preshared_key {
                            *key = map(*key)?;
                        }
                    }
                }
            }
            ProtocolOptions::Masque(options) => {
                if let MasqueAuthentication::Basic { user, pass } = &mut options.authentication {
                    *user = map(*user)?;
                    *pass = map(*pass)?;
                }
            }
            ProtocolOptions::Vless(_)
            | ProtocolOptions::Vmess(_)
            | ProtocolOptions::Trojan
            | ProtocolOptions::Shadowsocks(_)
            | ProtocolOptions::Hysteria2(_) => {}
        }
        if let Some(masks) = &mut node.link.final_mask {
            for mask in masks {
                match mask {
                    FinalMaskOption::TcpSudoku(mask) | FinalMaskOption::UdpSudoku(mask) => {
                        mask.password = map(mask.password)?;
                    }
                    FinalMaskOption::TcpXmc { password, .. }
                    | FinalMaskOption::UdpMkcpAes128Gcm { password }
                    | FinalMaskOption::UdpSalamander { password }
                    | FinalMaskOption::UdpSalamanderGecko { password, .. } => {
                        *password = map(*password)?;
                    }
                    FinalMaskOption::None
                    | FinalMaskOption::Header { .. }
                    | FinalMaskOption::RedactedHeader { .. }
                    | FinalMaskOption::RedactedTcpXmc { .. }
                    | FinalMaskOption::RedactedUdpNoise { .. }
                    | FinalMaskOption::TcpFragment { .. }
                    | FinalMaskOption::UdpMkcpHeader { .. }
                    | FinalMaskOption::UdpMkcpOriginal
                    | FinalMaskOption::UdpNoise { .. } => {}
                }
            }
        }
        Ok(node)
    }

    /// Recomputes the fingerprint after a credential identity changes.
    pub fn with_credential_id(
        mut self,
        credential_id: CredentialId,
    ) -> Result<Self, InputFieldError> {
        self.credential_id = credential_id;
        self.fingerprint = self.expected_fingerprint()?;
        Ok(self)
    }

    pub(crate) fn expected_fingerprint(&self) -> Result<Fingerprint, InputFieldError> {
        Fingerprint::compute(&CanonicalNodeKey {
            protocol: self.protocol,
            address: self.endpoint.address(),
            port: self.endpoint.port().get(),
            credential_id: self.credential_id.as_bytes(),
            transport: self.link.transport,
            security: self.link.security,
            sni: self.link.normalized_sni()?.as_deref(),
            path_or_service_name: self.link.path_or_service_name.as_deref(),
        })
    }

    pub(crate) fn same_non_display_semantics(&self, other: &Self) -> Result<bool, InputFieldError> {
        let self_sni = self.link.normalized_sni()?;
        let other_sni = other.link.normalized_sni()?;
        Ok(self.endpoint == other.endpoint
            && self.protocol == other.protocol
            && self.options == other.options
            && self.credential_id == other.credential_id
            && self.link.transport == other.link.transport
            && self.link.security == other.link.security
            && self_sni == other_sni
            && self.link.path_or_service_name == other.link.path_or_service_name
            && self.link.transport_options == other.link.transport_options
            && self.link.security_options == other.link.security_options
            && self.link.final_mask == other.link.final_mask)
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Fingerprint([u8; 32]);

impl Fingerprint {
    pub fn compute(key: &CanonicalNodeKey<'_>) -> Result<Self, InputFieldError> {
        let address = normalize_address(key.address)?;
        let sni = key.sni.map(normalize_domain).transpose()?;
        let _ = NonZeroU16::new(key.port).ok_or(InputFieldError::InvalidPort)?;
        let port = key.port.to_be_bytes();

        let fields = [
            key.protocol.as_key().as_bytes(),
            address.as_bytes(),
            port.as_slice(),
            key.credential_id,
            key.transport.as_key().as_bytes(),
            key.security.as_key().as_bytes(),
            sni.as_deref().unwrap_or("").as_bytes(),
            key.path_or_service_name.unwrap_or("").as_bytes(),
        ];
        let mut encoded = b"pcryoxy-node-v1".to_vec();
        for field in fields {
            let length = u32::try_from(field.len()).map_err(|_| InputFieldError::FieldTooLong)?;
            encoded.extend_from_slice(&length.to_be_bytes());
            encoded.extend_from_slice(field);
        }
        Ok(Self(sha256(&encoded)))
    }

    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

pub struct CanonicalNodeKey<'a> {
    pub protocol: Protocol,
    pub address: &'a str,
    pub port: u16,
    pub credential_id: &'a [u8; 32],
    pub transport: Transport,
    pub security: Security,
    pub sni: Option<&'a str>,
    pub path_or_service_name: Option<&'a str>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum InputFieldError {
    EmptyDisplayName,
    InvalidAddress,
    InvalidPort,
    FieldTooLong,
}

fn normalize_address(value: &str) -> Result<String, InputFieldError> {
    if value.parse::<Ipv4Addr>().is_ok() || value.parse::<Ipv6Addr>().is_ok() {
        return value
            .parse::<IpAddr>()
            .map(|address| address.to_string())
            .map_err(|_| InputFieldError::InvalidAddress);
    }
    normalize_domain(value)
}

fn normalize_domain(value: &str) -> Result<String, InputFieldError> {
    let value = value.trim_end_matches('.');
    let ascii = idna::domain_to_ascii(value).map_err(|_| InputFieldError::InvalidAddress)?;
    if ascii.is_empty()
        || ascii.len() > 253
        || ascii.starts_with('.')
        || ascii.ends_with('.')
        || ascii.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
    {
        return Err(InputFieldError::InvalidAddress);
    }
    Ok(ascii.to_ascii_lowercase())
}

fn sha256(input: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut state = [
        0x6a09e667_u32,
        0xbb67ae85,
        0x3c6ef372,
        0xa54ff53a,
        0x510e527f,
        0x9b05688c,
        0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut padded = input.to_vec();
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut words = [0_u32; 64];
        for (index, word) in words[..16].iter_mut().enumerate() {
            let offset = index * 4;
            *word = u32::from_be_bytes(chunk[offset..offset + 4].try_into().expect("chunk"));
        }
        for index in 16..64 {
            let s0 = words[index - 15].rotate_right(7)
                ^ words[index - 15].rotate_right(18)
                ^ (words[index - 15] >> 3);
            let s1 = words[index - 2].rotate_right(17)
                ^ words[index - 2].rotate_right(19)
                ^ (words[index - 2] >> 10);
            words[index] = words[index - 16]
                .wrapping_add(s0)
                .wrapping_add(words[index - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for index in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let choice = (e & f) ^ (!e & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(choice)
                .wrapping_add(K[index])
                .wrapping_add(words[index]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let majority = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(majority);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    let mut output = [0_u8; 32];
    for (index, word) in state.into_iter().enumerate() {
        output[index * 4..index * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    output
}

impl fmt::Debug for InputFieldError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::EmptyDisplayName => "EmptyDisplayName",
            Self::InvalidAddress => "InvalidAddress",
            Self::InvalidPort => "InvalidPort",
            Self::FieldTooLong => "FieldTooLong",
        })
    }
}
