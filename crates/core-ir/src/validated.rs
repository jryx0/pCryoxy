use std::collections::{HashMap, HashSet};
use std::fmt;
use std::num::{NonZeroU16, NonZeroU64};

use zeroize::Zeroizing;

use crate::group::{GroupId, Member, ProxyGroup};
use crate::node::{
    CongestionControl, CredentialId, DisplayName, Endpoint, FinalMaskOption, Fingerprint,
    FragmentPackets, Hysteria2Options, InputFieldError, LinkOptions, MaskRange,
    MasqueAuthentication, MasqueOptions, Node, NodeId, NodeState, NoiseItem, NoisePacket,
    NoiseSegment, Protocol, ProtocolOptions, RealityOptions, SecretRef, Security, SecurityOptions,
    ShadowsocksCipher, ShadowsocksOptions, SudokuAscii, SudokuMask, TlsOptions, Transport,
    TransportOptions, VlessEncryption, VlessFlow, VlessOptions, VmessCipher, VmessOptions,
    WireGuardConfig, WireGuardOptions, WireGuardPeer, XHttpMode, XmcProfile,
};
use crate::routing::{
    Action, DomainMatch, IpCidr, IpMatch, Network, PortRange, RoutingRule, RuleId, SniffProtocol,
};

#[derive(Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub revision: NonZeroU64,
    pub nodes: Vec<Node>,
    pub groups: Vec<ProxyGroup>,
    pub rules: Vec<RoutingRule>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct ValidatedSnapshot(Snapshot);

impl ValidatedSnapshot {
    pub fn as_snapshot(&self) -> &Snapshot {
        &self.0
    }

    pub fn into_snapshot(self) -> Snapshot {
        self.0
    }

    pub fn to_stored(&self) -> StoredSnapshot {
        StoredSnapshot::from_validated(self)
    }
}

#[derive(PartialEq, Eq)]
pub struct StoredSnapshot {
    schema_version: Option<u32>,
    revision: u64,
    nodes: Vec<StoredNode>,
    groups: Vec<StoredGroup>,
    rules: Vec<StoredRule>,
}

impl StoredSnapshot {
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, InputError> {
        let mut writer = WireWriter::new();
        self.write(&mut writer)?;
        Ok(Zeroizing::new(writer.into_bytes()))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, InputError> {
        let mut reader = WireReader::new(bytes);
        let value = Self::read(&mut reader)?;
        reader.finish()?;
        Ok(value)
    }

    pub const fn schema_version(&self) -> Option<u32> {
        self.schema_version
    }

    fn from_validated(snapshot: &ValidatedSnapshot) -> Self {
        Self {
            schema_version: Some(1),
            revision: snapshot.0.revision.get(),
            nodes: snapshot.0.nodes.iter().map(StoredNode::from).collect(),
            groups: snapshot.0.groups.iter().map(StoredGroup::from).collect(),
            rules: snapshot.0.rules.iter().map(StoredRule::from).collect(),
        }
    }

    pub fn restore(&self) -> Result<Snapshot, InputError> {
        match self.schema_version {
            None | Some(1) => {}
            Some(version) => return Err(InputError::UnsupportedSchemaVersion(version)),
        }
        if self.schema_version.is_none()
            && self.nodes.iter().any(|node| {
                matches!(
                    node.options,
                    StoredProtocolOptions::WireGuardV1(_) | StoredProtocolOptions::MasqueV1(_)
                ) || node.link.final_mask.as_ref().is_some_and(|masks| {
                    masks
                        .iter()
                        .any(|mask| matches!(mask, StoredFinalMaskOption::V1(_)))
                })
            })
        {
            return Err(InputError::InvalidStoredData);
        }
        let revision = NonZeroU64::new(self.revision).ok_or(InputError::RevisionNotIncreased)?;
        let nodes = self
            .nodes
            .iter()
            .map(StoredNode::restore)
            .collect::<Result<Vec<_>, _>>()?;
        let snapshot = Snapshot {
            revision,
            nodes,
            groups: self.groups.iter().map(StoredGroup::restore).collect(),
            rules: self.rules.iter().map(StoredRule::restore).collect(),
        };
        validate_candidate(&snapshot, None, None)?;
        Ok(snapshot)
    }
}

const SNAPSHOT_MAGIC: &[u8; 8] = b"PCRYIR01";
const SNAPSHOT_SCHEMA: u8 = 1;
const CODEC_MAX_BYTES: usize = 16 * 1024 * 1024;
const CODEC_MAX_ITEMS: usize = 1 << 20;

struct WireWriter(Vec<u8>);

impl WireWriter {
    fn new() -> Self {
        let mut value = Vec::with_capacity(1024);
        value.extend_from_slice(SNAPSHOT_MAGIC);
        value.push(SNAPSHOT_SCHEMA);
        Self(value)
    }

    fn into_bytes(self) -> Vec<u8> {
        self.0
    }

    fn bytes(&mut self, bytes: &[u8]) -> Result<(), InputError> {
        if bytes.len() > CODEC_MAX_ITEMS {
            return Err(InputError::InvalidStoredData);
        }
        self.u32(u32::try_from(bytes.len()).map_err(|_| InputError::InvalidStoredData)?);
        self.0.extend_from_slice(bytes);
        self.bound()
    }

    fn string(&mut self, value: &str) -> Result<(), InputError> {
        self.bytes(value.as_bytes())
    }

    fn strings(&mut self, values: &[String]) -> Result<(), InputError> {
        self.items(values, |writer, value| writer.string(value))
    }

    fn byte(&mut self, value: u8) {
        self.0.push(value);
    }

    fn bool(&mut self, value: bool) {
        self.byte(u8::from(value));
    }

    fn u16(&mut self, value: u16) {
        self.0.extend_from_slice(&value.to_be_bytes());
    }

    fn u32(&mut self, value: u32) {
        self.0.extend_from_slice(&value.to_be_bytes());
    }

    fn u64(&mut self, value: u64) {
        self.0.extend_from_slice(&value.to_be_bytes());
    }

    fn option<T>(
        &mut self,
        value: &Option<T>,
        encode: impl FnOnce(&mut Self, &T) -> Result<(), InputError>,
    ) -> Result<(), InputError> {
        match value {
            Some(value) => {
                self.bool(true);
                encode(self, value)
            }
            None => {
                self.bool(false);
                Ok(())
            }
        }
    }

    fn items<T>(
        &mut self,
        values: &[T],
        encode: impl Fn(&mut Self, &T) -> Result<(), InputError>,
    ) -> Result<(), InputError> {
        self.u32(u32::try_from(values.len()).map_err(|_| InputError::InvalidStoredData)?);
        for value in values {
            encode(self, value)?;
        }
        self.bound()
    }

    fn ip(&mut self, value: &std::net::IpAddr) {
        match value {
            std::net::IpAddr::V4(value) => {
                self.byte(4);
                self.0.extend_from_slice(&value.octets());
            }
            std::net::IpAddr::V6(value) => {
                self.byte(6);
                self.0.extend_from_slice(&value.octets());
            }
        }
    }

    fn bound(&self) -> Result<(), InputError> {
        (self.0.len() <= CODEC_MAX_BYTES)
            .then_some(())
            .ok_or(InputError::InvalidStoredData)
    }
}

struct WireReader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> WireReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn finish(&self) -> Result<(), InputError> {
        (self.offset == self.bytes.len())
            .then_some(())
            .ok_or(InputError::InvalidStoredData)
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], InputError> {
        let end = self
            .offset
            .checked_add(length)
            .ok_or(InputError::InvalidStoredData)?;
        let value = self
            .bytes
            .get(self.offset..end)
            .ok_or(InputError::InvalidStoredData)?;
        self.offset = end;
        Ok(value)
    }

    fn byte(&mut self) -> Result<u8, InputError> {
        Ok(self.take(1)?[0])
    }

    fn bool(&mut self) -> Result<bool, InputError> {
        match self.byte()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(InputError::InvalidStoredData),
        }
    }

    fn u16(&mut self) -> Result<u16, InputError> {
        Ok(u16::from_be_bytes(
            self.take(2)?
                .try_into()
                .map_err(|_| InputError::InvalidStoredData)?,
        ))
    }

    fn u32(&mut self) -> Result<u32, InputError> {
        Ok(u32::from_be_bytes(
            self.take(4)?
                .try_into()
                .map_err(|_| InputError::InvalidStoredData)?,
        ))
    }

    fn u64(&mut self) -> Result<u64, InputError> {
        Ok(u64::from_be_bytes(
            self.take(8)?
                .try_into()
                .map_err(|_| InputError::InvalidStoredData)?,
        ))
    }

    fn bytes(&mut self) -> Result<&'a [u8], InputError> {
        let length = self.u32()? as usize;
        if length > CODEC_MAX_ITEMS {
            return Err(InputError::InvalidStoredData);
        }
        self.take(length)
    }

    fn string(&mut self) -> Result<String, InputError> {
        std::str::from_utf8(self.bytes()?)
            .map(str::to_owned)
            .map_err(|_| InputError::InvalidStoredData)
    }

    fn strings(&mut self) -> Result<Vec<String>, InputError> {
        self.items(Self::string)
    }

    fn option<T>(
        &mut self,
        decode: impl FnOnce(&mut Self) -> Result<T, InputError>,
    ) -> Result<Option<T>, InputError> {
        if self.bool()? {
            decode(self).map(Some)
        } else {
            Ok(None)
        }
    }

    fn items<T>(
        &mut self,
        decode: impl Fn(&mut Self) -> Result<T, InputError>,
    ) -> Result<Vec<T>, InputError> {
        let length = self.u32()? as usize;
        if length > CODEC_MAX_ITEMS {
            return Err(InputError::InvalidStoredData);
        }
        let mut values = Vec::with_capacity(length.min(1024));
        for _ in 0..length {
            values.push(decode(self)?);
        }
        Ok(values)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], InputError> {
        self.take(N)?
            .try_into()
            .map_err(|_| InputError::InvalidStoredData)
    }

    fn ip(&mut self) -> Result<std::net::IpAddr, InputError> {
        match self.byte()? {
            4 => Ok(std::net::Ipv4Addr::from(self.array::<4>()?).into()),
            6 => Ok(std::net::Ipv6Addr::from(self.array::<16>()?).into()),
            _ => Err(InputError::InvalidStoredData),
        }
    }
}

fn tag<T>(values: &[T], value: &T) -> Result<u8, InputError>
where
    T: PartialEq + Eq,
{
    u8::try_from(
        values
            .iter()
            .position(|candidate| candidate == value)
            .ok_or(InputError::InvalidStoredData)?,
    )
    .map_err(|_| InputError::InvalidStoredData)
}

fn from_tag<T: Copy>(values: &[T], value: u8) -> Result<T, InputError> {
    values
        .get(value as usize)
        .copied()
        .ok_or(InputError::InvalidStoredData)
}

fn write_u64(writer: &mut WireWriter, value: u64) {
    writer.u64(value);
}

fn write_congestion(writer: &mut WireWriter, value: &CongestionControl) -> Result<(), InputError> {
    writer.byte(tag(
        &[
            CongestionControl::Cubic,
            CongestionControl::Bbr,
            CongestionControl::Brutal,
        ],
        value,
    )?);
    Ok(())
}

fn read_congestion(reader: &mut WireReader<'_>) -> Result<CongestionControl, InputError> {
    from_tag(
        &[
            CongestionControl::Cubic,
            CongestionControl::Bbr,
            CongestionControl::Brutal,
        ],
        reader.byte()?,
    )
}

fn write_cidr(writer: &mut WireWriter, value: &IpCidr) -> Result<(), InputError> {
    writer.ip(&value.network());
    writer.byte(value.prefix_len());
    Ok(())
}

fn read_cidr(reader: &mut WireReader<'_>) -> Result<IpCidr, InputError> {
    let network = reader.ip()?;
    let prefix = reader.byte()?;
    IpCidr::new(network, prefix).map_err(|_| InputError::InvalidStoredData)
}

fn write_wireguard_peer(writer: &mut WireWriter, peer: &WireGuardPeer) -> Result<(), InputError> {
    writer.0.extend_from_slice(&peer.public_key);
    writer.string(peer.endpoint.address())?;
    writer.u16(peer.endpoint.port().get());
    writer.items(&peer.allowed_ips, write_cidr)?;
    writer.option(&peer.preshared_key, |writer, value| {
        writer.u64(value.stored());
        Ok(())
    })?;
    writer.u16(peer.keep_alive_seconds);
    Ok(())
}

fn read_wireguard_peer(reader: &mut WireReader<'_>) -> Result<WireGuardPeer, InputError> {
    Ok(WireGuardPeer {
        public_key: reader.array()?,
        endpoint: {
            let address = reader.string()?;
            let port = reader.u16()?;
            Endpoint::new(address, port).map_err(|_| InputError::InvalidStoredData)?
        },
        allowed_ips: reader.items(read_cidr)?,
        preshared_key: reader.option(|reader| reader.u64().map(SecretRef::from_stored))?,
        keep_alive_seconds: reader.u16()?,
    })
}

impl StoredSnapshot {
    fn write(&self, writer: &mut WireWriter) -> Result<(), InputError> {
        writer.option(&self.schema_version, |writer, value| {
            writer.u32(*value);
            Ok(())
        })?;
        writer.u64(self.revision);
        writer.items(&self.nodes, |writer, value| value.write(writer))?;
        writer.items(&self.groups, |writer, value| value.write(writer))?;
        writer.items(&self.rules, |writer, value| value.write(writer))?;
        writer.bound()
    }

    fn read(reader: &mut WireReader<'_>) -> Result<Self, InputError> {
        if reader.take(SNAPSHOT_MAGIC.len())? != SNAPSHOT_MAGIC || reader.byte()? != SNAPSHOT_SCHEMA
        {
            return Err(InputError::InvalidStoredData);
        }
        let value = Self {
            schema_version: reader.option(WireReader::u32)?,
            revision: reader.u64()?,
            nodes: reader.items(StoredNode::read)?,
            groups: reader.items(StoredGroup::read)?,
            rules: reader.items(StoredRule::read)?,
        };
        match value.schema_version {
            None | Some(1) => Ok(value),
            Some(_) => Err(InputError::InvalidStoredData),
        }
    }
}

#[derive(PartialEq, Eq)]
struct StoredNode {
    id: u64,
    display_name: String,
    endpoint_address: String,
    endpoint_port: u16,
    protocol: Protocol,
    options: StoredProtocolOptions,
    credentials: u64,
    credential_id: [u8; 32],
    link: StoredLink,
    fingerprint: [u8; 32],
    state: NodeState,
}

impl From<&Node> for StoredNode {
    fn from(node: &Node) -> Self {
        Self {
            id: node.id.0,
            display_name: node.display_name.as_str().to_owned(),
            endpoint_address: node.endpoint.address().to_owned(),
            endpoint_port: node.endpoint.port().get(),
            protocol: node.protocol,
            options: StoredProtocolOptions::from(&node.options),
            credentials: node.credentials.stored(),
            credential_id: *node.credential_id.as_bytes(),
            link: StoredLink::from(&node.link),
            fingerprint: *node.fingerprint.as_bytes(),
            state: node.state,
        }
    }
}

impl StoredNode {
    fn write(&self, writer: &mut WireWriter) -> Result<(), InputError> {
        writer.u64(self.id);
        writer.string(&self.display_name)?;
        writer.string(&self.endpoint_address)?;
        writer.u16(self.endpoint_port);
        writer.byte(tag(
            &[
                Protocol::Vless,
                Protocol::Vmess,
                Protocol::Trojan,
                Protocol::Shadowsocks,
                Protocol::Hysteria2,
                Protocol::WireGuard,
                Protocol::Masque,
            ],
            &self.protocol,
        )?);
        self.options.write(writer)?;
        writer.u64(self.credentials);
        writer.0.extend_from_slice(&self.credential_id);
        self.link.write(writer)?;
        writer.0.extend_from_slice(&self.fingerprint);
        writer.byte(tag(
            &[
                NodeState::Unknown,
                NodeState::Active,
                NodeState::Degraded,
                NodeState::Isolated,
                NodeState::Recovering,
            ],
            &self.state,
        )?);
        writer.bound()
    }

    fn read(reader: &mut WireReader<'_>) -> Result<Self, InputError> {
        Ok(Self {
            id: reader.u64()?,
            display_name: reader.string()?,
            endpoint_address: reader.string()?,
            endpoint_port: reader.u16()?,
            protocol: from_tag(
                &[
                    Protocol::Vless,
                    Protocol::Vmess,
                    Protocol::Trojan,
                    Protocol::Shadowsocks,
                    Protocol::Hysteria2,
                    Protocol::WireGuard,
                    Protocol::Masque,
                ],
                reader.byte()?,
            )?,
            options: StoredProtocolOptions::read(reader)?,
            credentials: reader.u64()?,
            credential_id: reader.array()?,
            link: StoredLink::read(reader)?,
            fingerprint: reader.array()?,
            state: from_tag(
                &[
                    NodeState::Unknown,
                    NodeState::Active,
                    NodeState::Degraded,
                    NodeState::Isolated,
                    NodeState::Recovering,
                ],
                reader.byte()?,
            )?,
        })
    }

    fn restore(&self) -> Result<Node, InputError> {
        if matches!(
            self.options,
            StoredProtocolOptions::Hysteria2 {
                hop_interval_seconds: Some(0),
                ..
            }
        ) {
            return Err(InputError::InvalidStoredData);
        }
        let node_id = NodeId(self.id);
        let display_name = DisplayName::new(self.display_name.clone())
            .map_err(|error| InputError::InvalidNodeField { node_id, error })?;
        let endpoint = Endpoint::new(self.endpoint_address.clone(), self.endpoint_port)
            .map_err(|error| InputError::InvalidNodeField { node_id, error })?;
        Ok(Node {
            id: node_id,
            display_name,
            endpoint,
            protocol: self.protocol,
            options: self.options.restore(),
            credentials: SecretRef::from_stored(self.credentials),
            credential_id: CredentialId::from_bytes(self.credential_id),
            link: self.link.restore(),
            fingerprint: Fingerprint::from_bytes(self.fingerprint),
            state: self.state,
        })
    }
}

#[derive(PartialEq, Eq)]
enum StoredProtocolOptions {
    Vless {
        flow: VlessFlow,
        encryption: StoredVlessEncryption,
    },
    Vmess {
        alter_id: u16,
        cipher: VmessCipher,
    },
    Trojan,
    Shadowsocks {
        cipher: ShadowsocksCipher,
    },
    Hysteria2 {
        congestion_control: CongestionControl,
        hop_interval_seconds: Option<u16>,
    },
    WireGuard {
        peers: Vec<std::net::IpAddr>,
        reserved: Option<[u8; 3]>,
    },
    WireGuardV1(WireGuardOptions),
    Masque {
        congestion_control: CongestionControl,
    },
    MasqueV1(MasqueOptions),
}

impl From<&ProtocolOptions> for StoredProtocolOptions {
    fn from(options: &ProtocolOptions) -> Self {
        match options {
            ProtocolOptions::Vless(options) => Self::Vless {
                flow: options.flow,
                encryption: StoredVlessEncryption::from(&options.encryption),
            },
            ProtocolOptions::Vmess(options) => Self::Vmess {
                alter_id: options.alter_id,
                cipher: options.cipher,
            },
            ProtocolOptions::Trojan => Self::Trojan,
            ProtocolOptions::Shadowsocks(options) => Self::Shadowsocks {
                cipher: options.cipher,
            },
            ProtocolOptions::Hysteria2(options) => Self::Hysteria2 {
                congestion_control: options.congestion_control,
                hop_interval_seconds: options.hop_interval_seconds.map(NonZeroU16::get),
            },
            ProtocolOptions::WireGuard(options) => match options.legacy_peer_ips() {
                Some(peers) => Self::WireGuard {
                    peers: peers.to_vec(),
                    reserved: options.legacy_reserved(),
                },
                None => Self::WireGuardV1(options.clone()),
            },
            ProtocolOptions::Masque(options)
                if matches!(options.authentication, MasqueAuthentication::Legacy) =>
            {
                Self::Masque {
                    congestion_control: options.congestion_control,
                }
            }
            ProtocolOptions::Masque(options) => Self::MasqueV1(options.clone()),
        }
    }
}

impl StoredProtocolOptions {
    fn write(&self, writer: &mut WireWriter) -> Result<(), InputError> {
        match self {
            Self::Vless { flow, encryption } => {
                writer.byte(0);
                writer.byte(tag(&[VlessFlow::None, VlessFlow::XtlsRprxVision], flow)?);
                encryption.write(writer)?;
            }
            Self::Vmess { alter_id, cipher } => {
                writer.byte(1);
                writer.u16(*alter_id);
                writer.byte(tag(
                    &[
                        VmessCipher::Auto,
                        VmessCipher::Aes128Gcm,
                        VmessCipher::Chacha20Poly1305,
                        VmessCipher::Zero,
                    ],
                    cipher,
                )?);
            }
            Self::Trojan => writer.byte(2),
            Self::Shadowsocks { cipher } => {
                writer.byte(3);
                writer.byte(tag(
                    &[
                        ShadowsocksCipher::Aes128Gcm,
                        ShadowsocksCipher::Aes256Gcm,
                        ShadowsocksCipher::Chacha20Poly1305,
                        ShadowsocksCipher::Ss2022Blake3Aes128Gcm,
                        ShadowsocksCipher::Ss2022Blake3Aes256Gcm,
                        ShadowsocksCipher::Ss2022Blake3Chacha20Poly1305,
                    ],
                    cipher,
                )?);
            }
            Self::Hysteria2 {
                congestion_control,
                hop_interval_seconds,
            } => {
                writer.byte(4);
                write_congestion(writer, congestion_control)?;
                writer.option(hop_interval_seconds, |writer, value| {
                    writer.u16(*value);
                    Ok(())
                })?;
            }
            Self::WireGuard { peers, reserved } => {
                writer.byte(5);
                writer.items(peers, |writer, peer| {
                    writer.ip(peer);
                    Ok(())
                })?;
                writer.option(reserved, |writer, bytes| {
                    writer.0.extend_from_slice(bytes);
                    Ok(())
                })?;
            }
            Self::WireGuardV1(options) => {
                writer.byte(6);
                let config = options.config().ok_or(InputError::InvalidStoredData)?;
                write_u64(writer, config.private_key.stored());
                writer.items(&config.addresses, write_cidr)?;
                writer.items(&config.peers, write_wireguard_peer)?;
                writer.option(&config.mtu, |writer, value| {
                    writer.u16(*value);
                    Ok(())
                })?;
                writer.option(&config.reserved, |writer, bytes| {
                    writer.0.extend_from_slice(bytes);
                    Ok(())
                })?;
            }
            Self::Masque { congestion_control } => {
                writer.byte(7);
                write_congestion(writer, congestion_control)?;
            }
            Self::MasqueV1(options) => {
                writer.byte(8);
                write_congestion(writer, &options.congestion_control)?;
                match options.authentication {
                    MasqueAuthentication::Legacy => writer.byte(0),
                    MasqueAuthentication::Basic { user, pass } => {
                        writer.byte(1);
                        writer.u64(user.stored());
                        writer.u64(pass.stored());
                    }
                }
                writer.items(&options.remote_dns, |writer, ip| {
                    writer.ip(ip);
                    Ok(())
                })?;
            }
        }
        writer.bound()
    }

    fn read(reader: &mut WireReader<'_>) -> Result<Self, InputError> {
        match reader.byte()? {
            0 => Ok(Self::Vless {
                flow: from_tag(
                    &[VlessFlow::None, VlessFlow::XtlsRprxVision],
                    reader.byte()?,
                )?,
                encryption: StoredVlessEncryption::read(reader)?,
            }),
            1 => Ok(Self::Vmess {
                alter_id: reader.u16()?,
                cipher: from_tag(
                    &[
                        VmessCipher::Auto,
                        VmessCipher::Aes128Gcm,
                        VmessCipher::Chacha20Poly1305,
                        VmessCipher::Zero,
                    ],
                    reader.byte()?,
                )?,
            }),
            2 => Ok(Self::Trojan),
            3 => Ok(Self::Shadowsocks {
                cipher: from_tag(
                    &[
                        ShadowsocksCipher::Aes128Gcm,
                        ShadowsocksCipher::Aes256Gcm,
                        ShadowsocksCipher::Chacha20Poly1305,
                        ShadowsocksCipher::Ss2022Blake3Aes128Gcm,
                        ShadowsocksCipher::Ss2022Blake3Aes256Gcm,
                        ShadowsocksCipher::Ss2022Blake3Chacha20Poly1305,
                    ],
                    reader.byte()?,
                )?,
            }),
            4 => Ok(Self::Hysteria2 {
                congestion_control: read_congestion(reader)?,
                hop_interval_seconds: reader.option(WireReader::u16)?,
            }),
            5 => Ok(Self::WireGuard {
                peers: reader.items(WireReader::ip)?,
                reserved: reader.option(WireReader::array::<3>)?,
            }),
            6 => Ok(Self::WireGuardV1(WireGuardOptions::configured(
                WireGuardConfig {
                    private_key: SecretRef::from_stored(reader.u64()?),
                    addresses: reader.items(read_cidr)?,
                    peers: reader.items(read_wireguard_peer)?,
                    mtu: reader.option(WireReader::u16)?,
                    reserved: reader.option(WireReader::array::<3>)?,
                },
            ))),
            7 => Ok(Self::Masque {
                congestion_control: read_congestion(reader)?,
            }),
            8 => Ok(Self::MasqueV1(MasqueOptions {
                congestion_control: read_congestion(reader)?,
                authentication: match reader.byte()? {
                    0 => MasqueAuthentication::Legacy,
                    1 => MasqueAuthentication::Basic {
                        user: SecretRef::from_stored(reader.u64()?),
                        pass: SecretRef::from_stored(reader.u64()?),
                    },
                    _ => return Err(InputError::InvalidStoredData),
                },
                remote_dns: reader.items(WireReader::ip)?,
            })),
            _ => Err(InputError::InvalidStoredData),
        }
    }

    fn restore(&self) -> ProtocolOptions {
        match self {
            Self::Vless { flow, encryption } => ProtocolOptions::Vless(VlessOptions {
                flow: *flow,
                encryption: encryption.restore(),
            }),
            Self::Vmess { alter_id, cipher } => ProtocolOptions::Vmess(VmessOptions {
                alter_id: *alter_id,
                cipher: *cipher,
            }),
            Self::Trojan => ProtocolOptions::Trojan,
            Self::Shadowsocks { cipher } => {
                ProtocolOptions::Shadowsocks(ShadowsocksOptions { cipher: *cipher })
            }
            Self::Hysteria2 {
                congestion_control,
                hop_interval_seconds,
            } => ProtocolOptions::Hysteria2(Hysteria2Options {
                congestion_control: *congestion_control,
                hop_interval_seconds: hop_interval_seconds.and_then(NonZeroU16::new),
            }),
            Self::WireGuard { peers, reserved } => {
                ProtocolOptions::WireGuard(WireGuardOptions::from_legacy(peers.clone(), *reserved))
            }
            Self::WireGuardV1(options) => ProtocolOptions::WireGuard(options.clone()),
            Self::Masque { congestion_control } => ProtocolOptions::Masque(MasqueOptions {
                congestion_control: *congestion_control,
                authentication: MasqueAuthentication::Legacy,
                remote_dns: Vec::new(),
            }),
            Self::MasqueV1(options) => ProtocolOptions::Masque(options.clone()),
        }
    }
}

#[derive(PartialEq, Eq)]
enum StoredVlessEncryption {
    None,
    Native(String),
}

impl From<&VlessEncryption> for StoredVlessEncryption {
    fn from(encryption: &VlessEncryption) -> Self {
        match encryption {
            VlessEncryption::None => Self::None,
            VlessEncryption::Native(value) => Self::Native(value.clone()),
        }
    }
}

impl StoredVlessEncryption {
    fn write(&self, writer: &mut WireWriter) -> Result<(), InputError> {
        match self {
            Self::None => writer.byte(0),
            Self::Native(value) => {
                writer.byte(1);
                writer.string(value)?;
            }
        }
        Ok(())
    }

    fn read(reader: &mut WireReader<'_>) -> Result<Self, InputError> {
        match reader.byte()? {
            0 => Ok(Self::None),
            1 => Ok(Self::Native(reader.string()?)),
            _ => Err(InputError::InvalidStoredData),
        }
    }

    fn restore(&self) -> VlessEncryption {
        match self {
            Self::None => VlessEncryption::None,
            Self::Native(value) => VlessEncryption::Native(value.clone()),
        }
    }
}

#[derive(PartialEq, Eq)]
struct StoredLink {
    transport: Transport,
    security: Security,
    sni: Option<String>,
    path_or_service_name: Option<String>,
    transport_options: StoredTransportOptions,
    security_options: StoredSecurityOptions,
    final_mask: Option<Vec<StoredFinalMaskOption>>,
}

impl From<&LinkOptions> for StoredLink {
    fn from(link: &LinkOptions) -> Self {
        Self {
            transport: link.transport,
            security: link.security,
            sni: link.sni.clone(),
            path_or_service_name: link.path_or_service_name.clone(),
            transport_options: StoredTransportOptions::from(&link.transport_options),
            security_options: StoredSecurityOptions::from(&link.security_options),
            final_mask: link
                .final_mask
                .as_ref()
                .map(|options| options.iter().map(StoredFinalMaskOption::from).collect()),
        }
    }
}

impl StoredLink {
    fn write(&self, writer: &mut WireWriter) -> Result<(), InputError> {
        writer.byte(tag(
            &[
                Transport::Raw,
                Transport::XHttp,
                Transport::WebSocket,
                Transport::HttpUpgrade,
                Transport::Grpc,
                Transport::Quic,
                Transport::Native,
            ],
            &self.transport,
        )?);
        writer.byte(tag(
            &[Security::None, Security::Tls, Security::Reality],
            &self.security,
        )?);
        writer.option(&self.sni, |writer, value| writer.string(value))?;
        writer.option(&self.path_or_service_name, |writer, value| {
            writer.string(value)
        })?;
        self.transport_options.write(writer)?;
        self.security_options.write(writer)?;
        writer.option(&self.final_mask, |writer, masks| {
            writer.items(masks, |writer, value| value.write(writer))
        })?;
        writer.bound()
    }

    fn read(reader: &mut WireReader<'_>) -> Result<Self, InputError> {
        Ok(Self {
            transport: from_tag(
                &[
                    Transport::Raw,
                    Transport::XHttp,
                    Transport::WebSocket,
                    Transport::HttpUpgrade,
                    Transport::Grpc,
                    Transport::Quic,
                    Transport::Native,
                ],
                reader.byte()?,
            )?,
            security: from_tag(
                &[Security::None, Security::Tls, Security::Reality],
                reader.byte()?,
            )?,
            sni: reader.option(WireReader::string)?,
            path_or_service_name: reader.option(WireReader::string)?,
            transport_options: StoredTransportOptions::read(reader)?,
            security_options: StoredSecurityOptions::read(reader)?,
            final_mask: reader.option(|reader| reader.items(StoredFinalMaskOption::read))?,
        })
    }

    fn restore(&self) -> LinkOptions {
        LinkOptions {
            transport: self.transport,
            security: self.security,
            sni: self.sni.clone(),
            path_or_service_name: self.path_or_service_name.clone(),
            transport_options: self.transport_options.restore(),
            security_options: self.security_options.restore(),
            final_mask: self
                .final_mask
                .as_ref()
                .map(|options| options.iter().map(StoredFinalMaskOption::restore).collect()),
        }
    }
}

#[derive(PartialEq, Eq)]
enum StoredTransportOptions {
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

impl From<&TransportOptions> for StoredTransportOptions {
    fn from(options: &TransportOptions) -> Self {
        match options {
            TransportOptions::Raw => Self::Raw,
            TransportOptions::XHttp {
                mode,
                keep_alive_period_ms,
            } => Self::XHttp {
                mode: *mode,
                keep_alive_period_ms: *keep_alive_period_ms,
            },
            TransportOptions::WebSocket {
                max_early_data,
                early_data_header,
            } => Self::WebSocket {
                max_early_data: *max_early_data,
                early_data_header: early_data_header.clone(),
            },
            TransportOptions::HttpUpgrade => Self::HttpUpgrade,
            TransportOptions::Grpc { multi_mode } => Self::Grpc {
                multi_mode: *multi_mode,
            },
            TransportOptions::Quic => Self::Quic,
            TransportOptions::Native => Self::Native,
        }
    }
}

impl StoredTransportOptions {
    fn write(&self, writer: &mut WireWriter) -> Result<(), InputError> {
        match self {
            Self::Raw => writer.byte(0),
            Self::XHttp {
                mode,
                keep_alive_period_ms,
            } => {
                writer.byte(1);
                writer.byte(tag(
                    &[
                        XHttpMode::Auto,
                        XHttpMode::PacketUp,
                        XHttpMode::StreamUp,
                        XHttpMode::StreamOne,
                    ],
                    mode,
                )?);
                writer.option(keep_alive_period_ms, |writer, value| {
                    writer.u32(*value);
                    Ok(())
                })?;
            }
            Self::WebSocket {
                max_early_data,
                early_data_header,
            } => {
                writer.byte(2);
                writer.u32(*max_early_data);
                writer.option(early_data_header, |writer, value| writer.string(value))?;
            }
            Self::HttpUpgrade => writer.byte(3),
            Self::Grpc { multi_mode } => {
                writer.byte(4);
                writer.bool(*multi_mode);
            }
            Self::Quic => writer.byte(5),
            Self::Native => writer.byte(6),
        }
        writer.bound()
    }

    fn read(reader: &mut WireReader<'_>) -> Result<Self, InputError> {
        match reader.byte()? {
            0 => Ok(Self::Raw),
            1 => Ok(Self::XHttp {
                mode: from_tag(
                    &[
                        XHttpMode::Auto,
                        XHttpMode::PacketUp,
                        XHttpMode::StreamUp,
                        XHttpMode::StreamOne,
                    ],
                    reader.byte()?,
                )?,
                keep_alive_period_ms: reader.option(WireReader::u32)?,
            }),
            2 => Ok(Self::WebSocket {
                max_early_data: reader.u32()?,
                early_data_header: reader.option(WireReader::string)?,
            }),
            3 => Ok(Self::HttpUpgrade),
            4 => Ok(Self::Grpc {
                multi_mode: reader.bool()?,
            }),
            5 => Ok(Self::Quic),
            6 => Ok(Self::Native),
            _ => Err(InputError::InvalidStoredData),
        }
    }

    fn restore(&self) -> TransportOptions {
        match self {
            Self::Raw => TransportOptions::Raw,
            Self::XHttp {
                mode,
                keep_alive_period_ms,
            } => TransportOptions::XHttp {
                mode: *mode,
                keep_alive_period_ms: *keep_alive_period_ms,
            },
            Self::WebSocket {
                max_early_data,
                early_data_header,
            } => TransportOptions::WebSocket {
                max_early_data: *max_early_data,
                early_data_header: early_data_header.clone(),
            },
            Self::HttpUpgrade => TransportOptions::HttpUpgrade,
            Self::Grpc { multi_mode } => TransportOptions::Grpc {
                multi_mode: *multi_mode,
            },
            Self::Quic => TransportOptions::Quic,
            Self::Native => TransportOptions::Native,
        }
    }
}

#[derive(PartialEq, Eq)]
enum StoredSecurityOptions {
    None,
    Tls {
        alpn: Vec<String>,
        fingerprint: Option<String>,
        allow_insecure: bool,
    },
    Reality {
        public_key: [u8; 32],
        short_id: Vec<u8>,
        spider_x: Option<String>,
        fingerprint: Option<String>,
        mldsa65_verify: Option<String>,
    },
}

impl From<&SecurityOptions> for StoredSecurityOptions {
    fn from(options: &SecurityOptions) -> Self {
        match options {
            SecurityOptions::None => Self::None,
            SecurityOptions::Tls(options) => Self::Tls {
                alpn: options.alpn.clone(),
                fingerprint: options.fingerprint.clone(),
                allow_insecure: options.allow_insecure,
            },
            SecurityOptions::Reality(options) => Self::Reality {
                public_key: options.public_key,
                short_id: options.short_id.clone(),
                spider_x: options.spider_x.clone(),
                fingerprint: options.fingerprint.clone(),
                mldsa65_verify: options.mldsa65_verify.clone(),
            },
        }
    }
}

impl StoredSecurityOptions {
    fn write(&self, writer: &mut WireWriter) -> Result<(), InputError> {
        match self {
            Self::None => writer.byte(0),
            Self::Tls {
                alpn,
                fingerprint,
                allow_insecure,
            } => {
                writer.byte(1);
                writer.strings(alpn)?;
                writer.option(fingerprint, |writer, value| writer.string(value))?;
                writer.bool(*allow_insecure);
            }
            Self::Reality {
                public_key,
                short_id,
                spider_x,
                fingerprint,
                mldsa65_verify,
            } => {
                if let Some(mldsa65_verify) = mldsa65_verify {
                    writer.byte(4);
                    writer.0.extend_from_slice(public_key);
                    writer.bytes(short_id)?;
                    writer.option(spider_x, |writer, value| writer.string(value))?;
                    writer.option(fingerprint, |writer, value| writer.string(value))?;
                    writer.string(mldsa65_verify)?;
                } else if let Some(fingerprint) = fingerprint {
                    writer.byte(3);
                    writer.0.extend_from_slice(public_key);
                    writer.bytes(short_id)?;
                    writer.option(spider_x, |writer, value| writer.string(value))?;
                    writer.string(fingerprint)?;
                } else {
                    writer.byte(2);
                    writer.0.extend_from_slice(public_key);
                    writer.bytes(short_id)?;
                    writer.option(spider_x, |writer, value| writer.string(value))?;
                }
            }
        }
        writer.bound()
    }

    fn read(reader: &mut WireReader<'_>) -> Result<Self, InputError> {
        match reader.byte()? {
            0 => Ok(Self::None),
            1 => Ok(Self::Tls {
                alpn: reader.strings()?,
                fingerprint: reader.option(WireReader::string)?,
                allow_insecure: reader.bool()?,
            }),
            2 => Ok(Self::Reality {
                public_key: reader.array()?,
                short_id: reader.bytes()?.to_vec(),
                spider_x: reader.option(WireReader::string)?,
                fingerprint: None,
                mldsa65_verify: None,
            }),
            3 => Ok(Self::Reality {
                public_key: reader.array()?,
                short_id: reader.bytes()?.to_vec(),
                spider_x: reader.option(WireReader::string)?,
                fingerprint: Some(reader.string()?),
                mldsa65_verify: None,
            }),
            4 => Ok(Self::Reality {
                public_key: reader.array()?,
                short_id: reader.bytes()?.to_vec(),
                spider_x: reader.option(WireReader::string)?,
                fingerprint: reader.option(WireReader::string)?,
                mldsa65_verify: Some(reader.string()?),
            }),
            _ => Err(InputError::InvalidStoredData),
        }
    }

    fn restore(&self) -> SecurityOptions {
        match self {
            Self::None => SecurityOptions::None,
            Self::Tls {
                alpn,
                fingerprint,
                allow_insecure,
            } => SecurityOptions::Tls(TlsOptions {
                alpn: alpn.clone(),
                fingerprint: fingerprint.clone(),
                allow_insecure: *allow_insecure,
            }),
            Self::Reality {
                public_key,
                short_id,
                spider_x,
                fingerprint,
                mldsa65_verify,
            } => SecurityOptions::Reality(RealityOptions {
                public_key: *public_key,
                short_id: short_id.clone(),
                spider_x: spider_x.clone(),
                fingerprint: fingerprint.clone(),
                mldsa65_verify: mldsa65_verify.clone(),
            }),
        }
    }
}

#[derive(PartialEq, Eq)]
enum StoredFinalMaskOption {
    None,
    Header { name: String, value: String },
    V1(FinalMaskOption),
}

impl From<&FinalMaskOption> for StoredFinalMaskOption {
    fn from(option: &FinalMaskOption) -> Self {
        match option {
            FinalMaskOption::None => Self::None,
            FinalMaskOption::Header { name, value } => Self::Header {
                name: name.clone(),
                value: value.clone(),
            },
            option => Self::V1(option.clone()),
        }
    }
}

impl StoredFinalMaskOption {
    fn write(&self, writer: &mut WireWriter) -> Result<(), InputError> {
        match self {
            Self::None => writer.byte(0),
            Self::Header { name, value } => {
                writer.byte(1);
                writer.string(name)?;
                writer.string(value)?;
            }
            Self::V1(option) => write_final_mask(writer, option)?,
        }
        writer.bound()
    }

    fn read(reader: &mut WireReader<'_>) -> Result<Self, InputError> {
        match reader.byte()? {
            0 => Ok(Self::None),
            1 => Ok(Self::Header {
                name: reader.string()?,
                value: reader.string()?,
            }),
            value @ 2..=14 => Ok(Self::V1(read_final_mask(reader, value)?)),
            _ => Err(InputError::InvalidStoredData),
        }
    }

    fn restore(&self) -> FinalMaskOption {
        match self {
            Self::None => FinalMaskOption::None,
            Self::Header { name, value } => FinalMaskOption::Header {
                name: name.clone(),
                value: value.clone(),
            },
            Self::V1(option) => option.clone(),
        }
    }
}

fn write_range(writer: &mut WireWriter, range: MaskRange) -> Result<(), InputError> {
    writer.0.extend_from_slice(&range.from.to_be_bytes());
    writer.0.extend_from_slice(&range.to.to_be_bytes());
    Ok(())
}

fn read_range(reader: &mut WireReader<'_>) -> Result<MaskRange, InputError> {
    Ok(MaskRange {
        from: i32::from_be_bytes(
            reader
                .take(4)?
                .try_into()
                .map_err(|_| InputError::InvalidStoredData)?,
        ),
        to: i32::from_be_bytes(
            reader
                .take(4)?
                .try_into()
                .map_err(|_| InputError::InvalidStoredData)?,
        ),
    })
}

fn write_fragment_packets(
    writer: &mut WireWriter,
    packets: FragmentPackets,
) -> Result<(), InputError> {
    match packets {
        FragmentPackets::All => writer.byte(0),
        FragmentPackets::TlsHello => writer.byte(1),
        FragmentPackets::Range { from, to } => {
            writer.byte(2);
            writer.0.extend_from_slice(&from.to_be_bytes());
            writer.0.extend_from_slice(&to.to_be_bytes());
        }
    }
    Ok(())
}

fn read_fragment_packets(reader: &mut WireReader<'_>) -> Result<FragmentPackets, InputError> {
    match reader.byte()? {
        0 => Ok(FragmentPackets::All),
        1 => Ok(FragmentPackets::TlsHello),
        2 => Ok(FragmentPackets::Range {
            from: i64::from_be_bytes(
                reader
                    .take(8)?
                    .try_into()
                    .map_err(|_| InputError::InvalidStoredData)?,
            ),
            to: i64::from_be_bytes(
                reader
                    .take(8)?
                    .try_into()
                    .map_err(|_| InputError::InvalidStoredData)?,
            ),
        }),
        _ => Err(InputError::InvalidStoredData),
    }
}

fn write_sudoku(writer: &mut WireWriter, value: &SudokuMask) -> Result<(), InputError> {
    writer.u64(value.password.stored());
    writer.byte(tag(
        &[
            SudokuAscii::Default,
            SudokuAscii::Entropy,
            SudokuAscii::PreferEntropy,
            SudokuAscii::Ascii,
            SudokuAscii::PreferAscii,
        ],
        &value.ascii,
    )?);
    writer.option(&value.custom_table, |writer, bytes| {
        writer.0.extend_from_slice(bytes);
        Ok(())
    })?;
    writer.byte(value.padding_min);
    writer.byte(value.padding_max);
    Ok(())
}

fn read_sudoku(reader: &mut WireReader<'_>) -> Result<SudokuMask, InputError> {
    Ok(SudokuMask {
        password: SecretRef::from_stored(reader.u64()?),
        ascii: from_tag(
            &[
                SudokuAscii::Default,
                SudokuAscii::Entropy,
                SudokuAscii::PreferEntropy,
                SudokuAscii::Ascii,
                SudokuAscii::PreferAscii,
            ],
            reader.byte()?,
        )?,
        custom_table: reader.option(WireReader::array::<8>)?,
        padding_min: reader.byte()?,
        padding_max: reader.byte()?,
    })
}

fn write_noise_packet(writer: &mut WireWriter, packet: &NoisePacket) -> Result<(), InputError> {
    match packet {
        NoisePacket::None => writer.byte(0),
        NoisePacket::Bytes(value) => {
            writer.byte(1);
            writer.bytes(value)?;
        }
        NoisePacket::Segments(values) => {
            writer.byte(2);
            writer.items(values, write_noise_segment)?;
        }
    }
    Ok(())
}

fn read_noise_packet(reader: &mut WireReader<'_>) -> Result<NoisePacket, InputError> {
    match reader.byte()? {
        0 => Ok(NoisePacket::None),
        1 => Ok(NoisePacket::Bytes(reader.bytes()?.to_vec())),
        2 => Ok(NoisePacket::Segments(reader.items(read_noise_segment)?)),
        _ => Err(InputError::InvalidStoredData),
    }
}

fn write_noise_segment(writer: &mut WireWriter, value: &NoiseSegment) -> Result<(), InputError> {
    match value {
        NoiseSegment::Bytes(bytes) => {
            writer.byte(0);
            writer.bytes(bytes)?;
        }
        NoiseSegment::Random(range) => {
            writer.byte(1);
            write_range(writer, *range)?;
        }
        NoiseSegment::RandomAscii(range) => {
            writer.byte(2);
            write_range(writer, *range)?;
        }
        NoiseSegment::RandomDigit(range) => {
            writer.byte(3);
            write_range(writer, *range)?;
        }
        NoiseSegment::Timestamp => writer.byte(4),
        NoiseSegment::Counter => writer.byte(5),
        NoiseSegment::Nonce => writer.byte(6),
    }
    Ok(())
}

fn read_noise_segment(reader: &mut WireReader<'_>) -> Result<NoiseSegment, InputError> {
    match reader.byte()? {
        0 => Ok(NoiseSegment::Bytes(reader.bytes()?.to_vec())),
        1 => Ok(NoiseSegment::Random(read_range(reader)?)),
        2 => Ok(NoiseSegment::RandomAscii(read_range(reader)?)),
        3 => Ok(NoiseSegment::RandomDigit(read_range(reader)?)),
        4 => Ok(NoiseSegment::Timestamp),
        5 => Ok(NoiseSegment::Counter),
        6 => Ok(NoiseSegment::Nonce),
        _ => Err(InputError::InvalidStoredData),
    }
}

fn write_final_mask(writer: &mut WireWriter, option: &FinalMaskOption) -> Result<(), InputError> {
    match option {
        FinalMaskOption::None => writer.byte(0),
        FinalMaskOption::Header { name, value } => {
            writer.byte(1);
            writer.string(name)?;
            writer.string(value)?;
        }
        FinalMaskOption::RedactedHeader { name } => {
            writer.byte(12);
            writer.string(name)?;
        }
        FinalMaskOption::TcpFragment {
            packets,
            length,
            delay,
            max_split,
        } => {
            writer.byte(2);
            write_fragment_packets(writer, *packets)?;
            write_range(writer, *length)?;
            write_range(writer, *delay)?;
            write_range(writer, *max_split)?;
        }
        FinalMaskOption::TcpSudoku(value) => {
            writer.byte(3);
            write_sudoku(writer, value)?;
        }
        FinalMaskOption::TcpXmc {
            password,
            hostname,
            profiles,
        } => {
            writer.byte(4);
            writer.u64(password.stored());
            writer.string(hostname)?;
            writer.items(profiles, |writer, profile| {
                writer.string(&profile.username)?;
                writer.0.extend_from_slice(&profile.uuid);
                writer.string(&profile.textures_value)?;
                writer.string(&profile.textures_signature)?;
                Ok(())
            })?;
        }
        FinalMaskOption::RedactedTcpXmc { hostname } => {
            writer.byte(13);
            writer.string(hostname)?;
        }
        FinalMaskOption::UdpMkcpAes128Gcm { password } => {
            writer.byte(5);
            writer.u64(password.stored());
        }
        FinalMaskOption::UdpMkcpHeader { id, domain } => {
            writer.byte(6);
            writer.byte(*id);
            writer.option(domain, |writer, value| writer.string(value))?;
        }
        FinalMaskOption::UdpMkcpOriginal => writer.byte(7),
        FinalMaskOption::UdpNoise { reset, items } => {
            writer.byte(8);
            write_range(writer, *reset)?;
            writer.items(items, |writer, item| {
                write_range(writer, item.rand)?;
                writer.option(&item.rand_range, |writer, range| {
                    write_range(writer, *range)
                })?;
                write_noise_packet(writer, &item.packet)?;
                write_range(writer, item.delay)
            })?;
        }
        FinalMaskOption::RedactedUdpNoise { reset } => {
            writer.byte(14);
            write_range(writer, *reset)?;
        }
        FinalMaskOption::UdpSalamander { password } => {
            writer.byte(9);
            writer.u64(password.stored());
        }
        FinalMaskOption::UdpSalamanderGecko {
            password,
            min_packet_size,
            max_packet_size,
        } => {
            writer.byte(10);
            writer.u64(password.stored());
            writer.u16(*min_packet_size);
            writer.u16(*max_packet_size);
        }
        FinalMaskOption::UdpSudoku(value) => {
            writer.byte(11);
            write_sudoku(writer, value)?;
        }
    }
    Ok(())
}

fn read_final_mask(reader: &mut WireReader<'_>, tag: u8) -> Result<FinalMaskOption, InputError> {
    match tag {
        0 => Ok(FinalMaskOption::None),
        1 => Ok(FinalMaskOption::Header {
            name: reader.string()?,
            value: reader.string()?,
        }),
        2 => Ok(FinalMaskOption::TcpFragment {
            packets: read_fragment_packets(reader)?,
            length: read_range(reader)?,
            delay: read_range(reader)?,
            max_split: read_range(reader)?,
        }),
        3 => Ok(FinalMaskOption::TcpSudoku(read_sudoku(reader)?)),
        4 => Ok(FinalMaskOption::TcpXmc {
            password: SecretRef::from_stored(reader.u64()?),
            hostname: reader.string()?,
            profiles: reader.items(|reader| {
                Ok(XmcProfile {
                    username: reader.string()?,
                    uuid: reader.array()?,
                    textures_value: reader.string()?,
                    textures_signature: reader.string()?,
                })
            })?,
        }),
        5 => Ok(FinalMaskOption::UdpMkcpAes128Gcm {
            password: SecretRef::from_stored(reader.u64()?),
        }),
        6 => Ok(FinalMaskOption::UdpMkcpHeader {
            id: reader.byte()?,
            domain: reader.option(WireReader::string)?,
        }),
        7 => Ok(FinalMaskOption::UdpMkcpOriginal),
        8 => Ok(FinalMaskOption::UdpNoise {
            reset: read_range(reader)?,
            items: reader.items(|reader| {
                Ok(NoiseItem {
                    rand: read_range(reader)?,
                    rand_range: reader.option(read_range)?,
                    packet: read_noise_packet(reader)?,
                    delay: read_range(reader)?,
                })
            })?,
        }),
        9 => Ok(FinalMaskOption::UdpSalamander {
            password: SecretRef::from_stored(reader.u64()?),
        }),
        10 => Ok(FinalMaskOption::UdpSalamanderGecko {
            password: SecretRef::from_stored(reader.u64()?),
            min_packet_size: reader.u16()?,
            max_packet_size: reader.u16()?,
        }),
        11 => Ok(FinalMaskOption::UdpSudoku(read_sudoku(reader)?)),
        12 => Ok(FinalMaskOption::RedactedHeader {
            name: reader.string()?,
        }),
        13 => Ok(FinalMaskOption::RedactedTcpXmc {
            hostname: reader.string()?,
        }),
        14 => Ok(FinalMaskOption::RedactedUdpNoise {
            reset: read_range(reader)?,
        }),
        _ => Err(InputError::InvalidStoredData),
    }
}

#[derive(PartialEq, Eq)]
struct StoredGroup {
    id: u64,
    name: String,
    strategy: crate::group::Strategy,
    members: Vec<StoredMember>,
}

impl From<&ProxyGroup> for StoredGroup {
    fn from(group: &ProxyGroup) -> Self {
        Self {
            id: group.id.0,
            name: group.name.clone(),
            strategy: group.strategy.clone(),
            members: group.members.iter().map(StoredMember::from).collect(),
        }
    }
}

impl StoredGroup {
    fn write(&self, writer: &mut WireWriter) -> Result<(), InputError> {
        writer.u64(self.id);
        writer.string(&self.name)?;
        match self.strategy {
            crate::group::Strategy::Failover => writer.byte(0),
            crate::group::Strategy::LowestLatency { tolerance } => {
                writer.byte(1);
                writer.u64(
                    u64::try_from(tolerance.as_millis())
                        .map_err(|_| InputError::InvalidStoredData)?,
                );
            }
            crate::group::Strategy::RoundRobin => writer.byte(2),
        }
        writer.items(&self.members, |writer, value| value.write(writer))?;
        writer.bound()
    }

    fn read(reader: &mut WireReader<'_>) -> Result<Self, InputError> {
        let id = reader.u64()?;
        let name = reader.string()?;
        let strategy = match reader.byte()? {
            0 => crate::group::Strategy::Failover,
            1 => crate::group::Strategy::LowestLatency {
                tolerance: std::time::Duration::from_millis(reader.u64()?),
            },
            2 => crate::group::Strategy::RoundRobin,
            _ => return Err(InputError::InvalidStoredData),
        };
        Ok(Self {
            id,
            name,
            strategy,
            members: reader.items(StoredMember::read)?,
        })
    }

    fn restore(&self) -> ProxyGroup {
        ProxyGroup {
            id: GroupId(self.id),
            name: self.name.clone(),
            strategy: self.strategy.clone(),
            members: self.members.iter().map(StoredMember::restore).collect(),
        }
    }
}

#[derive(PartialEq, Eq)]
enum StoredMember {
    Node(u64),
    Group(u64),
}

impl From<&Member> for StoredMember {
    fn from(member: &Member) -> Self {
        match member {
            Member::Node(id) => Self::Node(id.0),
            Member::Group(id) => Self::Group(id.0),
        }
    }
}

impl StoredMember {
    fn write(&self, writer: &mut WireWriter) -> Result<(), InputError> {
        match self {
            Self::Node(id) => {
                writer.byte(0);
                writer.u64(*id);
            }
            Self::Group(id) => {
                writer.byte(1);
                writer.u64(*id);
            }
        }
        Ok(())
    }

    fn read(reader: &mut WireReader<'_>) -> Result<Self, InputError> {
        match reader.byte()? {
            0 => Ok(Self::Node(reader.u64()?)),
            1 => Ok(Self::Group(reader.u64()?)),
            _ => Err(InputError::InvalidStoredData),
        }
    }

    fn restore(&self) -> Member {
        match self {
            Self::Node(id) => Member::Node(NodeId(*id)),
            Self::Group(id) => Member::Group(GroupId(*id)),
        }
    }
}

#[derive(PartialEq, Eq)]
struct StoredRule {
    id: u64,
    enabled: bool,
    domains: Vec<DomainMatch>,
    ips: Vec<IpMatch>,
    ports: Vec<PortRange>,
    networks: Vec<Network>,
    sniff: Vec<SniffProtocol>,
    action: StoredAction,
}

impl From<&RoutingRule> for StoredRule {
    fn from(rule: &RoutingRule) -> Self {
        Self {
            id: rule.id.0,
            enabled: rule.enabled,
            domains: rule.when.domains.clone(),
            ips: rule.when.ips.clone(),
            ports: rule.when.ports.clone(),
            networks: rule.when.networks.clone(),
            sniff: rule.when.sniff.clone(),
            action: StoredAction::from(rule.action),
        }
    }
}

impl StoredRule {
    fn write(&self, writer: &mut WireWriter) -> Result<(), InputError> {
        writer.u64(self.id);
        writer.bool(self.enabled);
        writer.items(&self.domains, write_domain)?;
        writer.items(&self.ips, write_ip_match)?;
        writer.items(&self.ports, write_port)?;
        writer.items(&self.networks, write_network)?;
        writer.items(&self.sniff, write_sniff)?;
        self.action.write(writer)?;
        writer.bound()
    }

    fn read(reader: &mut WireReader<'_>) -> Result<Self, InputError> {
        Ok(Self {
            id: reader.u64()?,
            enabled: reader.bool()?,
            domains: reader.items(read_domain)?,
            ips: reader.items(read_ip_match)?,
            ports: reader.items(read_port)?,
            networks: reader.items(read_network)?,
            sniff: reader.items(read_sniff)?,
            action: StoredAction::read(reader)?,
        })
    }

    fn restore(&self) -> RoutingRule {
        RoutingRule {
            id: RuleId(self.id),
            enabled: self.enabled,
            when: crate::routing::Match {
                domains: self.domains.clone(),
                ips: self.ips.clone(),
                ports: self.ports.clone(),
                networks: self.networks.clone(),
                sniff: self.sniff.clone(),
            },
            action: self.action.restore(),
        }
    }
}

#[derive(PartialEq, Eq)]
enum StoredAction {
    Direct,
    Reject,
    Node(u64),
    Group(u64),
}

impl From<Action> for StoredAction {
    fn from(action: Action) -> Self {
        match action {
            Action::Direct => Self::Direct,
            Action::Reject => Self::Reject,
            Action::Node(id) => Self::Node(id.0),
            Action::Group(id) => Self::Group(id.0),
        }
    }
}

impl StoredAction {
    fn write(&self, writer: &mut WireWriter) -> Result<(), InputError> {
        match self {
            Self::Direct => writer.byte(0),
            Self::Reject => writer.byte(1),
            Self::Node(id) => {
                writer.byte(2);
                writer.u64(*id);
            }
            Self::Group(id) => {
                writer.byte(3);
                writer.u64(*id);
            }
        }
        Ok(())
    }

    fn read(reader: &mut WireReader<'_>) -> Result<Self, InputError> {
        match reader.byte()? {
            0 => Ok(Self::Direct),
            1 => Ok(Self::Reject),
            2 => Ok(Self::Node(reader.u64()?)),
            3 => Ok(Self::Group(reader.u64()?)),
            _ => Err(InputError::InvalidStoredData),
        }
    }

    fn restore(&self) -> Action {
        match self {
            Self::Direct => Action::Direct,
            Self::Reject => Action::Reject,
            Self::Node(id) => Action::Node(NodeId(*id)),
            Self::Group(id) => Action::Group(GroupId(*id)),
        }
    }
}

fn write_domain(writer: &mut WireWriter, value: &DomainMatch) -> Result<(), InputError> {
    match value {
        DomainMatch::Exact(value) => {
            writer.byte(0);
            writer.string(value)
        }
        DomainMatch::Suffix(value) => {
            writer.byte(1);
            writer.string(value)
        }
        DomainMatch::Keyword(value) => {
            writer.byte(2);
            writer.string(value)
        }
        DomainMatch::GeoSite(value) => {
            writer.byte(3);
            writer.string(value)
        }
    }
}

fn read_domain(reader: &mut WireReader<'_>) -> Result<DomainMatch, InputError> {
    let tag = reader.byte()?;
    let value = reader.string()?;
    Ok(match tag {
        0 => DomainMatch::Exact(value),
        1 => DomainMatch::Suffix(value),
        2 => DomainMatch::Keyword(value),
        3 => DomainMatch::GeoSite(value),
        _ => return Err(InputError::InvalidStoredData),
    })
}

fn write_ip_match(writer: &mut WireWriter, value: &IpMatch) -> Result<(), InputError> {
    match value {
        IpMatch::Cidr(cidr) => {
            writer.byte(0);
            write_cidr(writer, cidr)
        }
        IpMatch::GeoIp(value) => {
            writer.byte(1);
            writer.string(value)
        }
    }
}

fn read_ip_match(reader: &mut WireReader<'_>) -> Result<IpMatch, InputError> {
    match reader.byte()? {
        0 => Ok(IpMatch::Cidr(read_cidr(reader)?)),
        1 => Ok(IpMatch::GeoIp(reader.string()?)),
        _ => Err(InputError::InvalidStoredData),
    }
}

fn write_port(writer: &mut WireWriter, value: &PortRange) -> Result<(), InputError> {
    writer.u16(value.first());
    writer.u16(value.last());
    Ok(())
}

fn read_port(reader: &mut WireReader<'_>) -> Result<PortRange, InputError> {
    PortRange::new(reader.u16()?, reader.u16()?).map_err(|_| InputError::InvalidStoredData)
}

fn write_network(writer: &mut WireWriter, value: &Network) -> Result<(), InputError> {
    writer.byte(tag(&[Network::Tcp, Network::Udp], value)?);
    Ok(())
}

fn read_network(reader: &mut WireReader<'_>) -> Result<Network, InputError> {
    from_tag(&[Network::Tcp, Network::Udp], reader.byte()?)
}

fn write_sniff(writer: &mut WireWriter, value: &SniffProtocol) -> Result<(), InputError> {
    writer.byte(tag(
        &[
            SniffProtocol::Http,
            SniffProtocol::Tls,
            SniffProtocol::Quic,
            SniffProtocol::BitTorrent,
        ],
        value,
    )?);
    Ok(())
}

fn read_sniff(reader: &mut WireReader<'_>) -> Result<SniffProtocol, InputError> {
    from_tag(
        &[
            SniffProtocol::Http,
            SniffProtocol::Tls,
            SniffProtocol::Quic,
            SniffProtocol::BitTorrent,
        ],
        reader.byte()?,
    )
}
pub enum ParsedChange {
    Replace(Snapshot),
}

pub struct ValidatedChange {
    snapshot: ValidatedSnapshot,
    affected: AffectedIds,
}

impl ValidatedChange {
    pub fn snapshot(&self) -> &ValidatedSnapshot {
        &self.snapshot
    }

    pub fn into_snapshot(self) -> ValidatedSnapshot {
        self.snapshot
    }

    pub fn affected(&self) -> &AffectedIds {
        &self.affected
    }
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct AffectedIds {
    pub nodes: Vec<NodeId>,
    pub groups: Vec<GroupId>,
    pub rules: Vec<RuleId>,
}

#[derive(Clone, PartialEq, Eq)]
pub enum InputError {
    UnsupportedSchemaVersion(u32),
    InvalidStoredData,
    InvalidWireGuard(NodeId),
    InvalidMasque(NodeId),
    InvalidFinalMask {
        node_id: NodeId,
        field: &'static str,
        item: Option<usize>,
        length: Option<u64>,
        range: Option<(i32, i32)>,
    },
    InvalidNodeField {
        node_id: NodeId,
        error: InputFieldError,
    },
    DuplicateNodeId(NodeId),
    DuplicateGroupId(GroupId),
    DuplicateRuleId(RuleId),
    MissingNodeReference(NodeId),
    MissingGroupReference(GroupId),
    EmptyGroup(GroupId),
    DuplicateGroupMember {
        group_id: GroupId,
        node_id: NodeId,
    },
    NestedGroupNotSupported {
        group_id: GroupId,
        nested_id: GroupId,
    },
    FingerprintMismatch(NodeId),
    FingerprintConflict {
        existing: NodeId,
        candidate: NodeId,
    },
    ProtocolOptionsMismatch(NodeId),
    TransportOptionsMismatch(NodeId),
    SecurityOptionsMismatch(NodeId),
    RealityShortIdTooLong(NodeId),
    CatchAllNotLast {
        index: usize,
        rule_id: RuleId,
    },
    RevisionNotIncreased,
}

pub fn validate_snapshot(snapshot: Snapshot) -> Result<ValidatedSnapshot, InputError> {
    validate_candidate(&snapshot, None, None)?;
    Ok(ValidatedSnapshot(snapshot))
}

pub fn validate_change(
    current: &Snapshot,
    change: ParsedChange,
) -> Result<ValidatedChange, InputError> {
    let ParsedChange::Replace(candidate) = change;
    validate_candidate(&candidate, Some(current), None)?;
    let affected = affected_ids(current, &candidate);
    Ok(ValidatedChange {
        snapshot: ValidatedSnapshot(candidate),
        affected,
    })
}

pub fn validate_node_edit(
    current: &Snapshot,
    node: Node,
    revision: NonZeroU64,
) -> Result<ValidatedChange, InputError> {
    let node_id = node.id;
    let mut candidate = current.clone();
    let existing = candidate
        .nodes
        .iter_mut()
        .find(|existing| existing.id == node_id)
        .ok_or(InputError::MissingNodeReference(node_id))?;
    *existing = node;
    candidate.revision = revision;
    validate_candidate(&candidate, Some(current), Some(node_id))?;
    let affected = affected_ids(current, &candidate);
    Ok(ValidatedChange {
        snapshot: ValidatedSnapshot(candidate),
        affected,
    })
}

fn validate_candidate(
    snapshot: &Snapshot,
    current: Option<&Snapshot>,
    edited_node: Option<NodeId>,
) -> Result<(), InputError> {
    if current.is_some_and(|existing| snapshot.revision.get() <= existing.revision.get()) {
        return Err(InputError::RevisionNotIncreased);
    }

    let mut node_ids = HashSet::new();
    for node in &snapshot.nodes {
        if !node_ids.insert(node.id) {
            return Err(InputError::DuplicateNodeId(node.id));
        }
        validate_node(node)?;
    }

    for (left_index, left) in snapshot.nodes.iter().enumerate() {
        for right in snapshot.nodes.iter().skip(left_index + 1) {
            if left.fingerprint == right.fingerprint && !same_non_display_semantics(left, right)? {
                return Err(InputError::FingerprintConflict {
                    existing: left.id,
                    candidate: right.id,
                });
            }
        }
    }

    if let Some(current) = current {
        validate_fingerprint_conflicts(current, snapshot, edited_node)?;
    }

    let mut group_ids = HashSet::new();
    for group in &snapshot.groups {
        if !group_ids.insert(group.id) {
            return Err(InputError::DuplicateGroupId(group.id));
        }
        validate_group(group, &node_ids)?;
    }

    let mut rule_ids = HashSet::new();
    for (index, rule) in snapshot.rules.iter().enumerate() {
        if !rule_ids.insert(rule.id) {
            return Err(InputError::DuplicateRuleId(rule.id));
        }
        validate_rule(rule, index, snapshot.rules.len(), &node_ids, &group_ids)?;
    }
    Ok(())
}

fn validate_node(node: &Node) -> Result<(), InputError> {
    if node.protocol != node.options.protocol() {
        return Err(InputError::ProtocolOptionsMismatch(node.id));
    }
    if node.link.transport != node.link.transport_options.transport() {
        return Err(InputError::TransportOptionsMismatch(node.id));
    }
    if node.link.security != node.link.security_options.security() {
        return Err(InputError::SecurityOptionsMismatch(node.id));
    }
    if let crate::node::SecurityOptions::Reality(options) = &node.link.security_options
        && options.short_id.len() > 8
    {
        return Err(InputError::RealityShortIdTooLong(node.id));
    }

    match &node.options {
        ProtocolOptions::WireGuard(options) => {
            if let Some(config) = options.config() {
                let addresses_valid = (1..=64).contains(&config.addresses.len());
                let peers_valid = (1..=16).contains(&config.peers.len())
                    && config
                        .peers
                        .iter()
                        .all(|peer| (1..=64).contains(&peer.allowed_ips.len()));
                let mtu_valid = config.mtu.is_none_or(|mtu| (1280..=1500).contains(&mtu));
                if !addresses_valid || !peers_valid || !mtu_valid {
                    return Err(InputError::InvalidWireGuard(node.id));
                }
            } else if options.legacy_peer_ips().is_none() {
                return Err(InputError::InvalidWireGuard(node.id));
            }
        }
        ProtocolOptions::Masque(options)
            if options.remote_dns.len() > 8
                || (matches!(options.authentication, MasqueAuthentication::Legacy)
                    && !options.remote_dns.is_empty()) =>
        {
            return Err(InputError::InvalidMasque(node.id));
        }
        _ => {}
    }
    if let Some(masks) = &node.link.final_mask {
        for mask in masks {
            validate_final_mask(mask).map_err(|error| InputError::InvalidFinalMask {
                node_id: node.id,
                field: error.field,
                item: error.item,
                length: error.length,
                range: error.range,
            })?;
        }
    }

    let expected = node
        .expected_fingerprint()
        .map_err(|error| InputError::InvalidNodeField {
            node_id: node.id,
            error,
        })?;
    if expected != node.fingerprint {
        return Err(InputError::FingerprintMismatch(node.id));
    }
    Ok(())
}

fn valid_range(range: MaskRange) -> bool {
    range.from <= range.to
}

// Hostname limits are from RFC 1035.
fn valid_hostname(value: &str) -> bool {
    if value.is_empty() || value.len() > 253 {
        return false;
    }
    let value = value.strip_suffix('.').unwrap_or(value);
    value.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label.as_bytes()[0].is_ascii_alphanumeric()
            && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    })
}

fn validate_sudoku(mask: &SudokuMask) -> Result<(), &'static str> {
    if mask.padding_min > mask.padding_max || mask.padding_max > 100 {
        return Err("sudoku-padding");
    }
    if let Some(table) = mask.custom_table
        && (table.iter().filter(|&&byte| byte == b'x').count() != 2
            || table.iter().filter(|&&byte| byte == b'p').count() != 2
            || table.iter().filter(|&&byte| byte == b'v').count() != 4)
    {
        return Err("sudoku-custom-table");
    }
    Ok(())
}

struct MaskError {
    field: &'static str,
    item: Option<usize>,
    length: Option<u64>,
    range: Option<(i32, i32)>,
}

impl From<&'static str> for MaskError {
    fn from(field: &'static str) -> Self {
        Self {
            field,
            item: None,
            length: None,
            range: None,
        }
    }
}

// Fixed core 676eaf6: fragment/conn.go:139-143 and common/crypto/crypto.go:13-15.
fn validate_fragment_lengths(lengths: &[MaskRange]) -> Result<(), MaskError> {
    if lengths.is_empty() {
        return Err("fragment-length".into());
    }
    for (index, range) in lengths.iter().enumerate() {
        if range.from < 1 || !valid_range(*range) {
            return Err(MaskError {
                field: "fragment-length",
                item: Some(index + 1),
                length: None,
                range: Some((range.from, range.to)),
            });
        }
    }
    Ok(())
}

fn noise_segments_length(segments: &[NoiseSegment]) -> Option<u64> {
    if segments.is_empty() {
        return None;
    }
    segments.iter().try_fold(0u64, |length, segment| {
        let part = match segment {
            NoiseSegment::Bytes(bytes) if !bytes.is_empty() => bytes.len() as u64,
            NoiseSegment::Bytes(_) => return None,
            NoiseSegment::Random(range)
            | NoiseSegment::RandomAscii(range)
            | NoiseSegment::RandomDigit(range) => {
                if !valid_range(*range) || range.from < 0 {
                    return None;
                }
                range.to as u64
            }
            NoiseSegment::Timestamp | NoiseSegment::Counter => 4,
            NoiseSegment::Nonce => 8,
        };
        length.checked_add(part)
    })
}

fn validate_final_mask(mask: &FinalMaskOption) -> Result<(), MaskError> {
    // Product resource limits are human rulings; passwords are checked when the host resolves SecretRef.
    match mask {
        FinalMaskOption::None
        | FinalMaskOption::Header { .. }
        | FinalMaskOption::RedactedHeader { .. } => Ok(()),
        FinalMaskOption::TcpFragment {
            packets,
            length,
            delay,
            max_split,
        } => {
            if matches!(packets, FragmentPackets::Range { from, to } if *from <= 0 || from > to) {
                return Err("fragment-packets".into());
            }
            validate_fragment_lengths(std::slice::from_ref(length))?;
            if !valid_range(*delay) || !valid_range(*max_split) {
                return Err("fragment-range".into());
            }
            Ok(())
        }
        FinalMaskOption::TcpSudoku(mask) | FinalMaskOption::UdpSudoku(mask) => {
            validate_sudoku(mask).map_err(MaskError::from)
        }
        FinalMaskOption::TcpXmc {
            hostname, profiles, ..
        } => {
            if !valid_hostname(hostname) {
                return Err("xmc-hostname".into());
            }
            if !(1..=8).contains(&profiles.len()) {
                return Err("xmc-profiles".into());
            }
            for profile in profiles {
                if !(3..=16).contains(&profile.username.len())
                    || !profile
                        .username
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
                    || !(1..=8192).contains(&profile.textures_value.len())
                    || !(1..=8192).contains(&profile.textures_signature.len())
                {
                    return Err("xmc-profile".into());
                }
            }
            Ok(())
        }
        FinalMaskOption::RedactedTcpXmc { hostname } => {
            if !valid_hostname(hostname) {
                return Err("xmc-hostname".into());
            }
            Ok(())
        }
        FinalMaskOption::UdpMkcpHeader { id, domain } => {
            if *id > 5
                || domain
                    .as_deref()
                    .is_some_and(|value| *id != 0 || !valid_hostname(value))
            {
                return Err("mkcp-header".into());
            }
            Ok(())
        }
        FinalMaskOption::UdpNoise { reset, items } => {
            if !valid_range(*reset) || !(1..=32).contains(&items.len()) {
                return Err("noise-items".into());
            }
            for (index, item) in items.iter().enumerate() {
                let error = |field, length| MaskError {
                    field,
                    item: Some(index + 1),
                    length,
                    range: None,
                };
                if !valid_range(item.rand)
                    || item.rand.from < 0
                    || !valid_range(item.delay)
                    || item.rand_range.is_some_and(|range| {
                        !valid_range(range) || range.from < 0 || range.to > 255
                    })
                {
                    return Err(error("noise-range", None));
                }
                match &item.packet {
                    NoisePacket::None => {
                        let length = item.rand.to as u64;
                        if length > 2048 {
                            return Err(error("noise-rand-length", Some(length)));
                        }
                    }
                    NoisePacket::Bytes(bytes) => {
                        let length = bytes.len() as u64;
                        if length > 2048 || item.rand.to > 0 {
                            return Err(error("noise-packet", Some(length)));
                        }
                    }
                    NoisePacket::Segments(segments) => {
                        let length = noise_segments_length(segments);
                        if item.rand.from != 0
                            || item.rand.to != 0
                            || item.rand_range.is_some()
                            || length.is_none_or(|length| length > 2048)
                        {
                            return Err(error("noise-segments", length));
                        }
                    }
                }
            }
            Ok(())
        }
        FinalMaskOption::RedactedUdpNoise { reset } => {
            if !valid_range(*reset) {
                return Err("noise-range".into());
            }
            Ok(())
        }
        FinalMaskOption::UdpSalamanderGecko {
            min_packet_size,
            max_packet_size,
            ..
        } => {
            if *min_packet_size == 0 || min_packet_size > max_packet_size || *max_packet_size > 2048
            {
                return Err("gecko-packet-size".into());
            }
            Ok(())
        }
        FinalMaskOption::UdpMkcpAes128Gcm { .. }
        | FinalMaskOption::UdpMkcpOriginal
        | FinalMaskOption::UdpSalamander { .. } => Ok(()),
    }
}

fn validate_group(group: &ProxyGroup, node_ids: &HashSet<NodeId>) -> Result<(), InputError> {
    if group.members.is_empty() {
        return Err(InputError::EmptyGroup(group.id));
    }
    let mut members = HashSet::new();
    for member in &group.members {
        match member {
            Member::Node(node_id) => {
                if !node_ids.contains(node_id) {
                    return Err(InputError::MissingNodeReference(*node_id));
                }
                if !members.insert(*node_id) {
                    return Err(InputError::DuplicateGroupMember {
                        group_id: group.id,
                        node_id: *node_id,
                    });
                }
            }
            Member::Group(nested_id) => {
                return Err(InputError::NestedGroupNotSupported {
                    group_id: group.id,
                    nested_id: *nested_id,
                });
            }
        }
    }
    Ok(())
}

fn validate_rule(
    rule: &RoutingRule,
    index: usize,
    rule_count: usize,
    node_ids: &HashSet<NodeId>,
    group_ids: &HashSet<GroupId>,
) -> Result<(), InputError> {
    match rule.action {
        Action::Node(node_id) if !node_ids.contains(&node_id) => {
            return Err(InputError::MissingNodeReference(node_id));
        }
        Action::Group(group_id) if !group_ids.contains(&group_id) => {
            return Err(InputError::MissingGroupReference(group_id));
        }
        _ => {}
    }
    if rule.when.is_empty() && index + 1 != rule_count {
        return Err(InputError::CatchAllNotLast {
            index,
            rule_id: rule.id,
        });
    }
    Ok(())
}

fn validate_fingerprint_conflicts(
    current: &Snapshot,
    candidate: &Snapshot,
    edited_node: Option<NodeId>,
) -> Result<(), InputError> {
    let existing: HashMap<&Fingerprint, &Node> = current
        .nodes
        .iter()
        .map(|node| (&node.fingerprint, node))
        .collect();
    for candidate_node in &candidate.nodes {
        if let Some(existing_node) = existing.get(&candidate_node.fingerprint)
            && !(Some(candidate_node.id) == edited_node && existing_node.id == candidate_node.id)
            && !same_non_display_semantics(existing_node, candidate_node)?
        {
            return Err(InputError::FingerprintConflict {
                existing: existing_node.id,
                candidate: candidate_node.id,
            });
        }
    }
    Ok(())
}

fn same_non_display_semantics(left: &Node, right: &Node) -> Result<bool, InputError> {
    left.same_non_display_semantics(right)
        .map_err(|error| InputError::InvalidNodeField {
            node_id: left.id,
            error,
        })
}

fn affected_ids(current: &Snapshot, candidate: &Snapshot) -> AffectedIds {
    let current_nodes: HashMap<_, _> = current.nodes.iter().map(|node| (node.id, node)).collect();
    let candidate_nodes: HashMap<_, _> =
        candidate.nodes.iter().map(|node| (node.id, node)).collect();
    let current_groups: HashMap<_, _> = current
        .groups
        .iter()
        .map(|group| (group.id, group))
        .collect();
    let candidate_groups: HashMap<_, _> = candidate
        .groups
        .iter()
        .map(|group| (group.id, group))
        .collect();
    let current_rules: HashMap<_, _> = current
        .rules
        .iter()
        .enumerate()
        .map(|(index, rule)| (rule.id, (index, rule)))
        .collect();
    let candidate_rules: HashMap<_, _> = candidate
        .rules
        .iter()
        .enumerate()
        .map(|(index, rule)| (rule.id, (index, rule)))
        .collect();

    let mut nodes = candidate
        .nodes
        .iter()
        .filter(|node| current_nodes.get(&node.id) != Some(node))
        .map(|node| node.id)
        .collect::<Vec<_>>();
    nodes.extend(
        current
            .nodes
            .iter()
            .filter(|node| !candidate_nodes.contains_key(&node.id))
            .map(|node| node.id),
    );

    let mut groups = candidate
        .groups
        .iter()
        .filter(|group| current_groups.get(&group.id) != Some(group))
        .map(|group| group.id)
        .collect::<Vec<_>>();
    groups.extend(
        current
            .groups
            .iter()
            .filter(|group| !candidate_groups.contains_key(&group.id))
            .map(|group| group.id),
    );

    let mut rules = candidate
        .rules
        .iter()
        .enumerate()
        .filter(|(index, rule)| {
            current_rules
                .get(&rule.id)
                .is_none_or(|(old_index, old_rule)| old_index != index || old_rule != rule)
        })
        .map(|(_, rule)| rule.id)
        .collect::<Vec<_>>();
    rules.extend(
        current
            .rules
            .iter()
            .filter(|rule| !candidate_rules.contains_key(&rule.id))
            .map(|rule| rule.id),
    );

    AffectedIds {
        nodes,
        groups,
        rules,
    }
}

impl fmt::Debug for InputError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchemaVersion(version) => {
                write!(formatter, "UnsupportedSchemaVersion({version})")
            }

            Self::InvalidStoredData => formatter.write_str("InvalidStoredData"),
            Self::InvalidWireGuard(id) => write!(formatter, "InvalidWireGuard({})", id.0),
            Self::InvalidMasque(id) => write!(formatter, "InvalidMasque({})", id.0),
            Self::InvalidFinalMask {
                node_id,
                field,
                item,
                length,
                range,
            } => {
                write!(
                    formatter,
                    "InvalidFinalMask({},{field},item={item:?},length={length:?},range={range:?})",
                    node_id.0
                )
            }
            Self::InvalidNodeField { node_id, error } => {
                write!(formatter, "InvalidNodeField({:?}, {error:?})", node_id.0)
            }
            Self::DuplicateNodeId(id) => write!(formatter, "DuplicateNodeId({})", id.0),
            Self::DuplicateGroupId(id) => write!(formatter, "DuplicateGroupId({})", id.0),
            Self::DuplicateRuleId(id) => write!(formatter, "DuplicateRuleId({})", id.0),
            Self::MissingNodeReference(id) => write!(formatter, "MissingNodeReference({})", id.0),
            Self::MissingGroupReference(id) => {
                write!(formatter, "MissingGroupReference({})", id.0)
            }
            Self::EmptyGroup(id) => write!(formatter, "EmptyGroup({})", id.0),
            Self::DuplicateGroupMember { group_id, node_id } => write!(
                formatter,
                "DuplicateGroupMember({},{})",
                group_id.0, node_id.0
            ),
            Self::NestedGroupNotSupported {
                group_id,
                nested_id,
            } => write!(
                formatter,
                "NestedGroupNotSupported({},{})",
                group_id.0, nested_id.0
            ),
            Self::FingerprintMismatch(id) => write!(formatter, "FingerprintMismatch({})", id.0),
            Self::FingerprintConflict {
                existing,
                candidate,
            } => write!(
                formatter,
                "FingerprintConflict({},{})",
                existing.0, candidate.0
            ),
            Self::ProtocolOptionsMismatch(id) => {
                write!(formatter, "ProtocolOptionsMismatch({})", id.0)
            }
            Self::TransportOptionsMismatch(id) => {
                write!(formatter, "TransportOptionsMismatch({})", id.0)
            }
            Self::SecurityOptionsMismatch(id) => {
                write!(formatter, "SecurityOptionsMismatch({})", id.0)
            }
            Self::RealityShortIdTooLong(id) => {
                write!(formatter, "RealityShortIdTooLong({})", id.0)
            }
            Self::CatchAllNotLast { index, rule_id } => {
                write!(formatter, "CatchAllNotLast({index},{})", rule_id.0)
            }
            Self::RevisionNotIncreased => formatter.write_str("RevisionNotIncreased"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::CanonicalNodeKey;

    fn legacy_node(id: u64, options: ProtocolOptions) -> Node {
        let endpoint = Endpoint::new("example.invalid", 443).unwrap();
        let credential_id = CredentialId::from_bytes([id as u8; 32]);
        let protocol = options.protocol();
        let fingerprint = Fingerprint::compute(&CanonicalNodeKey {
            protocol,
            address: endpoint.address(),
            port: endpoint.port().get(),
            credential_id: credential_id.as_bytes(),
            transport: Transport::Native,
            security: Security::None,
            sni: None,
            path_or_service_name: None,
        })
        .unwrap();
        Node {
            id: NodeId(id),
            display_name: DisplayName::new("legacy").unwrap(),
            endpoint,
            protocol,
            options,
            credentials: SecretRef::from_stored(id),
            credential_id,
            fingerprint,
            link: LinkOptions {
                transport: Transport::Native,
                security: Security::None,
                sni: None,
                path_or_service_name: None,
                transport_options: TransportOptions::Native,
                security_options: SecurityOptions::None,
                final_mask: None,
            },
            state: NodeState::Unknown,
        }
    }

    #[test]
    fn fingerprint_conflict_allows_same_node_edit_but_rejects_replacement() {
        let node = legacy_node(
            1,
            ProtocolOptions::Masque(MasqueOptions {
                congestion_control: CongestionControl::Cubic,
                authentication: MasqueAuthentication::Legacy,
                remote_dns: Vec::new(),
            }),
        );
        let current = Snapshot {
            revision: NonZeroU64::new(1).unwrap(),
            nodes: vec![node.clone()],
            groups: Vec::new(),
            rules: Vec::new(),
        };
        let mut candidate = current.clone();
        candidate.revision = NonZeroU64::new(2).unwrap();
        let ProtocolOptions::Masque(options) = &mut candidate.nodes[0].options else {
            panic!("expected MASQUE options");
        };
        options.congestion_control = CongestionControl::Bbr;
        assert!(
            validate_node_edit(&current, candidate.nodes[0].clone(), candidate.revision).is_ok()
        );
        candidate.nodes[0].id = NodeId(2);
        assert!(matches!(
            validate_change(&current, ParsedChange::Replace(candidate)),
            Err(InputError::FingerprintConflict { .. })
        ));
        let mut duplicate = current.nodes[0].clone();
        duplicate.id = NodeId(2);
        let mut with_duplicate = current.clone();
        with_duplicate.nodes.push(duplicate);
        let mut edited = with_duplicate.nodes[0].clone();
        let ProtocolOptions::Masque(options) = &mut edited.options else {
            panic!("expected MASQUE options");
        };
        options.congestion_control = CongestionControl::Bbr;
        assert!(matches!(
            validate_node_edit(&with_duplicate, edited, NonZeroU64::new(2).unwrap()),
            Err(InputError::FingerprintConflict { .. })
        ));
    }

    #[test]
    fn remaps_all_nested_secrets_without_mutating_the_source() {
        let mut node = legacy_node(
            1,
            ProtocolOptions::WireGuard(WireGuardOptions::configured(WireGuardConfig {
                private_key: SecretRef::from_stored(2),
                addresses: Vec::new(),
                peers: vec![WireGuardPeer {
                    public_key: [0; 32],
                    endpoint: Endpoint::new("peer.invalid", 1234).unwrap(),
                    allowed_ips: Vec::new(),
                    preshared_key: Some(SecretRef::from_stored(3)),
                    keep_alive_seconds: 0,
                }],
                mtu: None,
                reserved: None,
            })),
        );
        let sudoku = |id| SudokuMask {
            password: SecretRef::from_stored(id),
            ascii: SudokuAscii::Default,
            custom_table: None,
            padding_min: 0,
            padding_max: 0,
        };
        node.link.final_mask = Some(vec![
            FinalMaskOption::TcpSudoku(sudoku(4)),
            FinalMaskOption::UdpSudoku(sudoku(5)),
            FinalMaskOption::TcpXmc {
                password: SecretRef::from_stored(6),
                hostname: String::new(),
                profiles: Vec::new(),
            },
            FinalMaskOption::UdpMkcpAes128Gcm {
                password: SecretRef::from_stored(7),
            },
            FinalMaskOption::UdpSalamander {
                password: SecretRef::from_stored(8),
            },
            FinalMaskOption::UdpSalamanderGecko {
                password: SecretRef::from_stored(9),
                min_packet_size: 0,
                max_packet_size: 0,
            },
        ]);
        let original = node.clone();
        let failed = node.try_remap_secret_refs(|reference| {
            if reference.stored() == 3 {
                Err(())
            } else {
                Ok(SecretRef::from_stored(reference.stored() + 100))
            }
        });
        assert!(failed.is_err());
        assert!(node == original);
        let mapped = node
            .try_remap_secret_refs(|reference| {
                Ok::<_, ()>(SecretRef::from_stored(reference.stored() + 100))
            })
            .ok()
            .unwrap();
        let mut seen = Vec::new();
        let _ = mapped
            .try_remap_secret_refs(|reference| {
                seen.push(reference.stored());
                Ok::<_, ()>(reference)
            })
            .ok()
            .unwrap();
        assert_eq!(seen, (101..=109).collect::<Vec<_>>());
        assert!(node == original);

        let masque = legacy_node(
            1,
            ProtocolOptions::Masque(MasqueOptions {
                congestion_control: CongestionControl::Cubic,
                authentication: MasqueAuthentication::Basic {
                    user: SecretRef::from_stored(2),
                    pass: SecretRef::from_stored(3),
                },
                remote_dns: Vec::new(),
            }),
        );
        let mut seen = Vec::new();
        let mapped = masque
            .try_remap_secret_refs(|reference| {
                seen.push(reference.stored());
                Ok::<_, ()>(SecretRef::from_stored(reference.stored() + 100))
            })
            .ok()
            .unwrap();
        assert_eq!(seen, vec![1, 2, 3]);
        let rekeyed = mapped
            .with_credential_id(CredentialId::from_bytes([7; 32]))
            .ok()
            .unwrap();
        assert!(rekeyed.expected_fingerprint().ok().as_ref() == Some(&rekeyed.fingerprint));
        assert!(rekeyed.fingerprint != masque.fingerprint);
    }

    #[test]
    fn legacy_snapshot_migrates_once_without_changing_revision_or_secret_refs() {
        let wg = legacy_node(
            1,
            ProtocolOptions::WireGuard(WireGuardOptions::from_legacy(Vec::new(), Some([1, 2, 3]))),
        );
        let masque = legacy_node(
            2,
            ProtocolOptions::Masque(MasqueOptions {
                congestion_control: CongestionControl::Cubic,
                authentication: MasqueAuthentication::Legacy,
                remote_dns: Vec::new(),
            }),
        );
        let stored = StoredSnapshot {
            schema_version: None,
            revision: 7,
            nodes: vec![StoredNode::from(&wg), StoredNode::from(&masque)],
            groups: Vec::new(),
            rules: Vec::new(),
        };
        let restored = stored.restore().unwrap();
        assert_eq!(restored.revision.get(), 7);
        assert!(restored.nodes[0] == wg && restored.nodes[1] == masque);
        let ProtocolOptions::WireGuard(options) = &restored.nodes[0].options else {
            panic!("expected legacy WireGuard");
        };
        assert!(matches!(options.legacy_peer_ips(), Some([])));
        assert!(options.config().is_none());
        let v1 = validate_snapshot(restored.clone()).unwrap().to_stored();
        assert_eq!(v1.schema_version(), Some(1));
        assert!(v1.restore().unwrap() == restored);
    }

    #[test]
    fn stored_snapshot_rejects_unknown_versions_and_corrupt_revision() {
        let mut stored = StoredSnapshot {
            schema_version: Some(2),
            revision: 7,
            nodes: Vec::new(),
            groups: Vec::new(),
            rules: Vec::new(),
        };
        assert!(matches!(
            stored.restore(),
            Err(InputError::UnsupportedSchemaVersion(2))
        ));
        stored.schema_version = Some(1);
        stored.revision = 0;
        assert!(matches!(
            stored.restore(),
            Err(InputError::RevisionNotIncreased)
        ));
    }

    #[test]
    fn legacy_snapshot_rejects_unrepresentable_zero_hop_interval() {
        let node = legacy_node(
            1,
            ProtocolOptions::Hysteria2(Hysteria2Options {
                congestion_control: CongestionControl::Cubic,
                hop_interval_seconds: None,
            }),
        );
        let mut stored_node = StoredNode::from(&node);
        stored_node.options = StoredProtocolOptions::Hysteria2 {
            congestion_control: CongestionControl::Cubic,
            hop_interval_seconds: Some(0),
        };
        let stored = StoredSnapshot {
            schema_version: None,
            revision: 1,
            nodes: vec![stored_node],
            groups: Vec::new(),
            rules: Vec::new(),
        };
        assert!(matches!(
            stored.restore(),
            Err(InputError::InvalidStoredData)
        ));
    }

    #[test]
    fn fragment_length_validator_rejects_any_invalid_segment() {
        let segments = [
            MaskRange { from: 1, to: 1 },
            MaskRange { from: -1, to: 5 },
            MaskRange { from: 1, to: 2 },
        ];
        let error = validate_fragment_lengths(&segments).err().unwrap();
        assert_eq!(error.field, "fragment-length");
        assert_eq!(error.item, Some(2));
        assert_eq!(error.range, Some((-1, 5)));
    }

    fn stored_node(id: u64, options: ProtocolOptions, masks: Vec<FinalMaskOption>) -> StoredNode {
        let mut node = legacy_node(id, options);
        node.link.transport = Transport::XHttp;
        node.link.transport_options = TransportOptions::XHttp {
            mode: XHttpMode::PacketUp,
            keep_alive_period_ms: Some(7000),
        };
        node.link.security = Security::Reality;
        node.link.security_options = SecurityOptions::Reality(RealityOptions {
            public_key: [id as u8; 32],
            short_id: vec![id as u8],
            spider_x: Some("https://example.invalid".to_owned()),
            fingerprint: Some("chrome".to_owned()),
            mldsa65_verify: Some("fixture-verification-value".to_owned()),
        });
        node.link.final_mask = Some(masks);
        StoredNode::from(&node)
    }

    #[test]
    fn reality_security_codec_preserves_legacy_tags_and_new_verifier() {
        for (fingerprint, verifier, tag) in [
            (None, None, 2),
            (Some("chrome"), None, 3),
            (None, Some("fixture-verifier"), 4),
            (Some("chrome"), Some("fixture-verifier"), 4),
        ] {
            let original = StoredSecurityOptions::Reality {
                public_key: [0; 32],
                short_id: vec![1],
                spider_x: None,
                fingerprint: fingerprint.map(str::to_owned),
                mldsa65_verify: verifier.map(str::to_owned),
            };
            let mut writer = WireWriter(Vec::new());
            original.write(&mut writer).unwrap();
            assert_eq!(writer.0[0], tag);
            let decoded = StoredSecurityOptions::read(&mut WireReader::new(&writer.0)).unwrap();
            assert!(decoded == original);
        }
    }

    #[test]
    fn snapshot_codec_roundtrips_every_protocol_and_final_mask() {
        let protocol_options = [
            ProtocolOptions::Vless(VlessOptions {
                flow: VlessFlow::XtlsRprxVision,
                encryption: VlessEncryption::Native("mlkem768".to_owned()),
            }),
            ProtocolOptions::Vmess(VmessOptions {
                alter_id: 1,
                cipher: VmessCipher::Chacha20Poly1305,
            }),
            ProtocolOptions::Trojan,
            ProtocolOptions::Shadowsocks(ShadowsocksOptions {
                cipher: ShadowsocksCipher::Ss2022Blake3Chacha20Poly1305,
            }),
            ProtocolOptions::Hysteria2(Hysteria2Options {
                congestion_control: CongestionControl::Bbr,
                hop_interval_seconds: NonZeroU16::new(30),
            }),
            ProtocolOptions::WireGuard(WireGuardOptions::configured(WireGuardConfig {
                private_key: SecretRef::from_stored(51),
                addresses: vec![IpCidr::new("10.0.0.1".parse().unwrap(), 24).ok().unwrap()],
                peers: vec![WireGuardPeer {
                    public_key: [6; 32],
                    endpoint: Endpoint::new("peer.invalid", 51820).unwrap(),
                    allowed_ips: vec![IpCidr::new("0.0.0.0".parse().unwrap(), 0).ok().unwrap()],
                    preshared_key: Some(SecretRef::from_stored(52)),
                    keep_alive_seconds: 20,
                }],
                mtu: Some(1280),
                reserved: Some([1, 2, 3]),
            })),
            ProtocolOptions::Masque(MasqueOptions {
                congestion_control: CongestionControl::Cubic,
                authentication: MasqueAuthentication::Basic {
                    user: SecretRef::from_stored(61),
                    pass: SecretRef::from_stored(62),
                },
                remote_dns: vec!["1.1.1.1".parse().unwrap()],
            }),
        ];
        let masks = [
            FinalMaskOption::None,
            FinalMaskOption::Header {
                name: "x".to_owned(),
                value: "y".to_owned(),
            },
            FinalMaskOption::TcpFragment {
                packets: FragmentPackets::Range { from: 1, to: 3 },
                length: MaskRange { from: 20, to: 40 },
                delay: MaskRange { from: 1, to: 2 },
                max_split: MaskRange { from: 2, to: 5 },
            },
            FinalMaskOption::TcpSudoku(SudokuMask {
                password: SecretRef::from_stored(1),
                ascii: SudokuAscii::PreferAscii,
                custom_table: Some([1, 2, 3, 4, 5, 6, 7, 8]),
                padding_min: 1,
                padding_max: 4,
            }),
            FinalMaskOption::TcpXmc {
                password: SecretRef::from_stored(2),
                hostname: "host.invalid".to_owned(),
                profiles: vec![XmcProfile {
                    username: "user".to_owned(),
                    uuid: [3; 16],
                    textures_value: "texture".to_owned(),
                    textures_signature: "signature".to_owned(),
                }],
            },
            FinalMaskOption::UdpMkcpAes128Gcm {
                password: SecretRef::from_stored(3),
            },
            FinalMaskOption::UdpMkcpHeader {
                id: 7,
                domain: Some("example.invalid".to_owned()),
            },
            FinalMaskOption::UdpMkcpOriginal,
            FinalMaskOption::UdpNoise {
                reset: MaskRange { from: 5, to: 9 },
                items: vec![NoiseItem {
                    rand: MaskRange { from: 1, to: 2 },
                    rand_range: Some(MaskRange { from: 3, to: 4 }),
                    packet: NoisePacket::Segments(vec![
                        NoiseSegment::Bytes(vec![1, 2]),
                        NoiseSegment::Random(MaskRange { from: 2, to: 4 }),
                        NoiseSegment::RandomAscii(MaskRange { from: 2, to: 3 }),
                        NoiseSegment::RandomDigit(MaskRange { from: 4, to: 5 }),
                        NoiseSegment::Timestamp,
                        NoiseSegment::Counter,
                        NoiseSegment::Nonce,
                    ]),
                    delay: MaskRange { from: 6, to: 8 },
                }],
            },
            FinalMaskOption::UdpSalamander {
                password: SecretRef::from_stored(4),
            },
            FinalMaskOption::UdpSalamanderGecko {
                password: SecretRef::from_stored(5),
                min_packet_size: 20,
                max_packet_size: 80,
            },
            FinalMaskOption::UdpSudoku(SudokuMask {
                password: SecretRef::from_stored(6),
                ascii: SudokuAscii::Entropy,
                custom_table: None,
                padding_min: 0,
                padding_max: 3,
            }),
        ];
        let nodes = protocol_options
            .into_iter()
            .enumerate()
            .map(|(index, options)| {
                stored_node(
                    index as u64 + 1,
                    options,
                    masks[index % masks.len()..=index % masks.len()].to_vec(),
                )
            })
            .collect();
        let mut all_masks = stored_node(99, ProtocolOptions::Trojan, masks.to_vec());
        let stored = StoredSnapshot {
            schema_version: Some(1),
            revision: 77,
            nodes: {
                let mut nodes: Vec<_> = nodes;
                nodes.push(std::mem::replace(
                    &mut all_masks,
                    StoredNode::from(&legacy_node(100, ProtocolOptions::Trojan)),
                ));
                nodes
            },
            groups: vec![StoredGroup {
                id: 1,
                name: "group".to_owned(),
                strategy: crate::group::Strategy::LowestLatency {
                    tolerance: std::time::Duration::from_millis(50),
                },
                members: vec![StoredMember::Node(1), StoredMember::Group(2)],
            }],
            rules: vec![StoredRule {
                id: 1,
                enabled: true,
                domains: vec![
                    DomainMatch::Exact("example.invalid".to_owned()),
                    DomainMatch::GeoSite("cn".to_owned()),
                ],
                ips: vec![IpMatch::GeoIp("cn".to_owned())],
                ports: vec![PortRange::new(443, 8443).ok().unwrap()],
                networks: vec![Network::Tcp, Network::Udp],
                sniff: vec![SniffProtocol::Tls, SniffProtocol::Quic],
                action: StoredAction::Group(1),
            }],
        };
        let encoded = stored.encode().ok().unwrap();
        assert!(encoded.starts_with(SNAPSHOT_MAGIC));
        assert_eq!(encoded[8], SNAPSHOT_SCHEMA);
        assert!(StoredSnapshot::decode(&encoded).ok().unwrap() == stored);
    }

    #[test]
    fn snapshot_codec_rejects_truncated_trailing_and_unknown_bytes() {
        let mut stored = StoredSnapshot {
            schema_version: Some(1),
            revision: 1,
            nodes: Vec::new(),
            groups: Vec::new(),
            rules: Vec::new(),
        };
        let bytes = stored.encode().ok().unwrap();
        for length in 0..bytes.len() {
            assert!(StoredSnapshot::decode(&bytes[..length]).is_err());
        }
        let mut trailing = bytes.to_vec();
        trailing.push(0);
        assert!(StoredSnapshot::decode(&trailing).is_err());
        let mut unknown = bytes.to_vec();
        unknown[0] ^= 1;
        assert!(StoredSnapshot::decode(&unknown).is_err());
        stored.schema_version = Some(2);
        let version = stored.encode().ok().unwrap();
        assert!(StoredSnapshot::decode(&version).is_err());
    }
}
