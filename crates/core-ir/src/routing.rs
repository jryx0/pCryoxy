use std::net::IpAddr;

use crate::group::GroupId;
use crate::node::NodeId;

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RuleId(pub u64);

#[derive(Clone, PartialEq, Eq)]
pub enum DomainMatch {
    Exact(String),
    Suffix(String),
    Keyword(String),
    GeoSite(String),
}

#[derive(Clone, PartialEq, Eq)]
pub struct IpCidr {
    network: IpAddr,
    prefix_len: u8,
}

impl IpCidr {
    pub fn new(network: IpAddr, prefix_len: u8) -> Result<Self, IpCidrError> {
        let maximum = if network.is_ipv4() { 32 } else { 128 };
        if prefix_len > maximum {
            return Err(IpCidrError::InvalidPrefix);
        }
        Ok(Self {
            network,
            prefix_len,
        })
    }

    pub const fn network(&self) -> IpAddr {
        self.network
    }

    pub const fn prefix_len(&self) -> u8 {
        self.prefix_len
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum IpCidrError {
    InvalidPrefix,
}

#[derive(Clone, PartialEq, Eq)]
pub enum IpMatch {
    Cidr(IpCidr),
    GeoIp(String),
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum Network {
    Tcp,
    Udp,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum SniffProtocol {
    Http,
    Tls,
    Quic,
    BitTorrent,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct PortRange {
    first: u16,
    last: u16,
}

impl PortRange {
    pub fn new(first: u16, last: u16) -> Result<Self, PortRangeError> {
        if first == 0 || last == 0 || first > last {
            return Err(PortRangeError::InvalidRange);
        }
        Ok(Self { first, last })
    }

    pub const fn first(self) -> u16 {
        self.first
    }

    pub const fn last(self) -> u16 {
        self.last
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PortRangeError {
    InvalidRange,
}

#[derive(Clone, PartialEq, Eq, Default)]
pub struct Match {
    pub domains: Vec<DomainMatch>,
    pub ips: Vec<IpMatch>,
    pub ports: Vec<PortRange>,
    pub networks: Vec<Network>,
    pub sniff: Vec<SniffProtocol>,
}

impl Match {
    pub fn is_empty(&self) -> bool {
        self.domains.is_empty()
            && self.ips.is_empty()
            && self.ports.is_empty()
            && self.networks.is_empty()
            && self.sniff.is_empty()
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum Action {
    Direct,
    Reject,
    Node(NodeId),
    Group(GroupId),
}

#[derive(Clone, PartialEq, Eq)]
pub struct RoutingRule {
    pub id: RuleId,
    pub enabled: bool,
    pub when: Match,
    pub action: Action,
}
