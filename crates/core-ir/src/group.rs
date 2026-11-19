use std::time::Duration;

use crate::node::NodeId;

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct GroupId(pub u64);

#[derive(Clone, PartialEq, Eq)]
pub enum Strategy {
    Failover,
    LowestLatency { tolerance: Duration },
    RoundRobin,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum Member {
    Node(NodeId),
    Group(GroupId),
}

#[derive(Clone, PartialEq, Eq)]
pub struct ProxyGroup {
    pub id: GroupId,
    pub name: String,
    pub strategy: Strategy,
    pub members: Vec<Member>,
}
