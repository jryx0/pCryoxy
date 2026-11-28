//! Desired state, the per-instance ledger and the ordered reconciliation plan.
//!
//! Desired state survives core restarts. The ledger records what one core
//! instance is known to hold and dies with that instance, so a result that
//! belongs to an earlier instance can never be recorded against a later one.

use std::collections::{BTreeMap, BTreeSet};

use core_ir::{GroupId, Member, NodeId, Strategy, ValidatedSnapshot};
use plugin_sdk::error::CoreError;
use serde_json::{Value, json};

use crate::config::SchedulingInput;
use crate::rpc::{REJECT_TAG, is_managed_tag};

/// Identity of one core process. A restart always produces a new value.
#[derive(Clone, PartialEq, Eq)]
pub struct InstanceStamp {
    pub instance_id: String,
    pub epoch: u64,
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) enum GroupTarget {
    Reject,
    Winner(NodeId),
    RoundRobin(BTreeSet<NodeId>),
}

#[derive(Clone)]
pub(crate) struct Desired {
    pub(crate) snapshot: ValidatedSnapshot,
    pub(crate) targets: BTreeMap<GroupId, GroupTarget>,
    pub(crate) probes: BTreeSet<NodeId>,
    pub(crate) dns_target: Option<core_ir::Action>,
}

fn node_members(members: &[Member]) -> Vec<NodeId> {
    members
        .iter()
        .filter_map(|member| match member {
            Member::Node(id) => Some(*id),
            Member::Group(_) => None,
        })
        .collect()
}

impl Desired {
    pub(crate) fn new(snapshot: ValidatedSnapshot) -> Self {
        Self {
            snapshot,
            targets: BTreeMap::new(),
            probes: BTreeSet::new(),
            dns_target: None,
        }
    }

    /// Records a target after checking it against the group's strategy and members.
    pub(crate) fn set_target(
        &mut self,
        group: GroupId,
        target: GroupTarget,
    ) -> Result<(), CoreError> {
        let entry = self
            .snapshot
            .as_snapshot()
            .groups
            .iter()
            .find(|entry| entry.id == group)
            .ok_or(CoreError::InvalidConfig)?;
        let members = node_members(&entry.members);
        let round_robin = matches!(entry.strategy, Strategy::RoundRobin);
        let valid = match &target {
            GroupTarget::Reject => true,
            GroupTarget::Winner(node) => !round_robin && members.contains(node),
            GroupTarget::RoundRobin(active) => {
                round_robin && active.iter().all(|node| members.contains(node))
            }
        };
        if !valid {
            return Err(CoreError::InvalidConfig);
        }
        self.targets.insert(group, target);
        Ok(())
    }

    pub(crate) fn round_robin_members(&self, group: GroupId) -> BTreeSet<NodeId> {
        match self.targets.get(&group) {
            Some(GroupTarget::RoundRobin(active)) => active.clone(),
            _ => BTreeSet::new(),
        }
    }

    /// Scheduling input for the configuration builder plus the groups whose
    /// pool must stay empty. A target that no longer fits the snapshot rejects.
    pub(crate) fn scheduling(&self) -> (SchedulingInput, BTreeSet<GroupId>) {
        let mut input = SchedulingInput::default();
        let mut rejecting = BTreeSet::new();
        for group in &self.snapshot.as_snapshot().groups {
            let members = node_members(&group.members);
            let round_robin = matches!(group.strategy, Strategy::RoundRobin);
            match (round_robin, self.targets.get(&group.id)) {
                (true, Some(GroupTarget::RoundRobin(active))) => {
                    let active = members
                        .iter()
                        .copied()
                        .filter(|node| active.contains(node))
                        .collect();
                    input.rr_active.insert(group.id, active);
                }
                (true, _) => {
                    input.rr_active.insert(group.id, Vec::new());
                }
                (false, Some(GroupTarget::Winner(node))) if members.contains(node) => {
                    input.failover_winner.insert(group.id, *node);
                }
                (false, _) => {
                    // The builder needs one candidate; its outbound is dropped again in `shape`.
                    if let Some(first) = members.first() {
                        input.failover_winner.insert(group.id, *first);
                    }
                    rejecting.insert(group.id);
                }
            }
        }
        (input, rejecting)
    }
}

/// What a generated configuration asks the core to hold.
#[derive(Clone, PartialEq)]
pub(crate) struct View {
    pub(crate) revision: u64,
    pub(crate) tags: BTreeSet<String>,
    pub(crate) overrides: BTreeMap<String, String>,
    pub(crate) group_balancers: BTreeMap<GroupId, String>,
    pub(crate) rule_tags: Vec<String>,
    pub(crate) rules: Vec<Value>,
    pub(crate) balancers: Vec<Value>,
}

fn array<'a>(value: &'a Value, key: &str) -> Result<&'a Vec<Value>, CoreError> {
    value[key].as_array().ok_or(CoreError::InvalidConfig)
}

fn tag_of(value: &Value) -> Result<&str, CoreError> {
    value["tag"].as_str().ok_or(CoreError::InvalidConfig)
}

/// Finalizes a generated configuration in place: empties rejecting pools,
/// labels every rule with a revision-bound tag, and derives the view.
pub(crate) fn shape(
    config: &mut Value,
    desired: &Desired,
    rejecting: &BTreeSet<GroupId>,
) -> Result<View, CoreError> {
    let snapshot = desired.snapshot.as_snapshot();
    let revision = snapshot.revision.get();
    let selector = |group: GroupId| format!("pool/{}/", group.0);
    let dropped: Vec<String> = rejecting.iter().map(|group| selector(*group)).collect();
    config["outbounds"]
        .as_array_mut()
        .ok_or(CoreError::InvalidConfig)?
        .retain(|outbound| {
            let tag = outbound["tag"].as_str().unwrap_or_default();
            !dropped.iter().any(|prefix| tag.starts_with(prefix))
        });
    let mut tags = BTreeSet::new();
    for outbound in array(config, "outbounds")? {
        let tag = tag_of(outbound)?;
        if is_managed_tag(tag) && !tags.insert(tag.to_owned()) {
            return Err(CoreError::InvalidConfig);
        }
    }

    let routing = &mut config["routing"];
    let rules = array(routing, "rules")?.clone();
    let balancers = array(routing, "balancers")?.clone();
    let mut rule_tags = Vec::with_capacity(rules.len());
    for (index, rule) in routing["rules"]
        .as_array_mut()
        .ok_or(CoreError::InvalidConfig)?
        .iter_mut()
        .enumerate()
    {
        let tag = format!("r/{revision}/{index}");
        rule["ruleTag"] = json!(tag);
        rule_tags.push(tag);
    }

    let mut overrides = BTreeMap::new();
    let mut group_balancers = BTreeMap::new();
    for group in &snapshot.groups {
        let prefix = selector(group.id);
        let balancer = balancers
            .iter()
            .find(|balancer| balancer["selector"] == json!([prefix]))
            .ok_or(CoreError::InvalidConfig)?;
        let target = if matches!(group.strategy, Strategy::RoundRobin) {
            String::new()
        } else if rejecting.contains(&group.id) {
            REJECT_TAG.to_owned()
        } else {
            let mut winners = tags.iter().filter(|tag| tag.starts_with(&prefix));
            match (winners.next(), winners.next()) {
                (Some(winner), None) => winner.clone(),
                _ => return Err(CoreError::InvalidConfig),
            }
        };
        let balancer = tag_of(balancer)?.to_owned();
        group_balancers.insert(group.id, balancer.clone());
        overrides.insert(balancer, target);
    }
    Ok(View {
        revision,
        tags,
        overrides,
        group_balancers,
        rule_tags,
        rules,
        balancers,
    })
}

/// How a reload reaches the core's router.
pub(crate) enum RoutingStep {
    Keep,
    Replace,
    /// Append the rules from index `first_rule` on, with the balancers new to the core.
    Append {
        first_rule: usize,
        balancers: Vec<Value>,
    },
}

/// Proof that an operation started against a particular core instance.
pub(crate) struct Ticket(InstanceStamp);

/// What one core instance is known to hold.
pub(crate) struct Ledger {
    stamp: InstanceStamp,
    pub(crate) revision: u64,
    pub(crate) tags: BTreeSet<String>,
    pub(crate) overrides: BTreeMap<String, String>,
    pub(crate) rule_tags: Vec<String>,
    rules: Vec<Value>,
    balancers: Vec<Value>,
    /// Set when an operation ended without a definite answer; the next
    /// operation must read the core's state back before planning.
    pub(crate) uncertain: bool,
    /// Set when the router's content can no longer be vouched for; the next
    /// routing step is then a full replacement whatever was requested.
    pub(crate) routing_unknown: bool,
}

impl Ledger {
    /// Ledger of an instance that was started from `view`; a fresh router has no overrides.
    pub(crate) fn started(stamp: InstanceStamp, view: &View) -> Self {
        let mut ledger = Self {
            stamp,
            revision: view.revision,
            tags: view.tags.clone(),
            overrides: BTreeMap::new(),
            rule_tags: Vec::new(),
            rules: Vec::new(),
            balancers: Vec::new(),
            uncertain: false,
            routing_unknown: false,
        };
        ledger.routing_replaced(view);
        ledger
    }

    pub(crate) fn stamp(&self) -> &InstanceStamp {
        &self.stamp
    }

    pub(crate) fn ticket(&self) -> Ticket {
        Ticket(self.stamp.clone())
    }

    /// Refuses a result obtained from any instance other than this one.
    pub(crate) fn accept(&self, ticket: &Ticket) -> Result<(), CoreError> {
        if ticket.0 == self.stamp {
            Ok(())
        } else {
            Err(CoreError::Unavailable)
        }
    }

    pub(crate) fn balancer_tags(&self) -> impl Iterator<Item = &str> {
        self.balancers
            .iter()
            .filter_map(|balancer| balancer["tag"].as_str())
    }

    /// A full replacement rebuilds every balancer, so all overrides are gone.
    pub(crate) fn routing_replaced(&mut self, view: &View) {
        self.routing_unknown = false;
        self.rule_tags = view.rule_tags.clone();
        self.rules = view.rules.clone();
        self.balancers = view.balancers.clone();
        self.overrides = self
            .balancer_tags()
            .map(|tag| (tag.to_owned(), String::new()))
            .collect();
    }

    pub(crate) fn routing_appended(&mut self, view: &View, rule_tags: Vec<String>) {
        let known: BTreeSet<String> = self.balancer_tags().map(str::to_owned).collect();
        self.rule_tags = rule_tags;
        self.rules = view.rules.clone();
        self.balancers = view.balancers.clone();
        for tag in self.balancer_tags().map(str::to_owned).collect::<Vec<_>>() {
            if !known.contains(&tag) {
                self.overrides.insert(tag, String::new());
            }
        }
    }

    /// Decides how the router moves from the applied rules to `view`.
    /// `append` is refused unless the change is a pure suffix, because the
    /// core cannot reorder, edit or drop rules without a full replacement.
    pub(crate) fn routing_step(&self, view: &View, append: bool) -> Result<RoutingStep, CoreError> {
        if self.routing_unknown {
            return Ok(RoutingStep::Replace);
        }
        if view.rules == self.rules && view.balancers == self.balancers {
            // Rule tags carry the revision, so identical content still needs none re-sent.
            return Ok(RoutingStep::Keep);
        }
        if !append {
            return Ok(RoutingStep::Replace);
        }
        let kept_balancers = self
            .balancers
            .iter()
            .all(|balancer| view.balancers.contains(balancer));
        if !kept_balancers || !view.rules.starts_with(&self.rules) {
            return Err(CoreError::Rejected);
        }
        Ok(RoutingStep::Append {
            first_rule: self.rules.len(),
            balancers: view
                .balancers
                .iter()
                .filter(|balancer| !self.balancers.contains(balancer))
                .cloned()
                .collect(),
        })
    }

    /// Rule tags the core should report after `step` is applied.
    pub(crate) fn expected_rule_tags(&self, view: &View, step: &RoutingStep) -> Vec<String> {
        match step {
            RoutingStep::Keep => self.rule_tags.clone(),
            RoutingStep::Replace => view.rule_tags.clone(),
            RoutingStep::Append { .. } => self
                .rule_tags
                .iter()
                .chain(&view.rule_tags[self.rules.len()..])
                .cloned()
                .collect(),
        }
    }
}

/// Ordered steps that move a core instance to the desired view. New
/// outbounds are added first, overrides are moved next, and only then are
/// stale outbounds removed, so an override never points at a missing outbound.
#[derive(Default, PartialEq, Eq, Debug)]
pub(crate) struct Plan {
    pub(crate) add: Vec<String>,
    pub(crate) overrides: Vec<(String, String)>,
    pub(crate) remove: Vec<String>,
}

impl Plan {
    pub(crate) fn is_empty(&self) -> bool {
        self.add.is_empty() && self.overrides.is_empty() && self.remove.is_empty()
    }
}

/// Plans against the ledger. `known_balancers` are the balancers that exist
/// in the core once the routing step of this operation has been applied.
pub(crate) fn plan(
    ledger: &Ledger,
    view: &View,
    known_balancers: &BTreeSet<String>,
    overrides_lost: bool,
) -> Plan {
    let empty = String::new();
    Plan {
        add: view.tags.difference(&ledger.tags).cloned().collect(),
        overrides: view
            .overrides
            .iter()
            .filter(|(balancer, target)| {
                let current = if overrides_lost {
                    &empty
                } else {
                    ledger.overrides.get(*balancer).unwrap_or(&empty)
                };
                known_balancers.contains(*balancer) && current != *target
            })
            .map(|(balancer, target)| (balancer.clone(), target.clone()))
            .collect(),
        remove: ledger
            .tags
            .difference(&view.tags)
            .filter(|tag| {
                is_managed_tag(tag) && !view.overrides.values().any(|target| target == *tag)
            })
            .cloned()
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stamp(instance: &str, epoch: u64) -> InstanceStamp {
        InstanceStamp {
            instance_id: instance.to_owned(),
            epoch,
        }
    }

    fn view(revision: u64, tags: &[&str], overrides: &[(&str, &str)], rules: usize) -> View {
        View {
            revision,
            tags: tags.iter().map(|tag| (*tag).to_owned()).collect(),
            overrides: overrides
                .iter()
                .map(|(balancer, target)| ((*balancer).to_owned(), (*target).to_owned()))
                .collect(),
            group_balancers: BTreeMap::new(),
            rule_tags: (0..rules)
                .map(|index| format!("r/{revision}/{index}"))
                .collect(),
            rules: (0..rules)
                .map(|index| json!({"port": index.to_string()}))
                .collect(),
            balancers: overrides
                .iter()
                .map(|(balancer, _)| json!({"tag": balancer}))
                .collect(),
        }
    }

    fn known(ledger: &Ledger) -> BTreeSet<String> {
        ledger.balancer_tags().map(str::to_owned).collect()
    }

    use crate::config::{
        BuildContext, InboundProtocol, InboundSpec, RuntimePlatform, build_startup_config,
    };
    use core_ir::{
        Action, CanonicalNodeKey, CredentialId, DisplayName, Endpoint, Fingerprint, LinkOptions,
        Match, Network, Node, NodeState, PortRange, Protocol, ProtocolOptions, ProxyGroup,
        RoutingRule, RuleId, SecretRef, Security, SecurityOptions, Snapshot, Transport,
        TransportOptions, validate_snapshot,
    };
    use plugin_sdk::SecretStore;
    use std::num::NonZeroU64;

    struct Secrets;

    impl SecretStore for Secrets {
        type Error = ();

        fn put(&mut self, _: &[u8]) -> Result<SecretRef, ()> {
            Err(())
        }

        fn with_secret<T>(&self, _: SecretRef, f: impl FnOnce(&[u8]) -> T) -> Result<T, ()> {
            Ok(f(b"fixture-password"))
        }
    }

    fn node(id: u64) -> Node {
        let port = 1000 + id as u16;
        let endpoint = Endpoint::new("example.invalid", port).unwrap();
        let credential_id = CredentialId::from_bytes([1; 32]);
        let fingerprint = Fingerprint::compute(&CanonicalNodeKey {
            protocol: Protocol::Trojan,
            address: endpoint.address(),
            port,
            credential_id: credential_id.as_bytes(),
            transport: Transport::Raw,
            security: Security::None,
            sni: None,
            path_or_service_name: None,
        })
        .unwrap();
        Node {
            id: NodeId(id),
            display_name: DisplayName::new("fixture").unwrap(),
            endpoint,
            protocol: Protocol::Trojan,
            options: ProtocolOptions::Trojan,
            credentials: SecretRef::from_stored(1),
            credential_id,
            fingerprint,
            link: LinkOptions {
                transport: Transport::Raw,
                security: Security::None,
                sni: None,
                path_or_service_name: None,
                transport_options: TransportOptions::Raw,
                security_options: SecurityOptions::None,
                final_mask: None,
            },
            state: NodeState::Unknown,
        }
    }

    fn desired(failover_members: &[u64]) -> Desired {
        let group = |id, strategy, members: &[u64]| ProxyGroup {
            id: GroupId(id),
            name: "fixture".to_owned(),
            strategy,
            members: members.iter().map(|id| Member::Node(NodeId(*id))).collect(),
        };
        let rule = |id, port, action| RoutingRule {
            id: RuleId(id),
            enabled: true,
            when: Match {
                ports: vec![PortRange::new(port, port).ok().unwrap()],
                networks: vec![Network::Tcp],
                ..Match::default()
            },
            action,
        };
        Desired::new(
            validate_snapshot(Snapshot {
                revision: NonZeroU64::new(1).unwrap(),
                nodes: vec![node(7), node(8)],
                groups: vec![
                    group(1, Strategy::Failover, failover_members),
                    group(2, Strategy::RoundRobin, &[7, 8]),
                ],
                rules: vec![
                    rule(1, 5000, Action::Node(NodeId(7))),
                    rule(2, 5001, Action::Group(GroupId(1))),
                    rule(3, 5002, Action::Group(GroupId(2))),
                ],
            })
            .unwrap(),
        )
    }

    fn shaped(desired: &Desired) -> (Value, View) {
        let (scheduling, rejecting) = desired.scheduling();
        let context = BuildContext {
            platform: RuntimePlatform::Windows,
            allow_lan: false,
            inbound_options: Default::default(),
            outbound_defaults: Default::default(),
            inbounds: vec![InboundSpec {
                tag: "user-socks".to_owned(),
                listen: std::net::Ipv4Addr::LOCALHOST.into(),
                port: Some(1080),
                protocol: InboundProtocol::Socks,
                sniffing: false,
                probe_only: false,
                probe_credentials: None,
                auth_credentials: None,
            }],
            probe: None,
            geo_labels: BTreeSet::new(),
            scheduling,
        };
        let mut config = build_startup_config(&desired.snapshot, &context, &Secrets).unwrap();
        let view = shape(&mut config, desired, &rejecting).ok().unwrap();
        (config, view)
    }

    fn strings(values: &[&str]) -> BTreeSet<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    #[test]
    fn every_group_rejects_until_a_target_is_set() {
        let (config, view) = shaped(&desired(&[7, 8]));
        assert_eq!(view.tags, strings(&["pool/node-7/7/1"]));
        assert_eq!(view.overrides["pool/group/1"], REJECT_TAG);
        assert_eq!(view.overrides["pool/group/2"], "");
        assert_eq!(view.group_balancers[&GroupId(1)], "pool/group/1");
        assert_eq!(view.rule_tags, ["r/1/0", "r/1/1", "r/1/2"]);
        let outbounds = config["outbounds"].as_array().unwrap();
        assert_eq!(outbounds[0]["tag"], REJECT_TAG);
        assert!(
            !outbounds
                .iter()
                .any(|outbound| outbound["tag"].as_str().unwrap().starts_with("pool/1/"))
        );
        assert_eq!(config["routing"]["rules"][2]["ruleTag"], "r/1/2");
        // The untagged rules stay comparable across revisions.
        assert!(view.rules[2].get("ruleTag").is_none());
    }

    #[test]
    fn targets_select_the_pool_and_the_override() {
        let mut desired = desired(&[7, 8]);
        desired
            .set_target(GroupId(1), GroupTarget::Winner(NodeId(8)))
            .ok()
            .unwrap();
        desired
            .set_target(GroupId(2), GroupTarget::RoundRobin([NodeId(7)].into()))
            .ok()
            .unwrap();
        let (_, view) = shaped(&desired);
        assert_eq!(
            view.tags,
            strings(&["pool/1/8/1", "pool/2/7/1", "pool/node-7/7/1"])
        );
        assert_eq!(view.overrides["pool/group/1"], "pool/1/8/1");
        assert_eq!(view.overrides["pool/group/2"], "");
        assert!(desired.round_robin_members(GroupId(2)) == [NodeId(7)].into());
    }

    #[test]
    fn targets_must_fit_the_group_and_a_stale_winner_rejects() {
        let mut desired = desired(&[7, 8]);
        for (group, target) in [
            (1, GroupTarget::RoundRobin(BTreeSet::new())),
            (1, GroupTarget::Winner(NodeId(404))),
            (2, GroupTarget::Winner(NodeId(7))),
            (2, GroupTarget::RoundRobin([NodeId(404)].into())),
            (404, GroupTarget::Reject),
        ] {
            assert!(matches!(
                desired.set_target(GroupId(group), target),
                Err(CoreError::InvalidConfig)
            ));
        }
        assert!(desired.targets.is_empty());
        desired
            .set_target(GroupId(1), GroupTarget::Winner(NodeId(8)))
            .ok()
            .unwrap();
        // The winner leaves the group in a later snapshot: the group rejects instead of failing.
        let mut later = self::desired(&[7]);
        later.targets = desired.targets.clone();
        let (_, rejecting) = later.scheduling();
        assert!(rejecting == [GroupId(1)].into());
        assert_eq!(shaped(&later).1.overrides["pool/group/1"], REJECT_TAG);
    }
    #[test]
    fn a_result_from_an_earlier_instance_is_refused() {
        let before = Ledger::started(stamp("a", 1), &view(1, &[], &[], 0));
        let ticket = before.ticket();
        assert!(before.accept(&ticket).is_ok());
        let after = Ledger::started(stamp("b", 2), &view(1, &[], &[], 0));
        assert!(matches!(after.accept(&ticket), Err(CoreError::Unavailable)));
        let same_id_later_epoch = Ledger::started(stamp("a", 2), &view(1, &[], &[], 0));
        assert!(same_id_later_epoch.accept(&ticket).is_err());
    }

    #[test]
    fn switching_winner_adds_then_overrides_then_removes() {
        let mut ledger = Ledger::started(
            stamp("a", 1),
            &view(1, &["pool/1/7/1"], &[("pool/group/1", "pool/1/7/1")], 1),
        );
        ledger
            .overrides
            .insert("pool/group/1".to_owned(), "pool/1/7/1".to_owned());
        let next = view(1, &["pool/1/8/1"], &[("pool/group/1", "pool/1/8/1")], 1);
        assert_eq!(
            plan(&ledger, &next, &known(&ledger), false),
            Plan {
                add: vec!["pool/1/8/1".to_owned()],
                overrides: vec![("pool/group/1".to_owned(), "pool/1/8/1".to_owned())],
                remove: vec!["pool/1/7/1".to_owned()],
            }
        );
    }

    #[test]
    fn system_outbounds_and_override_targets_are_never_removed() {
        let mut ledger = Ledger::started(stamp("a", 1), &view(1, &[], &[("pool/group/1", "")], 0));
        ledger.tags = ["sys/reject", "sys/direct", "api", "pool/1/7/1", "probe/7/1"]
            .map(str::to_owned)
            .into();
        let mut next = view(1, &[], &[("pool/group/1", "pool/1/7/1")], 0);
        assert_eq!(
            plan(&ledger, &next, &known(&ledger), false).remove,
            ["probe/7/1"]
        );
        next.overrides
            .insert("pool/group/1".to_owned(), REJECT_TAG.to_owned());
        assert_eq!(
            plan(&ledger, &next, &known(&ledger), false).remove,
            ["pool/1/7/1", "probe/7/1"]
        );
    }

    #[test]
    fn replacement_drops_overrides_and_unknown_balancers_are_left_alone() {
        let applied = view(1, &["pool/1/7/1"], &[("pool/group/1", "pool/1/7/1")], 1);
        let mut ledger = Ledger::started(stamp("a", 1), &applied);
        assert_eq!(ledger.overrides["pool/group/1"], "");
        ledger
            .overrides
            .insert("pool/group/1".to_owned(), "pool/1/7/1".to_owned());
        assert!(plan(&ledger, &applied, &known(&ledger), false).is_empty());
        assert_eq!(
            plan(&ledger, &applied, &known(&ledger), true).overrides,
            [("pool/group/1".to_owned(), "pool/1/7/1".to_owned())]
        );
        let with_new_group = view(
            1,
            &["pool/1/7/1", "pool/2/9/1"],
            &[
                ("pool/group/1", "pool/1/7/1"),
                ("pool/group/2", "pool/2/9/1"),
            ],
            1,
        );
        let planned = plan(&ledger, &with_new_group, &known(&ledger), false);
        assert_eq!(planned.add, ["pool/2/9/1"]);
        assert!(planned.overrides.is_empty());
    }

    #[test]
    fn append_is_only_a_pure_suffix() {
        let applied = view(1, &[], &[("pool/group/1", "")], 2);
        let ledger = Ledger::started(stamp("a", 1), &applied);
        assert!(matches!(
            ledger.routing_step(&applied, true),
            Ok(RoutingStep::Keep)
        ));
        let mut longer = view(2, &[], &[("pool/group/1", ""), ("pool/group/2", "")], 3);
        let step = ledger.routing_step(&longer, true).ok().unwrap();
        let RoutingStep::Append {
            first_rule,
            balancers,
        } = &step
        else {
            panic!("expected an append");
        };
        assert_eq!(*first_rule, 2);
        assert_eq!(balancers, &[json!({"tag": "pool/group/2"})]);
        let tags = ledger.expected_rule_tags(&longer, &step);
        assert_eq!(tags, ["r/1/0", "r/1/1", "r/2/2"]);
        let mut appended = Ledger::started(stamp("a", 1), &applied);
        appended.routing_appended(&longer, tags.clone());
        assert_eq!(appended.rule_tags, tags);
        assert_eq!(appended.overrides["pool/group/2"], "");
        longer.rules.swap(0, 1);
        assert!(matches!(
            ledger.routing_step(&longer, true),
            Err(CoreError::Rejected)
        ));
        assert!(matches!(
            ledger.routing_step(&longer, false),
            Ok(RoutingStep::Replace)
        ));
        let mut unknown = Ledger::started(stamp("a", 1), &applied);
        unknown.routing_unknown = true;
        assert!(matches!(
            unknown.routing_step(&applied, true),
            Ok(RoutingStep::Replace)
        ));
    }
}
