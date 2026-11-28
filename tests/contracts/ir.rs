use std::num::NonZeroU64;

use core_ir::{
    Action, AffectedIds, CanonicalNodeKey, CongestionControl, CredentialId, DisplayName, Endpoint,
    FinalMaskOption, Fingerprint, FragmentPackets, GroupId, InputError, InputFieldError, IpCidr,
    LinkOptions, MaskRange, MasqueAuthentication, MasqueOptions, Match, Member, Network, Node,
    NodeId, NodeState, NoiseItem, NoisePacket, NoiseSegment, ParsedChange, PortRange, Protocol,
    ProtocolOptions, ProxyGroup, RoutingRule, RuleId, SecretRef, Security, SecurityOptions,
    Snapshot, Strategy, SudokuAscii, SudokuMask, TlsOptions, Transport, TransportOptions,
    VlessEncryption, VlessFlow, VlessOptions, WireGuardConfig, WireGuardOptions, WireGuardPeer,
    XmcProfile, validate_change, validate_snapshot,
};

fn credential_bytes() -> [u8; 32] {
    std::array::from_fn(|index| index as u8)
}

fn base_link() -> LinkOptions {
    LinkOptions {
        transport: Transport::WebSocket,
        security: Security::Tls,
        sni: Some("Example.COM.".to_owned()),
        path_or_service_name: Some("/ws".to_owned()),
        transport_options: TransportOptions::WebSocket {
            max_early_data: 0,
            early_data_header: None,
        },
        security_options: SecurityOptions::Tls(TlsOptions {
            alpn: vec!["h2".to_owned()],
            fingerprint: None,
            allow_insecure: false,
        }),
        final_mask: Some(vec![FinalMaskOption::None]),
    }
}

fn node(id: u64, display_name: &str) -> Node {
    let endpoint = Endpoint::new("Example.COM.", 443).expect("valid endpoint");
    let link = base_link();
    let credential_id = CredentialId::from_bytes(credential_bytes());
    let fingerprint = Fingerprint::compute(&CanonicalNodeKey {
        protocol: Protocol::Vless,
        address: endpoint.address(),
        port: endpoint.port().get(),
        credential_id: credential_id.as_bytes(),
        transport: Transport::WebSocket,
        security: Security::Tls,
        sni: link.sni.as_deref(),
        path_or_service_name: link.path_or_service_name.as_deref(),
    })
    .expect("valid fingerprint");
    Node {
        id: NodeId(id),
        display_name: DisplayName::new(display_name).expect("valid display name"),
        endpoint,
        protocol: Protocol::Vless,
        options: ProtocolOptions::Vless(VlessOptions {
            flow: VlessFlow::XtlsRprxVision,
            encryption: VlessEncryption::None,
        }),
        credentials: SecretRef::from_stored(id + 100),
        credential_id,
        link,
        fingerprint,
        state: NodeState::Unknown,
    }
}

fn snapshot(revision: u64, nodes: Vec<Node>) -> Snapshot {
    Snapshot {
        revision: NonZeroU64::new(revision).expect("nonzero revision"),
        nodes,
        groups: Vec::new(),
        rules: Vec::new(),
    }
}

fn snapshot_with_rules(revision: u64, node: Node, rules: Vec<RoutingRule>) -> Snapshot {
    Snapshot {
        rules,
        ..snapshot(revision, vec![node])
    }
}

fn matches(condition: Network) -> Match {
    Match {
        domains: Vec::new(),
        ips: Vec::new(),
        ports: Vec::new(),
        networks: vec![condition],
        sniff: Vec::new(),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn refresh_fingerprint(node: &mut Node) {
    node.fingerprint = Fingerprint::compute(&CanonicalNodeKey {
        protocol: node.protocol,
        address: node.endpoint.address(),
        port: node.endpoint.port().get(),
        credential_id: node.credential_id.as_bytes(),
        transport: node.link.transport,
        security: node.link.security,
        sni: node.link.sni.as_deref(),
        path_or_service_name: node.link.path_or_service_name.as_deref(),
    })
    .expect("valid refreshed fingerprint");
}

fn advanced_node(options: ProtocolOptions) -> Node {
    let mut node = node(1, "advanced");
    node.protocol = options.protocol();
    node.options = options;
    node.link = LinkOptions {
        transport: Transport::Native,
        security: Security::None,
        sni: None,
        path_or_service_name: None,
        transport_options: TransportOptions::Native,
        security_options: SecurityOptions::None,
        final_mask: None,
    };
    refresh_fingerprint(&mut node);
    node
}

fn wireguard_config() -> WireGuardConfig {
    let address =
        IpCidr::new("192.0.2.1".parse().unwrap(), 32).unwrap_or_else(|_| panic!("valid address"));
    WireGuardConfig {
        private_key: SecretRef::from_stored(10),
        addresses: vec![address.clone()],
        peers: vec![WireGuardPeer {
            public_key: [1; 32],
            endpoint: Endpoint::new("example.invalid", 51820).unwrap(),
            allowed_ips: vec![address],
            preshared_key: Some(SecretRef::from_stored(11)),
            keep_alive_seconds: 65535,
        }],
        mtu: Some(1280),
        reserved: Some([1, 2, 3]),
    }
}

#[test]
fn wireguard_advanced_configuration_enforces_resource_limits() {
    let config = wireguard_config();
    let make = |config| {
        snapshot(
            1,
            vec![advanced_node(ProtocolOptions::WireGuard(
                WireGuardOptions::configured(config),
            ))],
        )
    };
    assert!(validate_snapshot(make(config.clone())).is_ok());

    let mut invalid = config.clone();
    invalid.mtu = Some(1279);
    assert!(matches!(
        validate_snapshot(make(invalid)),
        Err(InputError::InvalidWireGuard(_))
    ));
    let mut invalid = config.clone();
    invalid.mtu = Some(1501);
    assert!(matches!(
        validate_snapshot(make(invalid)),
        Err(InputError::InvalidWireGuard(_))
    ));
    let mut invalid = config.clone();
    invalid.addresses.clear();
    assert!(matches!(
        validate_snapshot(make(invalid)),
        Err(InputError::InvalidWireGuard(_))
    ));
    let mut invalid = config.clone();
    invalid.addresses.resize(65, invalid.addresses[0].clone());
    assert!(matches!(
        validate_snapshot(make(invalid)),
        Err(InputError::InvalidWireGuard(_))
    ));
    let mut invalid = config.clone();
    invalid.peers.resize(17, invalid.peers[0].clone());
    assert!(matches!(
        validate_snapshot(make(invalid)),
        Err(InputError::InvalidWireGuard(_))
    ));
    let mut invalid = config.clone();
    invalid.peers[0].allowed_ips.clear();
    assert!(matches!(
        validate_snapshot(make(invalid)),
        Err(InputError::InvalidWireGuard(_))
    ));
    let mut invalid = config;
    let address = invalid.peers[0].allowed_ips[0].clone();
    invalid.peers[0].allowed_ips.resize(65, address);
    assert!(matches!(
        validate_snapshot(make(invalid)),
        Err(InputError::InvalidWireGuard(_))
    ));
}

#[test]
fn masque_remote_dns_is_bounded_and_round_trips_secret_references() {
    let dns = "192.0.2.53".parse().unwrap();
    let options = MasqueOptions {
        congestion_control: CongestionControl::Cubic,
        authentication: MasqueAuthentication::Basic {
            user: SecretRef::from_stored(20),
            pass: SecretRef::from_stored(21),
        },
        remote_dns: vec![dns; 8],
    };
    let input = snapshot(
        1,
        vec![advanced_node(ProtocolOptions::Masque(options.clone()))],
    );
    let stored = validate_snapshot(input.clone()).unwrap().to_stored();
    assert_eq!(stored.schema_version(), Some(1));
    assert!(stored.restore().unwrap() == input);
    let mut invalid = options;
    invalid.remote_dns.push(dns);
    assert!(matches!(
        validate_snapshot(snapshot(
            1,
            vec![advanced_node(ProtocolOptions::Masque(invalid))]
        )),
        Err(InputError::InvalidMasque(_))
    ));
}

fn with_mask(mask: FinalMaskOption) -> Snapshot {
    let mut node = node(1, "mask");
    node.link.final_mask = Some(vec![mask]);
    snapshot(1, vec![node])
}

fn range(from: i32, to: i32) -> MaskRange {
    MaskRange { from, to }
}

#[test]
fn final_mask_variants_round_trip_without_exposing_secrets() {
    let sudoku = SudokuMask {
        password: SecretRef::from_stored(77),
        ascii: SudokuAscii::PreferEntropy,
        custom_table: Some(*b"xpxvvpvv"),
        padding_min: 0,
        padding_max: 100,
    };
    let masks = [
        FinalMaskOption::TcpFragment {
            packets: FragmentPackets::TlsHello,
            length: range(1, 2),
            delay: range(0, 3),
            max_split: range(0, 1),
        },
        FinalMaskOption::TcpSudoku(sudoku.clone()),
        FinalMaskOption::TcpXmc {
            password: SecretRef::from_stored(78),
            hostname: "example.invalid".into(),
            profiles: vec![XmcProfile {
                username: "test_user".into(),
                uuid: [1; 16],
                textures_value: "value".into(),
                textures_signature: "signature".into(),
            }],
        },
        FinalMaskOption::UdpMkcpAes128Gcm {
            password: SecretRef::from_stored(79),
        },
        FinalMaskOption::UdpMkcpHeader {
            id: 0,
            domain: Some("example.invalid".into()),
        },
        FinalMaskOption::UdpMkcpOriginal,
        FinalMaskOption::UdpNoise {
            reset: range(0, 0),
            items: vec![NoiseItem {
                rand: range(0, 1),
                rand_range: None,
                packet: NoisePacket::None,
                delay: range(0, 0),
            }],
        },
        FinalMaskOption::UdpSalamander {
            password: SecretRef::from_stored(80),
        },
        FinalMaskOption::UdpSalamanderGecko {
            password: SecretRef::from_stored(81),
            min_packet_size: 1,
            max_packet_size: 2048,
        },
        FinalMaskOption::UdpSudoku(sudoku),
    ];
    for mask in masks {
        let input = with_mask(mask);
        let stored = validate_snapshot(input.clone()).unwrap().to_stored();
        assert!(stored.restore().unwrap() == input);
    }
}

#[test]
fn fragment_lengths_reject_zero_negative_and_reversed_without_rewriting() {
    let mask = |length| FinalMaskOption::TcpFragment {
        packets: FragmentPackets::All,
        length,
        delay: range(0, 0),
        max_split: range(0, 0),
    };
    assert!(validate_snapshot(with_mask(mask(range(1, 1)))).is_ok());
    for (from, to) in [(0, 0), (-1, -1), (-1, 5), (5, 3)] {
        assert!(matches!(
            validate_snapshot(with_mask(mask(range(from, to)))),
            Err(InputError::InvalidFinalMask {
                field: "fragment-length",
                item: Some(1),
                range: Some(actual),
                ..
            }) if actual == (from, to)
        ));
    }
}

#[test]
fn noise_limits_measure_maximum_emitted_bytes_and_report_item() {
    let item = |packet, rand| NoiseItem {
        rand,
        rand_range: None,
        packet,
        delay: range(0, 0),
    };
    let mask = |items| FinalMaskOption::UdpNoise {
        reset: range(0, 0),
        items,
    };
    let boundary_segments = vec![
        NoiseSegment::Bytes(vec![0; 2032]),
        NoiseSegment::Timestamp,
        NoiseSegment::Counter,
        NoiseSegment::Nonce,
    ];
    assert!(
        validate_snapshot(with_mask(mask(vec![item(
            NoisePacket::Segments(boundary_segments.clone()),
            range(0, 0)
        )])))
        .is_ok()
    );
    let mut overflow = boundary_segments;
    overflow.push(NoiseSegment::Bytes(vec![0]));
    let error = validate_snapshot(with_mask(mask(vec![
        item(NoisePacket::None, range(0, 0)),
        item(NoisePacket::Segments(overflow), range(0, 0)),
    ])));
    assert!(matches!(
        error,
        Err(InputError::InvalidFinalMask {
            item: Some(2),
            length: Some(2049),
            ..
        })
    ));
    for packet in [
        NoisePacket::Bytes(vec![0; 2048]),
        NoisePacket::Segments(vec![NoiseSegment::Random(range(0, 2048))]),
    ] {
        assert!(validate_snapshot(with_mask(mask(vec![item(packet, range(0, 0))]))).is_ok());
    }
    for packet in [
        NoisePacket::Bytes(vec![0; 2049]),
        NoisePacket::Segments(vec![NoiseSegment::Random(range(0, 2049))]),
    ] {
        assert!(matches!(
            validate_snapshot(with_mask(mask(vec![item(packet, range(0, 0))]))),
            Err(InputError::InvalidFinalMask {
                item: Some(1),
                length: Some(2049),
                ..
            })
        ));
    }
    assert!(
        validate_snapshot(with_mask(mask(vec![item(
            NoisePacket::None,
            range(0, 2048)
        )])))
        .is_ok()
    );
    assert!(matches!(
        validate_snapshot(with_mask(mask(vec![item(
            NoisePacket::None,
            range(0, 2049)
        )]))),
        Err(InputError::InvalidFinalMask {
            item: Some(1),
            length: Some(2049),
            ..
        })
    ));
    for invalid in [
        item(NoisePacket::None, range(-1, 1)),
        item(NoisePacket::Segments(Vec::new()), range(0, 0)),
        item(NoisePacket::Bytes(vec![0]), range(0, 1)),
    ] {
        assert!(matches!(
            validate_snapshot(with_mask(mask(vec![invalid]))),
            Err(InputError::InvalidFinalMask { item: Some(1), .. })
        ));
    }
}

#[test]
fn fingerprint_uses_versioned_length_encoding_and_known_vector() {
    let credential_id = credential_bytes();
    let fingerprint = Fingerprint::compute(&CanonicalNodeKey {
        protocol: Protocol::Vless,
        address: "example.com",
        port: 443,
        credential_id: &credential_id,
        transport: Transport::WebSocket,
        security: Security::Tls,
        sni: Some("example.com"),
        path_or_service_name: Some("/ws"),
    })
    .expect("fingerprint");

    assert_eq!(
        hex(fingerprint.as_bytes()),
        "36678812fe9426bbd1e592135228c37f44de05c5817680f3fb6dc195fe3c9e78"
    );
}

#[test]
fn fingerprint_ignores_display_name_and_secret_reference() {
    let first = node(1, "Tokyo");
    let mut second = node(1, "Singapore");
    second.credentials = SecretRef::from_stored(999);

    assert!(first.fingerprint == second.fingerprint);
}

#[test]
fn fingerprint_normalizes_dns_and_maps_absent_path_to_empty_path() {
    let credential_id = credential_bytes();
    let absent = Fingerprint::compute(&CanonicalNodeKey {
        protocol: Protocol::Vless,
        address: "EXAMPLE.com.",
        port: 443,
        credential_id: &credential_id,
        transport: Transport::Raw,
        security: Security::Tls,
        sni: Some("EXAMPLE.com."),
        path_or_service_name: None,
    })
    .expect("absent path");
    let empty = Fingerprint::compute(&CanonicalNodeKey {
        protocol: Protocol::Vless,
        address: "example.com",
        port: 443,
        credential_id: &credential_id,
        transport: Transport::Raw,
        security: Security::Tls,
        sni: Some("example.com"),
        path_or_service_name: Some(""),
    })
    .expect("empty path");

    assert!(absent == empty);
    let unicode = Fingerprint::compute(&CanonicalNodeKey {
        protocol: Protocol::Vless,
        address: "bücher.example",
        port: 443,
        credential_id: &credential_id,
        transport: Transport::Raw,
        security: Security::Tls,
        sni: Some("BÜCHER.example."),
        path_or_service_name: None,
    })
    .expect("unicode domain");
    let punycode = Fingerprint::compute(&CanonicalNodeKey {
        protocol: Protocol::Vless,
        address: "xn--bcher-kva.example",
        port: 443,
        credential_id: &credential_id,
        transport: Transport::Raw,
        security: Security::Tls,
        sni: Some("xn--bcher-kva.example"),
        path_or_service_name: Some(""),
    })
    .expect("punycode domain");
    assert!(unicode == punycode);
}

#[test]
fn rejects_invalid_endpoint_values() {
    assert!(matches!(
        Endpoint::new("example.com", 0),
        Err(InputFieldError::InvalidPort)
    ));
    assert!(PortRange::new(0, 443).is_err());
    assert!(PortRange::new(8443, 443).is_err());
    assert!(Endpoint::new("bad host", 443).is_err());
}

#[test]
fn rejects_missing_node_reference() {
    let mut candidate = snapshot(1, Vec::new());
    candidate.groups.push(ProxyGroup {
        id: GroupId(7),
        name: "missing".to_owned(),
        strategy: Strategy::Failover,
        members: vec![Member::Node(NodeId(404))],
    });

    assert!(matches!(
        validate_snapshot(candidate),
        Err(InputError::MissingNodeReference(NodeId(404)))
    ));
}

#[test]
fn rejects_duplicate_group_member() {
    let mut candidate = snapshot(1, vec![node(1, "one")]);
    candidate.groups.push(ProxyGroup {
        id: GroupId(7),
        name: "duplicate".to_owned(),
        strategy: Strategy::RoundRobin,
        members: vec![Member::Node(NodeId(1)), Member::Node(NodeId(1))],
    });

    assert!(matches!(
        validate_snapshot(candidate),
        Err(InputError::DuplicateGroupMember { .. })
    ));
}

#[test]
fn rejects_every_p0_group_nesting_input() {
    for nested_id in [GroupId(7), GroupId(99)] {
        let mut candidate = snapshot(1, vec![node(1, "one")]);
        candidate.groups.push(ProxyGroup {
            id: GroupId(7),
            name: "nested".to_owned(),
            strategy: Strategy::Failover,
            members: vec![Member::Group(nested_id)],
        });
        assert!(matches!(
            validate_snapshot(candidate),
            Err(InputError::NestedGroupNotSupported { .. })
        ));
    }
}

#[test]
fn rejects_empty_catch_all_before_last_rule() {
    let valid_node = node(1, "one");
    let mut candidate = snapshot(1, vec![valid_node]);
    candidate.rules = vec![
        RoutingRule {
            id: RuleId(1),
            enabled: true,
            when: Match::default(),
            action: Action::Node(NodeId(1)),
        },
        RoutingRule {
            id: RuleId(2),
            enabled: true,
            when: matches(Network::Tcp),
            action: Action::Direct,
        },
    ];

    assert!(matches!(
        validate_snapshot(candidate),
        Err(InputError::CatchAllNotLast { index: 0, .. })
    ));
}

#[test]
fn returns_fingerprint_conflict_for_non_display_semantic_difference() {
    let current_node = node(1, "original");
    let current = snapshot(1, vec![current_node]);
    let mut candidate_node = node(1, "renamed");
    if let SecurityOptions::Tls(options) = &mut candidate_node.link.security_options {
        options.alpn = vec!["http/1.1".to_owned()];
    }
    let candidate = snapshot(2, vec![candidate_node]);

    assert!(matches!(
        validate_change(&current, ParsedChange::Replace(candidate)),
        Err(InputError::FingerprintConflict { .. })
    ));
}

#[test]
fn equivalent_sni_representations_do_not_conflict() {
    let mut current_node = node(1, "current");
    let mut candidate_node = node(1, "candidate");
    for (current_sni, candidate_sni) in [
        ("EXAMPLE.com.", "example.com"),
        ("BÜCHER.example.", "xn--bcher-kva.example"),
    ] {
        current_node.link.sni = Some(current_sni.to_owned());
        candidate_node.link.sni = Some(candidate_sni.to_owned());
        refresh_fingerprint(&mut current_node);
        refresh_fingerprint(&mut candidate_node);
        let current = snapshot(1, vec![current_node.clone()]);
        let candidate = snapshot(2, vec![candidate_node.clone()]);

        validate_change(&current, ParsedChange::Replace(candidate))
            .expect("equivalent SNI representations");
    }
}

#[test]
fn reordered_rules_are_reported_as_affected_and_same_order_is_not() {
    let mut current = snapshot(1, vec![node(1, "one")]);
    let first = RoutingRule {
        id: RuleId(1),
        enabled: true,
        when: matches(Network::Tcp),
        action: Action::Reject,
    };
    let second = RoutingRule {
        id: RuleId(2),
        enabled: true,
        when: matches(Network::Tcp),
        action: Action::Node(NodeId(1)),
    };
    current.rules = vec![first.clone(), second.clone()];

    let unchanged = validate_change(
        &current,
        ParsedChange::Replace(snapshot_with_rules(
            2,
            node(1, "one"),
            vec![first.clone(), second.clone()],
        )),
    )
    .expect("same rule order");
    assert!(unchanged.affected().rules.is_empty());

    let reordered = validate_change(
        &current,
        ParsedChange::Replace(snapshot_with_rules(3, node(1, "one"), vec![second, first])),
    )
    .expect("new rule order");
    assert!(
        reordered.affected().rules == vec![RuleId(2), RuleId(1)],
        "all rules whose execution positions changed must be affected"
    );
}

#[test]
fn display_only_change_is_allowed_and_reported_as_affected() {
    let current = snapshot(1, vec![node(1, "original")]);
    let candidate = snapshot(2, vec![node(1, "renamed")]);

    let change = validate_change(&current, ParsedChange::Replace(candidate))
        .expect("display-only change is semantic alias");
    assert!(
        change.affected()
            == &AffectedIds {
                nodes: vec![NodeId(1)],
                groups: Vec::new(),
                rules: Vec::new(),
            }
    );
}

#[test]
fn independent_storage_round_trip_preserves_parameters_groups_and_rule_order() {
    let first = node(1, "one");
    let second = node(2, "two");
    let mut candidate = snapshot(9, vec![first, second]);
    candidate.groups.push(ProxyGroup {
        id: GroupId(11),
        name: "primary".to_owned(),
        strategy: Strategy::Failover,
        members: vec![Member::Node(NodeId(1)), Member::Node(NodeId(2))],
    });
    candidate.rules = vec![
        RoutingRule {
            id: RuleId(21),
            enabled: true,
            when: matches(Network::Udp),
            action: Action::Group(GroupId(11)),
        },
        RoutingRule {
            id: RuleId(22),
            enabled: true,
            when: Match::default(),
            action: Action::Direct,
        },
    ];

    let expected = candidate.clone();
    let validated = validate_snapshot(candidate).expect("valid snapshot");
    let stored = validated.to_stored();
    drop(validated);
    let restored_snapshot = stored.restore().expect("restore from independent storage");
    let restored = validate_snapshot(restored_snapshot).expect("restored snapshot");

    assert!(restored.as_snapshot() == &expected);
    assert!(
        restored
            .as_snapshot()
            .rules
            .iter()
            .map(|rule| rule.id)
            .collect::<Vec<_>>()
            == vec![RuleId(21), RuleId(22)]
    );
}

#[test]
fn route_references_and_catch_all_at_the_end_are_valid() {
    let mut candidate = snapshot(1, vec![node(1, "one")]);
    candidate.groups.push(ProxyGroup {
        id: GroupId(7),
        name: "primary".to_owned(),
        strategy: Strategy::RoundRobin,
        members: vec![Member::Node(NodeId(1))],
    });
    candidate.rules = vec![
        RoutingRule {
            id: RuleId(1),
            enabled: true,
            when: matches(Network::Tcp),
            action: Action::Group(GroupId(7)),
        },
        RoutingRule {
            id: RuleId(2),
            enabled: true,
            when: Match::default(),
            action: Action::Reject,
        },
    ];
    assert!(validate_snapshot(candidate).is_ok());
}

#[test]
fn fingerprint_detects_pipe_delimiter_ambiguity() {
    let credential_id = credential_bytes();
    let with_pipe = Fingerprint::compute(&CanonicalNodeKey {
        protocol: Protocol::Vless,
        address: "example.com",
        port: 443,
        credential_id: &credential_id,
        transport: Transport::Grpc,
        security: Security::Tls,
        sni: Some("edge"),
        path_or_service_name: Some("x|svc"),
    })
    .expect("pipe in path is data");
    let without_pipe = Fingerprint::compute(&CanonicalNodeKey {
        protocol: Protocol::Vless,
        address: "example.com",
        port: 443,
        credential_id: &credential_id,
        transport: Transport::Grpc,
        security: Security::Tls,
        sni: Some("edge"),
        path_or_service_name: Some("xsvc"),
    })
    .expect("plain path");

    assert!(with_pipe != without_pipe);
}
