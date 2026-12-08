use libpfctl::{
    Direction, EthRuleBuilder, PoolType, RuleAction, RuleBuilder, RulesetKind, ScrubFlags,
    StateMode, TableFlags, Timeout, pool_address, pool_address_ipv6,
};
use std::ffi::CString;
use std::net::Ipv4Addr;

#[test]
fn typed_values_round_trip_and_reject_invalid_values() {
    for action in [
        RuleAction::Pass,
        RuleAction::Block,
        RuleAction::Nat,
        RuleAction::Rdr,
    ] {
        assert_eq!(RuleAction::try_from(action as u8).unwrap(), action);
    }
    assert!(RuleAction::try_from(u8::MAX).is_err());
    for direction in [Direction::InOut, Direction::In, Direction::Out] {
        assert_eq!(Direction::try_from(direction as u8).unwrap(), direction);
    }
    assert!(Direction::try_from(u8::MAX).is_err());
    assert_eq!(
        RulesetKind::try_from(RulesetKind::Ethernet as u32).unwrap(),
        RulesetKind::Ethernet
    );
    assert!(RulesetKind::try_from(u32::MAX).is_err());
    assert_eq!(
        PoolType::try_from(PoolType::Random as u8).unwrap(),
        PoolType::Random
    );
    assert!(PoolType::try_from(u8::MAX).is_err());
}

#[test]
fn filter_builder_sets_safe_defaults_and_fields() {
    let built = RuleBuilder::new(RuleAction::Pass)
        .direction(Direction::In)
        .interface(c"lo0")
        .unwrap()
        .ipv4()
        .protocol(libc::IPPROTO_TCP as u8)
        .keep_state()
        .source_tracking(25)
        .identifier(99)
        .build()
        .unwrap();
    let rule = built.rule();
    assert_eq!(rule.rtableid, -1);
    assert_eq!(rule.direction, Direction::In as u8);
    assert_eq!(rule.proto, libc::IPPROTO_TCP as u8);
    assert_eq!(rule.ridentifier, 99);
    assert_eq!(rule.max_src_states, 25);
    assert!(built.pool_address().is_none());
}

#[test]
fn builder_rejects_invalid_interface_and_incomplete_nat() {
    let long = CString::new(vec![b'x'; libpfctl::ffi::IFNAMSIZ as usize]).unwrap();
    assert!(RuleBuilder::new(RuleAction::Pass).interface(&long).is_err());
    assert!(RuleBuilder::new(RuleAction::Nat).build().is_err());
    assert!(EthRuleBuilder::new(RuleAction::Nat).is_err());
}

#[test]
fn nat_builder_creates_translation_pool() {
    let built = RuleBuilder::new(RuleAction::Nat)
        .direction(Direction::Out)
        .translation(Ipv4Addr::new(192, 0, 2, 1), PoolType::RoundRobin)
        .build()
        .unwrap();
    assert!(built.pool_address().is_some());
    assert_eq!(built.rule().nat.opts, PoolType::RoundRobin as u8);
    assert_eq!(
        unsafe {
            built
                .pool_address()
                .unwrap()
                .addr
                .addr
                .v
                .a
                .mask
                .__bindgen_anon_1
                .addr32
        },
        [u32::MAX, 0, 0, 0]
    );
}

#[test]
fn advanced_rule_fields_and_ipv6_pool() {
    let built = RuleBuilder::new(RuleAction::Pass)
        .source_ipv4(Ipv4Addr::new(192, 0, 2, 1))
        .destination_ipv4(Ipv4Addr::new(192, 0, 2, 2))
        .source_port(12345)
        .destination_port(443)
        .label(c"https")
        .unwrap()
        .build()
        .unwrap();
    assert_eq!(built.rule().src.port_op, libpfctl::ffi::PF_OP_EQ as u8);
    assert_eq!(built.rule().dst.port[0], 443u16.to_be());
    assert_eq!(built.rule().label[0][0], b'h' as _);

    let built = RuleBuilder::new(RuleAction::Nat)
        .translation_ipv6("2001:db8::1".parse().unwrap(), PoolType::RoundRobin)
        .build()
        .unwrap();
    assert_eq!(built.rule().af, libc::AF_INET6 as u8);
    assert_eq!(built.pool_address().unwrap().af, libc::AF_INET6 as u8);
    assert_eq!(
        pool_address_ipv6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()).af,
        libc::AF_INET6 as u8
    );
}

#[test]
fn nat64_and_nat46_family_selection() {
    let nat64 = RuleBuilder::new(RuleAction::Nat)
        .nat64(Ipv4Addr::new(192, 0, 2, 1), PoolType::RoundRobin)
        .build()
        .unwrap();
    assert_eq!(nat64.rule().af, libc::AF_INET6 as u8);
    assert_eq!(nat64.rule().naf, libc::AF_INET as u8);
    let nat46 = RuleBuilder::new(RuleAction::Nat)
        .nat46("2001:db8::1".parse().unwrap(), PoolType::RoundRobin)
        .build()
        .unwrap();
    assert_eq!(nat46.rule().af, libc::AF_INET as u8);
    assert_eq!(nat46.rule().naf, libc::AF_INET6 as u8);

    let af_to = RuleBuilder::new(RuleAction::Pass)
        .af_to_ipv4(Ipv4Addr::new(192, 0, 2, 1), "64:ff9b::".parse().unwrap())
        .build()
        .unwrap();
    assert_eq!(
        af_to.rule().rule_flag & libpfctl::ffi::PFRULE_AFTO,
        libpfctl::ffi::PFRULE_AFTO
    );
    assert_eq!(af_to.rule().nat.opts, PoolType::None as u8);
    assert_eq!(af_to.rule().nat.tblidx, 0);
    assert_eq!(unsafe { af_to.rule().__bindgen_anon_1.rdr.tblidx }, 0);
    assert_eq!(
        af_to.redirect_pool_address().unwrap().af,
        libc::AF_INET6 as u8
    );
    assert_eq!(
        unsafe {
            af_to
                .rule()
                .dst
                .addr
                .v
                .a
                .addr
                .__bindgen_anon_1
                .v6
                .__u6_addr
                .__u6_addr8
        },
        "64:ff9b::".parse::<std::net::Ipv6Addr>().unwrap().octets()
    );
    assert_eq!(
        unsafe { af_to.rule().dst.addr.v.a.mask.__bindgen_anon_1.addr32 },
        [u32::MAX.to_be(), u32::MAX.to_be(), u32::MAX.to_be(), 0]
    );
    assert_eq!(
        unsafe {
            af_to
                .redirect_pool_address()
                .unwrap()
                .addr
                .addr
                .v
                .a
                .mask
                .__bindgen_anon_1
                .addr32[3]
        },
        0
    );
}

#[test]
fn routing_and_advanced_rule_options() {
    for (built, route) in [
        (
            RuleBuilder::new(RuleAction::Pass).route_to(Ipv4Addr::new(192, 0, 2, 1)),
            libpfctl::ffi::PF_ROUTETO,
        ),
        (
            RuleBuilder::new(RuleAction::Pass).reply_to(Ipv4Addr::new(192, 0, 2, 1)),
            libpfctl::ffi::PF_REPLYTO,
        ),
        (
            RuleBuilder::new(RuleAction::Pass).dup_to(Ipv4Addr::new(192, 0, 2, 1)),
            libpfctl::ffi::PF_DUPTO,
        ),
    ] {
        let built = built.build().unwrap();
        assert_eq!(built.rule().rt, route as u8);
        assert!(built.route_pool_address().is_some());
    }

    let route = RuleBuilder::new(RuleAction::Pass)
        .route_to_on(Ipv4Addr::new(192, 0, 2, 1), c"em0")
        .unwrap()
        .build()
        .unwrap();
    assert_eq!(
        &route.route_pool_address().unwrap().addr.ifname[..4],
        &[b'e' as _, b'm' as _, b'0' as _, 0]
    );

    let built = RuleBuilder::new(RuleAction::Pass)
        .scrub(ScrubFlags::RANDOM_ID | ScrubFlags::NO_DF)
        .modulate()
        .os_fingerprint(42)
        .tag(c"tagged")
        .unwrap()
        .max_states(500)
        .timeout(Timeout::TcpEstablished, 3600)
        .unwrap()
        .build()
        .unwrap();
    assert_eq!(built.rule().max_states, 500);
    assert_eq!(built.rule().os_fingerprint, 42);
    assert_eq!(
        built.rule().keep_state,
        libpfctl::ffi::PF_STATE_MODULATE as u8
    );
    assert!(
        RuleBuilder::new(RuleAction::Pass)
            .state_mode(StateMode::None)
            .build()
            .is_ok()
    );
    let syncookies = RuleBuilder::new(RuleAction::Pass)
        .syncookies()
        .build()
        .unwrap();
    assert_eq!(
        syncookies.rule().keep_state,
        libpfctl::ffi::PF_STATE_SYNPROXY as u8
    );
}

#[test]
fn ethernet_builder_and_table_flags() {
    let rule = EthRuleBuilder::new(RuleAction::Pass)
        .unwrap()
        .direction(Direction::Out)
        .interface(c"lo0")
        .unwrap()
        .protocol(0x0800)
        .build();
    assert_eq!(rule.proto, 0x0800);
    let flags = TableFlags::PERSIST | TableFlags::COUNTERS;
    assert_ne!(flags.bits(), 0);
    let address = pool_address(Ipv4Addr::LOCALHOST);
    assert_eq!(address.af, libc::AF_INET as u8);
}

#[test]
fn tables_preserve_ipv6_and_network_setters_validate_prefixes() {
    let built = RuleBuilder::new(RuleAction::Pass)
        .ipv6()
        .source_table(c"source")
        .unwrap()
        .destination_table(c"destination")
        .unwrap()
        .build()
        .unwrap();
    assert_eq!(built.rule().af, libc::AF_INET6 as u8);

    let built = RuleBuilder::new(RuleAction::Pass)
        .source_ipv4_network(Ipv4Addr::new(192, 0, 2, 0), 24)
        .unwrap()
        .source_negated()
        .destination_ipv6_network("2001:db8::".parse().unwrap(), 64)
        .unwrap()
        .destination_negated()
        .build()
        .unwrap();
    assert_eq!(built.rule().src.neg, 1);
    assert_eq!(built.rule().dst.neg, 1);
    assert_eq!(
        unsafe { built.rule().src.addr.v.a.mask.__bindgen_anon_1.addr32[0] },
        0xffffff00u32.to_be()
    );
    assert_eq!(
        unsafe { built.rule().dst.addr.v.a.mask.__bindgen_anon_1.addr32[2] },
        0
    );
    assert!(
        RuleBuilder::new(RuleAction::Pass)
            .source_ipv4_network(Ipv4Addr::LOCALHOST, 33)
            .is_err()
    );
    assert!(
        RuleBuilder::new(RuleAction::Pass)
            .destination_ipv6_network(Ipv4Addr::LOCALHOST.to_ipv6_mapped(), 129)
            .is_err()
    );
}

#[test]
fn remaining_filter_and_port_options() {
    let built = RuleBuilder::new(RuleAction::Pass)
        .quick()
        .natpass()
        .tagged(c"container")
        .unwrap()
        .tcp_flags(0x02_u8, (0x02 | 0x10) as u8)
        .icmp_type(135)
        .if_bound()
        .source_dynamic_interface(c"self")
        .unwrap()
        .destination_dynamic_interface(c"em0")
        .unwrap()
        .source_port_range(1024, 65535)
        .destination_port_range(8000, 8999)
        .build()
        .unwrap();
    let rule = built.rule();
    assert_eq!(rule.quick, 1);
    assert_eq!(rule.natpass, 1);
    assert_eq!(rule.match_tagname[0], b'c' as _);
    assert_eq!(rule.flags, 0x02_u8);
    assert_eq!(rule.flagset, (0x02 | 0x10) as u8);
    assert_eq!(rule.type_, 136);
    assert_eq!(
        rule.rule_flag & libpfctl::ffi::PFRULE_IFBOUND,
        libpfctl::ffi::PFRULE_IFBOUND
    );
    assert_eq!(rule.src.addr.type_, libpfctl::ffi::PF_ADDR_DYNIFTL as u8);
    assert_eq!(rule.dst.addr.type_, libpfctl::ffi::PF_ADDR_DYNIFTL as u8);
    assert_eq!(rule.src.port_op, libpfctl::ffi::PF_OP_RRG as u8);
    assert_eq!(rule.dst.port, [8000u16.to_be(), 8999u16.to_be()]);
}

#[test]
fn dynamic_translation_pool_and_proxy_ports() {
    let built = RuleBuilder::new(RuleAction::Rdr)
        .ipv6()
        .translation_dynamic_interface(c"em0", PoolType::RoundRobin)
        .unwrap()
        .rpool_proxy_port(1024, 2048)
        .build()
        .unwrap();
    let pool = built.pool_address().unwrap();
    assert_eq!(pool.af, libc::AF_INET6 as u8);
    assert_eq!(pool.addr.addr.type_, libpfctl::ffi::PF_ADDR_DYNIFTL as u8);
    assert_eq!(unsafe { pool.addr.addr.v.ifname[0] }, b'e' as _);
    assert_eq!(
        unsafe { built.rule().__bindgen_anon_1.rpool.proxy_port },
        [1024, 2048]
    );
}
