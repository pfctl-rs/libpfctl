use libpfctl::{
    Direction, EthRuleBuilder, PoolType, RuleAction, RuleBuilder, RulesetKind, TableFlags,
    pool_address, pool_address_ipv6,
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
    assert_eq!(built.rule().label[0][0], b'h' as i8);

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
