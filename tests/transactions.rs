use libpfctl::ffi as sys;
use libpfctl::{
    Direction, Pfctl, PoolType, RuleAction, RuleBuilder, RulesetKind, empty_anchor, new_eth_rule,
    new_pool_address, new_rule,
};
use std::process::Command;

macro_rules! device_test {
    ($name:ident, $body:expr) => {
        #[test]
        fn $name() {
            if std::env::var_os("LIBPFCTL_TRANSACTION_JAIL").is_none() {
                if !root() {
                    eprintln!("skipped: transaction tests require root");
                    return;
                }
                run_in_jail(stringify!($name));
                return;
            }
            let body: fn(&Pfctl) = $body;
            body(&Pfctl::open().unwrap());
        }
    };
}

device_test!(filter_rule_commit_and_iteration, |pf| {
    let mut transaction = pf
        .begin_rules(sys::PF_RULESET_FILTER, empty_anchor())
        .unwrap();
    assert_ne!(transaction.ticket(), 0);
    let mut rule = new_rule();
    rule.action = sys::PF_PASS as u8;
    rule.rtableid = -1;
    rule.ridentifier = 12345;
    transaction.add_rule(&rule, empty_anchor()).unwrap();
    transaction.commit().unwrap();
    let mut rules = pf.rules(empty_anchor(), sys::PF_RULESET_FILTER).unwrap();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules.size_hint(), (1, Some(1)));
    let call = rules.next().unwrap().unwrap();
    assert_eq!(call.rule.action, sys::PF_PASS as u8);
    assert_eq!(call.rule.ridentifier, 12345);
    assert_eq!(call.anchor_call.as_c_str(), empty_anchor());
    assert_eq!(rules.len(), 0);
    assert!(rules.next().is_none());
    assert!(rules.next().is_none());
});

device_test!(filter_rule_rollback, |pf| {
    let mut transaction = pf
        .begin_rules(sys::PF_RULESET_FILTER, empty_anchor())
        .unwrap();
    let mut rule = new_rule();
    rule.action = sys::PF_PASS as u8;
    rule.rtableid = -1;
    transaction.add_rule(&rule, empty_anchor()).unwrap();
    transaction.rollback().unwrap();
    assert_eq!(
        pf.rules(empty_anchor(), sys::PF_RULESET_FILTER)
            .unwrap()
            .len(),
        0
    );
});

device_test!(uncommitted_rule_rolls_back_on_drop, |pf| {
    {
        let mut transaction = pf
            .begin_rules(sys::PF_RULESET_FILTER, empty_anchor())
            .unwrap();
        let mut rule = new_rule();
        rule.action = sys::PF_PASS as u8;
        rule.rtableid = -1;
        transaction.add_rule(&rule, empty_anchor()).unwrap();
    }
    assert_eq!(
        pf.rules(empty_anchor(), sys::PF_RULESET_FILTER)
            .unwrap()
            .len(),
        0
    );
});

device_test!(nat_pool_address_add_and_rollback, |pf| {
    let transaction = pf.begin_rules(sys::PF_RULESET_NAT, empty_anchor()).unwrap();
    let mut address = new_pool_address();
    address.af = libc::AF_INET as u8;
    address.action = sys::PF_CHANGE_ADD_TAIL;
    address.ticket = transaction.pool_ticket();
    address.addr.addr.v.a.addr.__bindgen_anon_1.v4.s_addr = u32::from_ne_bytes([192, 0, 2, 1]);
    address.addr.addr.v.a.mask.__bindgen_anon_1.addr32 = [u32::MAX; 4];
    pf.add_address(&mut address, sys::PF_NAT as i32).unwrap();
    assert!(
        pf.address_count(
            transaction.pool_ticket(),
            0,
            sys::PF_NAT as u8,
            empty_anchor(),
            sys::PF_NAT as i32,
        )
        .is_err()
    );
    transaction.rollback().unwrap();
});

device_test!(ethernet_rule_add_and_get, |pf| {
    let mut transaction = pf
        .begin_rules(sys::PF_RULESET_MAX + 2, empty_anchor())
        .unwrap();
    let mut rule = new_eth_rule();
    rule.action = sys::PF_PASS as u8;
    rule.direction = sys::PF_INOUT as u8;
    transaction.add_eth_rule(&rule, empty_anchor()).unwrap();
    transaction.commit().unwrap();
    let mut rules = pf.eth_rules(empty_anchor()).unwrap();
    assert_eq!(rules.len(), 1);
    let call = rules.next().unwrap().unwrap();
    assert_eq!(call.rule.action, sys::PF_PASS as u8);
    assert!(rules.next().is_none());
});

device_test!(anchor_rule_and_child_iteration, |pf| {
    let mut transaction = pf
        .begin_rules(sys::PF_RULESET_FILTER, c"rust_anchor")
        .unwrap();
    let mut rule = new_rule();
    rule.action = sys::PF_PASS as u8;
    rule.rtableid = -1;
    transaction.add_rule(&rule, empty_anchor()).unwrap();
    transaction.commit().unwrap();
    let mut anchors = pf.root_anchors().unwrap();
    assert_eq!(anchors.len(), 1);
    let anchor = anchors.next().unwrap().unwrap();
    assert_eq!(anchor.name(), c"rust_anchor");
    assert_eq!(anchor.path(), empty_anchor());
    assert!(format!("{anchor:?}").contains("rust_anchor"));
    assert_eq!(anchor.children(pf).unwrap().len(), 0);
    assert_eq!(anchor.rules(pf, sys::PF_RULESET_FILTER).unwrap().len(), 1);
    assert!(anchor.eth_rules(pf).is_err());
});

device_test!(safe_builder_filter_rule, |pf| {
    let mut transaction = pf.begin(RulesetKind::Filter, empty_anchor()).unwrap();
    transaction
        .add_built_rule(
            RuleBuilder::new(RuleAction::Pass)
                .direction(Direction::InOut)
                .identifier(777),
            empty_anchor(),
        )
        .unwrap();
    transaction.commit().unwrap();
    let call = pf
        .rules(empty_anchor(), sys::PF_RULESET_FILTER)
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    assert_eq!(call.action().unwrap(), RuleAction::Pass);
    assert_eq!(call.direction().unwrap(), Direction::InOut);
    assert_eq!(call.evaluations(), 0);
});

device_test!(safe_nat_builder_with_pool, |pf| {
    let mut transaction = pf.begin(RulesetKind::Nat, empty_anchor()).unwrap();
    transaction
        .add_built_rule(
            RuleBuilder::new(RuleAction::Nat)
                .direction(Direction::Out)
                .interface(c"lo0")
                .unwrap()
                .translation("192.0.2.1".parse().unwrap(), PoolType::RoundRobin),
            empty_anchor(),
        )
        .unwrap();
    transaction.commit().unwrap();
    let nat = pf.rules(empty_anchor(), sys::PF_RULESET_NAT).unwrap().len();
    let rdr = pf.rules(empty_anchor(), sys::PF_RULESET_RDR).unwrap().len();
    assert_eq!(nat + rdr, 1);
});

device_test!(safe_rdr_builder_with_pool, |pf| {
    let mut transaction = pf.begin(RulesetKind::Rdr, empty_anchor()).unwrap();
    transaction
        .add_built_rule(
            RuleBuilder::new(RuleAction::Rdr)
                .direction(Direction::In)
                .interface(c"lo0")
                .unwrap()
                .translation("192.0.2.1".parse().unwrap(), PoolType::RoundRobin),
            empty_anchor(),
        )
        .unwrap();
    transaction.commit().unwrap();
});

device_test!(safe_af_to_builder_with_pool, |pf| {
    let mut transaction = pf.begin(RulesetKind::Filter, empty_anchor()).unwrap();
    transaction
        .add_built_rule(
            RuleBuilder::new(RuleAction::Pass)
                .direction(Direction::In)
                .interface(c"lo0")
                .unwrap()
                .af_to_ipv4("192.0.2.1".parse().unwrap(), "64:ff9b::".parse().unwrap())
                .keep_state(),
            empty_anchor(),
        )
        .unwrap();
    transaction.commit().unwrap();
    assert_eq!(
        pf.rules(empty_anchor(), sys::PF_RULESET_FILTER)
            .unwrap()
            .len(),
        1
    );
});

device_test!(safe_route_to_builder_with_pool, |pf| {
    let mut transaction = pf.begin(RulesetKind::Filter, empty_anchor()).unwrap();
    transaction
        .add_built_rule(
            RuleBuilder::new(RuleAction::Pass).route_to("192.0.2.1".parse().unwrap()),
            empty_anchor(),
        )
        .unwrap();
    transaction.commit().unwrap();
    assert_eq!(
        pf.rules(empty_anchor(), sys::PF_RULESET_FILTER)
            .unwrap()
            .len(),
        1
    );
});

device_test!(nested_anchor_queries, |pf| {
    let mut transaction = pf
        .begin_rules(sys::PF_RULESET_FILTER, c"parent/child")
        .unwrap();
    let mut rule = new_rule();
    rule.action = sys::PF_PASS as u8;
    rule.rtableid = -1;
    transaction.add_rule(&rule, empty_anchor()).unwrap();
    transaction.commit().unwrap();
    let parent = pf.root_anchors().unwrap().next().unwrap().unwrap();
    assert_eq!(parent.name(), c"parent");
    let children: Vec<_> = parent.children(pf).unwrap().collect();
    assert_eq!(children.len(), 1);
    let child = children[0].as_ref().unwrap();
    assert_eq!(child.name(), c"child");
    assert_eq!(child.path(), c"parent");
    assert_eq!(child.rules(pf, sys::PF_RULESET_FILTER).unwrap().len(), 1);
});

device_test!(invalid_rule_leaves_empty_ruleset, |pf| {
    {
        let mut transaction = pf.begin(RulesetKind::Nat, empty_anchor()).unwrap();
        let rule = new_rule();
        assert!(transaction.add_rule(&rule, empty_anchor()).is_err());
    }
    assert_eq!(
        pf.rules(empty_anchor(), sys::PF_RULESET_NAT).unwrap().len(),
        0
    );
});

device_test!(multi_ruleset_commit, |pf| {
    let mut transaction = pf
        .begin_many(&[RulesetKind::Filter, RulesetKind::Ethernet])
        .unwrap();
    let mut rule = new_rule();
    rule.action = sys::PF_PASS as u8;
    rule.rtableid = -1;
    transaction
        .add_rule(RulesetKind::Filter, &rule, empty_anchor())
        .unwrap();
    assert!(
        transaction
            .add_rule(RulesetKind::Nat, &rule, empty_anchor())
            .is_err()
    );
    let mut eth_rule = new_eth_rule();
    eth_rule.action = sys::PF_PASS as u8;
    transaction.add_eth_rule(&eth_rule, empty_anchor()).unwrap();
    transaction.commit().unwrap();
    assert_eq!(
        pf.rules(empty_anchor(), sys::PF_RULESET_FILTER)
            .unwrap()
            .len(),
        1
    );
    assert_eq!(pf.eth_rules(empty_anchor()).unwrap().len(), 1);
});

device_test!(drop_preserves_committed_rulesets, |pf| {
    for action in [sys::PF_PASS, sys::PF_DROP] {
        let mut tx = pf
            .begin_many(&[RulesetKind::Filter, RulesetKind::Ethernet])
            .unwrap();
        let mut rule = new_rule();
        rule.action = action as u8;
        rule.rtableid = -1;
        tx.add_rule(RulesetKind::Filter, &rule, empty_anchor())
            .unwrap();
        let mut eth = new_eth_rule();
        eth.action = action as u8;
        tx.add_eth_rule(&eth, empty_anchor()).unwrap();
        if action == sys::PF_PASS {
            tx.commit().unwrap();
        }
    }
    let mut rules = pf.rules(empty_anchor(), sys::PF_RULESET_FILTER).unwrap();
    assert_eq!(rules.len(), 1);
    assert_eq!(
        rules.next().unwrap().unwrap().rule.action,
        sys::PF_PASS as u8
    );
    let mut ethernet = pf.eth_rules(empty_anchor()).unwrap();
    assert_eq!(ethernet.len(), 1);
    assert_eq!(
        ethernet.next().unwrap().unwrap().rule.action,
        sys::PF_PASS as u8
    );
});

device_test!(multi_ruleset_rollback, |pf| {
    let mut transaction = pf
        .begin_many(&[RulesetKind::Filter, RulesetKind::Ethernet])
        .unwrap();
    let mut rule = new_rule();
    rule.action = sys::PF_PASS as u8;
    rule.rtableid = -1;
    transaction
        .add_rule(RulesetKind::Filter, &rule, empty_anchor())
        .unwrap();
    transaction.rollback().unwrap();
    assert_eq!(
        pf.rules(empty_anchor(), sys::PF_RULESET_FILTER)
            .unwrap()
            .len(),
        0
    );
});

device_test!(deeply_nested_anchor_queries, |pf| {
    let mut transaction = pf
        .begin_rules(sys::PF_RULESET_FILTER, c"parent/child/grandchild")
        .unwrap();
    let mut rule = new_rule();
    rule.action = sys::PF_PASS as u8;
    rule.rtableid = -1;
    transaction.add_rule(&rule, empty_anchor()).unwrap();
    transaction.commit().unwrap();
    let parent = pf.root_anchors().unwrap().next().unwrap().unwrap();
    let child = parent.children(pf).unwrap().next().unwrap().unwrap();
    let grandchild = child.children(pf).unwrap().next().unwrap().unwrap();
    assert_eq!(grandchild.name(), c"grandchild");
    assert_eq!(grandchild.path(), c"parent/child");
    assert_eq!(
        grandchild.rules(pf, sys::PF_RULESET_FILTER).unwrap().len(),
        1
    );
});

device_test!(repeated_commit_and_rollback_cleanup, |pf| {
    for _ in 0..20 {
        let mut transaction = pf.begin(RulesetKind::Filter, empty_anchor()).unwrap();
        transaction
            .add_built_rule(RuleBuilder::new(RuleAction::Pass), empty_anchor())
            .unwrap();
        transaction.commit().unwrap();
        assert_eq!(
            pf.rules(empty_anchor(), sys::PF_RULESET_FILTER)
                .unwrap()
                .len(),
            1
        );
    }
    pf.clear_rules(empty_anchor()).unwrap();
    for _ in 0..20 {
        let mut transaction = pf.begin(RulesetKind::Filter, empty_anchor()).unwrap();
        transaction
            .add_built_rule(RuleBuilder::new(RuleAction::Pass), empty_anchor())
            .unwrap();
        transaction.rollback().unwrap();
        assert_eq!(
            pf.rules(empty_anchor(), sys::PF_RULESET_FILTER)
                .unwrap()
                .len(),
            0
        );
    }
});

device_test!(empty_multi_ruleset_transaction_is_rejected, |pf| {
    assert!(pf.begin_many(&[]).is_err());
});

device_test!(concurrent_transaction_isolation, |pf| {
    let second_pf = Pfctl::open().unwrap();
    let mut first = pf.begin(RulesetKind::Filter, empty_anchor()).unwrap();
    let second = second_pf
        .begin(RulesetKind::Filter, empty_anchor())
        .unwrap();
    assert!(
        first
            .add_built_rule(RuleBuilder::new(RuleAction::Pass), empty_anchor())
            .is_err()
    );
    second.commit().unwrap();
    assert_eq!(
        pf.rules(empty_anchor(), sys::PF_RULESET_FILTER)
            .unwrap()
            .len(),
        0
    );
    assert!(first.commit().is_err());
    assert_eq!(
        pf.rules(empty_anchor(), sys::PF_RULESET_FILTER)
            .unwrap()
            .len(),
        0
    );
});

fn root() -> bool {
    Command::new("id")
        .arg("-u")
        .output()
        .is_ok_and(|output| output.stdout == b"0\n")
}

fn run_in_jail(test: &str) {
    let name = format!("libpfctl_tx_{}_{}", std::process::id(), test);
    let executable = std::env::current_exe().unwrap();
    let output = Command::new("jail")
        .args([
            "-c",
            &format!("name={name}"),
            "path=/",
            "vnet=new",
            "persist",
            &format!("command={}", executable.display()),
            test,
            "--exact",
            "--nocapture",
        ])
        .env("LIBPFCTL_TRANSACTION_JAIL", "1")
        .output()
        .unwrap();
    let _ = Command::new("jail").args(["-r", &name]).output();
    assert!(
        output.status.success(),
        "transaction test failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

device_test!(anchored_multi_ruleset_builder_commit, |pf| {
    let mut transaction = pf
        .begin_many_on(
            &[RulesetKind::Nat, RulesetKind::Rdr, RulesetKind::Filter],
            c"multi_anchor",
        )
        .unwrap();
    transaction
        .add_built_rule(
            RulesetKind::Nat,
            RuleBuilder::new(RuleAction::Nat)
                .direction(Direction::Out)
                .interface(c"lo0")
                .unwrap()
                .translation("192.0.2.1".parse().unwrap(), PoolType::RoundRobin),
            empty_anchor(),
        )
        .unwrap();
    transaction
        .add_built_rule(
            RulesetKind::Rdr,
            RuleBuilder::new(RuleAction::Rdr)
                .direction(Direction::In)
                .interface(c"lo0")
                .unwrap()
                .translation("192.0.2.2".parse().unwrap(), PoolType::RoundRobin),
            empty_anchor(),
        )
        .unwrap();
    transaction
        .add_built_rule(
            RulesetKind::Filter,
            RuleBuilder::new(RuleAction::Pass).quick(),
            empty_anchor(),
        )
        .unwrap();
    transaction.commit().unwrap();
    let anchor = pf.root_anchors().unwrap().next().unwrap().unwrap();
    assert_eq!(anchor.name(), c"multi_anchor");
    let nat = anchor.rules(pf, sys::PF_RULESET_NAT).unwrap().len();
    let rdr = anchor.rules(pf, sys::PF_RULESET_RDR).unwrap().len();
    assert_eq!((nat, rdr), (1, 1));
    assert_eq!(anchor.rules(pf, sys::PF_RULESET_FILTER).unwrap().len(), 1);
});

device_test!(multiple_nat_rules_use_independent_pool_tickets, |pf| {
    let mut transaction = pf.begin(RulesetKind::Nat, empty_anchor()).unwrap();
    for address in ["192.0.2.1", "192.0.2.2"] {
        transaction
            .add_built_rule(
                RuleBuilder::new(RuleAction::Nat)
                    .direction(Direction::Out)
                    .interface(c"lo0")
                    .unwrap()
                    .translation(address.parse().unwrap(), PoolType::RoundRobin),
                empty_anchor(),
            )
            .unwrap();
    }
    transaction.commit().unwrap();
    let rules = pf.rules(empty_anchor(), sys::PF_RULESET_NAT).unwrap();
    assert_eq!(rules.len(), 2);
    for (number, expected) in [[192, 0, 2, 1], [192, 0, 2, 2]].into_iter().enumerate() {
        let mut addresses = pf
            .addresses(
                rules.ticket(),
                number as u32,
                sys::PF_NAT as u8,
                empty_anchor(),
                sys::PF_NAT as i32,
            )
            .unwrap();
        assert_eq!(addresses.len(), 1);
        let entry = addresses.next().unwrap().unwrap();
        assert_eq!(
            unsafe { entry.addr.addr.v.a.addr.__bindgen_anon_1.v4.s_addr }.to_ne_bytes(),
            expected
        );
    }
});

device_test!(anchored_nat_builder_commit, |pf| {
    let mut transaction = pf
        .begin_many_on(&[RulesetKind::Nat], c"nat_anchor")
        .unwrap();
    transaction
        .add_built_rule(
            RulesetKind::Nat,
            RuleBuilder::new(RuleAction::Nat)
                .direction(Direction::Out)
                .interface(c"lo0")
                .unwrap()
                .translation("192.0.2.1".parse().unwrap(), PoolType::RoundRobin),
            empty_anchor(),
        )
        .unwrap();
    transaction.commit().unwrap();
    let anchor = pf.root_anchors().unwrap().next().unwrap().unwrap();
    assert_eq!(anchor.name(), c"nat_anchor");
    let nat = anchor.rules(pf, sys::PF_RULESET_NAT).unwrap().len();
    let rdr = anchor.rules(pf, sys::PF_RULESET_RDR).unwrap().len();
    assert_eq!((nat, rdr), (1, 0));
});
