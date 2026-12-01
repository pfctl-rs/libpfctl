use libpfctl::ffi as sys;
use libpfctl::{Pfctl, empty_anchor, new_eth_rule, new_pool_address, new_rule};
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
