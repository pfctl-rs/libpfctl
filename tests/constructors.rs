use libpfctl::{
    EthRuleCall, RuleCall, empty_anchor, new_eth_rule, new_natlook_key, new_pool_address, new_rule,
    new_state_filter, new_state_kill, new_table, new_table_address,
};
use std::ffi::CString;

#[test]
fn constructors_zero_initialize_raw_structures() {
    let rule = new_rule();
    assert_eq!(rule.nr, 0);
    assert_eq!(rule.action, 0);
    assert_eq!(rule.evaluations, 0);

    let eth_rule = new_eth_rule();
    assert_eq!(eth_rule.nr, 0);
    assert_eq!(eth_rule.action, 0);

    let filter = new_state_filter();
    assert_eq!(filter.proto, 0);
    let kill = new_state_kill();
    assert_eq!(kill.af, 0);
    let key = new_natlook_key();
    assert_eq!(key.af, 0);
    let address = new_pool_address();
    assert_eq!(address.addr.ifname[0], 0);
    let table_address = new_table_address();
    assert_eq!(table_address.pfra_af, 0);
}

#[test]
fn table_constructor_sets_name_anchor_and_flags() {
    let table = new_table(c"clients", c"nested", 7).unwrap();
    assert_eq!(table.pfrt_flags, 7);
    assert_eq!(
        &table.pfrt_name[..8],
        &[99, 108, 105, 101, 110, 116, 115, 0]
    );
    assert_eq!(&table.pfrt_anchor[..7], &[110, 101, 115, 116, 101, 100, 0]);
    assert_eq!(empty_anchor().to_bytes(), b"");
}

#[test]
fn table_constructor_rejects_overlong_strings() {
    let name = CString::new(vec![b'x'; libpfctl::ffi::PF_TABLE_NAME_SIZE as usize]).unwrap();
    let error = new_table(&name, empty_anchor(), 0).unwrap_err();
    assert!(error.to_string().contains("table name exceeds"));

    let anchor = CString::new(vec![b'x'; libpfctl::ffi::MAXPATHLEN as usize]).unwrap();
    let error = new_table(c"valid", &anchor, 0).unwrap_err();
    assert!(error.to_string().contains("anchor exceeds"));
}

#[test]
fn call_debug_formatting_does_not_require_valid_anchor_text() {
    let mut rule = new_rule();
    rule.nr = 42;
    let debug = format!(
        "{:?}",
        RuleCall {
            rule,
            anchor_call: CString::new("anchor").unwrap(),
        }
    );
    assert!(debug.contains("number: 42"));
    assert!(debug.contains("anchor_call"));

    let debug = format!(
        "{:?}",
        EthRuleCall {
            rule: new_eth_rule(),
            anchor_call: CString::new("ether").unwrap(),
        }
    );
    assert!(debug.contains("EthRuleCall"));
}
