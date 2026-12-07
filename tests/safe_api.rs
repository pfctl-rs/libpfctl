use libpfctl::ffi as sys;
use libpfctl::{
    Limit, Pfctl, Syncookies, SyncookiesMode, Timeout, empty_anchor, negate_table_address,
    new_natlook_key, new_state_filter, new_state_kill, new_table, new_table_address,
    table_address_ipv4, table_address_ipv4_network, table_address_ipv6, table_address_ipv6_network,
};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::AsRawFd;
use std::process::Command;

macro_rules! device_test {
    ($name:ident, $body:expr) => {
        #[test]
        fn $name() {
            if std::env::var_os("LIBPFCTL_SAFE_API_JAIL").is_none() {
                if !root() {
                    eprintln!("skipped: safe operation tests require root");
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

device_test!(open_and_device_errors, |_pf| {
    let pf = Pfctl::open_device("/dev/pf").unwrap();
    assert!(pf.as_raw_fd() >= 0);
    assert!(!pf.as_raw_handle().is_null());
    assert!(Pfctl::open_device("/does/not/exist").is_err());
    assert!(Pfctl::open_device("/dev/pf\0invalid").is_err());
});

device_test!(enable_disable_and_status, |pf| {
    pf.enable().unwrap();
    pf.disable().unwrap();
    assert!(!pf.status().unwrap().running());
    pf.enable().unwrap();
    let status = pf.status().unwrap();
    assert!(status.running());
    let _ = status.since();
    assert_eq!(status.states(), 0);
    assert_eq!(status.source_nodes(), 0);
    let _ = status.interface_name();
    let _ = status.as_raw();
});

device_test!(status_counters_and_clear, |pf| {
    let status = pf.status().unwrap();
    let _ = status.counter(0);
    let _ = status.limit_counter(0);
    let _ = status.fragment_counter(0);
    let _ = status.state_counter(0);
    pf.clear_status().unwrap();
});

device_test!(debug_setting, |pf| {
    pf.set_debug(0).unwrap();
    pf.set_debug(1).unwrap();
    pf.set_debug(0).unwrap();
});

device_test!(timeout_round_trip, |pf| {
    let original = pf.timeout(Timeout::TcpFirstPacket).unwrap();
    pf.set_timeout(Timeout::TcpFirstPacket, original + 1)
        .unwrap();
    assert_eq!(pf.timeout(Timeout::TcpFirstPacket).unwrap(), original + 1);
    pf.set_timeout(Timeout::TcpFirstPacket, original).unwrap();
});

device_test!(limit_round_trip, |pf| {
    let index = Limit::States;
    let original = pf.limit(index).unwrap();
    pf.set_limit(index, original + 1).unwrap();
    assert_eq!(pf.limit(index).unwrap(), original + 1);
    pf.set_limit(index, original).unwrap();
});

device_test!(syncookies_round_trip, |pf| {
    let original = pf.syncookies().unwrap();
    let changed = Syncookies {
        mode: SyncookiesMode::Always,
        highwater: 90,
        lowwater: 80,
        halfopen_states: original.halfopen_states,
    };
    pf.set_syncookies(&changed).unwrap();
    let actual = pf.syncookies().unwrap();
    assert_eq!(actual.mode, SyncookiesMode::Always);
    assert_eq!(actual.highwater, 90);
    assert_eq!(actual.lowwater, 80);
    assert_eq!(actual.halfopen_states, original.halfopen_states);
    pf.set_syncookies(&original).unwrap();
});

device_test!(empty_filter_rules, |pf| {
    pf.clear_rules(empty_anchor()).unwrap();
    let info = pf
        .rules_info(empty_anchor(), sys::PF_RULESET_FILTER)
        .unwrap();
    assert_eq!(info.count, 0);
    let rules = pf.rules(empty_anchor(), sys::PF_RULESET_FILTER).unwrap();
    assert_eq!(rules.ticket(), info.ticket);
    assert_eq!(rules.len(), 0);
    assert_eq!(rules.size_hint(), (0, Some(0)));
    assert_eq!(rules.count(), 0);
});

device_test!(empty_ethernet_rules, |pf| {
    pf.clear_eth_rules(empty_anchor()).unwrap();
    assert_eq!(pf.eth_ruleset_count(empty_anchor()).unwrap(), 0);
    assert_eq!(pf.eth_rules_info(empty_anchor()).unwrap().count, 0);
    let rules = pf.eth_rules(empty_anchor()).unwrap();
    let _ticket = rules.ticket();
    assert_eq!(rules.len(), 0);
    assert_eq!(rules.count(), 0);
});

device_test!(empty_anchors, |pf| {
    pf.clear_rules(empty_anchor()).unwrap();
    assert_eq!(pf.ruleset_count(empty_anchor()).unwrap(), 0);
    let anchors = pf.root_anchors().unwrap();
    assert_eq!(anchors.len(), 0);
    assert_eq!(anchors.size_hint(), (0, Some(0)));
    assert_eq!(anchors.count(), 0);
    assert_eq!(pf.anchors(empty_anchor()).unwrap().count(), 0);
});

device_test!(clear_nat, |pf| {
    pf.clear_nat(empty_anchor()).unwrap();
    assert_eq!(
        pf.rules_info(empty_anchor(), sys::PF_RULESET_NAT)
            .unwrap()
            .count,
        0
    );
});

device_test!(empty_states_and_source_nodes, |pf| {
    assert!(pf.states().unwrap().is_empty());
    assert_eq!(pf.states().unwrap().iter().count(), 0);
    let _raw = pf.states().unwrap().as_raw();
    assert!(
        pf.filtered_states(&mut new_state_filter())
            .unwrap()
            .is_empty()
    );
    assert!(pf.source_nodes().unwrap().is_empty());
});

device_test!(empty_state_callbacks, |pf| {
    pf.for_each_state(|_| -> i32 { panic!("unexpected state") })
        .unwrap();
    pf.for_each_filtered_state(&mut new_state_filter(), |_| -> i32 {
        panic!("unexpected state")
    })
    .unwrap();
    pf.for_each_source_node(|_| -> i32 { panic!("unexpected source node") })
        .unwrap();
});

device_test!(clear_and_kill_states, |pf| {
    assert_eq!(pf.clear_states_matching(&new_state_kill()).unwrap(), 0);
    assert_eq!(pf.kill_states(&new_state_kill()).unwrap(), 0);
});

device_test!(creator_ids, |pf| {
    assert!(pf.creator_ids(0).unwrap().is_empty());
    assert!(pf.creator_ids(16).unwrap().is_empty());
});

device_test!(keep_counters, |pf| {
    pf.set_keep_counters(true).unwrap();
    pf.set_keep_counters(false).unwrap();
});

device_test!(status_interface, |pf| {
    pf.set_status_interface(empty_anchor()).unwrap();
    assert_eq!(pf.status().unwrap().interface_name(), empty_anchor());
});

device_test!(create_and_query_table, |pf| {
    let mut table = new_table(c"rust_safe_api", empty_anchor(), 0).unwrap();
    assert_eq!(pf.add_table(&mut table, 0).unwrap(), 1);
    let stats = pf.table_stats(&table).unwrap();
    assert_eq!(stats.len(), 1);
    assert_eq!(pf.delete_table(&mut table, 0).unwrap(), 1);
});

device_test!(table_stats_callback, |pf| {
    let mut table = new_table(c"rust_safe_api", empty_anchor(), 0).unwrap();
    pf.add_table(&mut table, 0).unwrap();
    let mut seen = 0;
    pf.for_each_table_stats(&table, |_| {
        seen += 1;
        0
    })
    .unwrap();
    assert_eq!(seen, 1);
});

device_test!(table_callback_panic_is_propagated, |pf| {
    let mut table = new_table(c"rust_safe_api", empty_anchor(), 0).unwrap();
    pf.add_table(&mut table, 0).unwrap();
    let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = pf.for_each_table_stats(&table, |_| panic!("callback panic"));
    }));
    assert!(panic.is_err());
});

device_test!(table_callback_nonzero_return_is_ignored_by_c, |pf| {
    let mut table = new_table(c"rust_safe_api", empty_anchor(), 0).unwrap();
    pf.add_table(&mut table, 0).unwrap();
    let mut calls = 0;
    pf.for_each_table_stats(&table, |_| {
        calls += 1;
        -1
    })
    .unwrap();
    assert_eq!(calls, 1);
});

device_test!(add_get_and_clear_table_addresses, |pf| {
    let mut table = new_table(c"rust_safe_api", empty_anchor(), 0).unwrap();
    pf.add_table(&mut table, 0).unwrap();
    let mut addresses = vec![ipv4_address()];
    assert_eq!(
        pf.table_add_addresses(&mut table, &mut addresses, 0)
            .unwrap(),
        1
    );
    assert_eq!(pf.table_addresses(&mut table, 1, 0).unwrap().len(), 1);
    assert_eq!(pf.all_table_addresses(&mut table, 0).unwrap().len(), 1);
    assert_eq!(pf.clear_table_addresses(&table, 0).unwrap(), 1);
    assert!(pf.all_table_addresses(&mut table, 0).unwrap().is_empty());
});

device_test!(table_persist_and_counter_flags, |pf| {
    let flags = sys::PFR_TFLAG_PERSIST | sys::PFR_TFLAG_COUNTERS;
    let mut table = new_table(c"rust_safe_api", empty_anchor(), flags).unwrap();
    pf.add_table(&mut table, 0).unwrap();
    let stats = pf.table_stats(&table).unwrap();
    assert_eq!(stats.len(), 1);
    assert_eq!(stats[0].pfrts_t.pfrt_flags & flags, flags);
});

device_test!(ipv6_and_duplicate_table_addresses, |pf| {
    let mut table = new_table(c"rust_safe_api", empty_anchor(), 0).unwrap();
    pf.add_table(&mut table, 0).unwrap();
    let mut address = new_table_address();
    address.pfra_af = libc::AF_INET6 as u8;
    address.pfra_net = 128;
    address.pfra_u._pfra_ip6addr.__u6_addr.__u6_addr8 = "2001:db8::1"
        .parse::<std::net::Ipv6Addr>()
        .unwrap()
        .octets();
    let mut addresses = vec![address];
    assert_eq!(
        pf.table_add_addresses(&mut table, &mut addresses, 0)
            .unwrap(),
        1
    );
    assert_eq!(
        pf.table_add_addresses(&mut table, &mut addresses, 0)
            .unwrap(),
        0
    );
    assert_eq!(pf.all_table_addresses(&mut table, 0).unwrap().len(), 1);
    assert_eq!(
        pf.table_delete_addresses(&mut table, &mut addresses, 0)
            .unwrap(),
        1
    );
});

device_test!(ipv4_network_table, |pf| {
    let mut table = new_table(c"rust_safe_api", empty_anchor(), 0).unwrap();
    pf.add_table(&mut table, 0).unwrap();
    let mut address = ipv4_address();
    address.pfra_u._pfra_ip4addr.s_addr = u32::from_ne_bytes([192, 0, 2, 0]);
    address.pfra_net = 24;
    let mut addresses = vec![address];
    assert_eq!(
        pf.table_add_addresses(&mut table, &mut addresses, 0)
            .unwrap(),
        1
    );
    let loaded = pf.all_table_addresses(&mut table, 0).unwrap();
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].pfra_net, 24);
});

device_test!(typed_table_addresses_and_negation, |pf| {
    assert!(table_address_ipv4_network(Ipv4Addr::LOCALHOST, 33).is_err());
    assert!(table_address_ipv6_network(Ipv6Addr::LOCALHOST, 129).is_err());
    let mut table = new_table(c"rust_safe_api", empty_anchor(), 0).unwrap();
    pf.add_table(&mut table, 0).unwrap();
    let mut addresses = vec![
        table_address_ipv4_network(Ipv4Addr::new(192, 0, 2, 0), 24).unwrap(),
        table_address_ipv6("2001:db8::1".parse().unwrap()),
        negate_table_address(table_address_ipv4(Ipv4Addr::new(192, 0, 2, 42)), true),
    ];
    assert_eq!(
        pf.table_add_addresses(&mut table, &mut addresses, 0)
            .unwrap(),
        3
    );
    let loaded = pf.all_table_addresses(&mut table, 0).unwrap();
    assert_eq!(loaded.len(), 3);
    assert!(loaded.iter().any(|address| address.pfra_not == 1));
});

#[test]
#[ignore = "the installed C libpfctl rejects addresses in a counter-enabled table"]
fn counter_table_accepts_host_addresses() {
    if std::env::var_os("LIBPFCTL_SAFE_API_JAIL").is_none() {
        if root() {
            run_in_jail("counter_table_accepts_host_addresses");
        }
        return;
    }
    let pf = Pfctl::open().unwrap();
    let mut table = new_table(c"rust_safe_api", empty_anchor(), sys::PFR_TFLAG_COUNTERS).unwrap();
    pf.add_table(&mut table, 0).unwrap();
    let mut addresses = vec![table_address_ipv4(Ipv4Addr::new(192, 0, 2, 1))];
    assert_eq!(
        pf.table_add_addresses(&mut table, &mut addresses, 0)
            .unwrap(),
        1
    );
}

device_test!(mixed_family_atomic_table_replacement, |pf| {
    let mut table = new_table(c"rust_safe_api", empty_anchor(), 0).unwrap();
    pf.add_table(&mut table, 0).unwrap();
    let mut ipv6 = new_table_address();
    ipv6.pfra_af = libc::AF_INET6 as u8;
    ipv6.pfra_net = 128;
    ipv6.pfra_u._pfra_ip6addr.__u6_addr.__u6_addr8 = "2001:db8::1"
        .parse::<std::net::Ipv6Addr>()
        .unwrap()
        .octets();
    let mut mixed = vec![ipv4_address(), ipv6];
    let changes = pf.table_set_addresses(&mut table, &mut mixed, 0).unwrap();
    assert_eq!(changes.added, 2);
    let mut ipv4_only = vec![ipv4_address()];
    let changes = pf
        .table_set_addresses(&mut table, &mut ipv4_only, 0)
        .unwrap();
    assert_eq!(changes.deleted, 1);
    assert_eq!(pf.all_table_addresses(&mut table, 0).unwrap().len(), 1);
});

device_test!(table_address_capacity_error, |pf| {
    let mut table = new_table(c"rust_safe_api", empty_anchor(), 0).unwrap();
    pf.add_table(&mut table, 0).unwrap();
    let mut addresses = vec![ipv4_address()];
    pf.table_add_addresses(&mut table, &mut addresses, 0)
        .unwrap();
    assert!(pf.table_addresses(&mut table, 0, 0).is_err());
    assert!(matches!(
        pf.table_addresses(&mut table, usize::MAX, 0),
        Err(libpfctl::Error::Io(error)) if error.kind() == std::io::ErrorKind::InvalidInput
    ));
});

device_test!(replace_and_delete_table_addresses, |pf| {
    let mut table = new_table(c"rust_safe_api", empty_anchor(), 0).unwrap();
    pf.add_table(&mut table, 0).unwrap();
    let mut addresses = vec![ipv4_address()];
    let changes = pf
        .table_set_addresses(&mut table, &mut addresses, 0)
        .unwrap();
    assert_eq!(changes.added, 1);
    assert_eq!(changes.deleted, 0);
    assert_eq!(changes.changed, 0);
    assert_eq!(
        pf.table_delete_addresses(&mut table, &mut addresses, 0)
            .unwrap(),
        1
    );
});

device_test!(clear_table_statistics, |pf| {
    let mut table = new_table(c"rust_safe_api", empty_anchor(), 0).unwrap();
    pf.add_table(&mut table, 0).unwrap();
    assert_eq!(pf.clear_table_stats(&table, 0).unwrap(), 1);
});

device_test!(clear_tables, |pf| {
    let mut table = new_table(c"rust_safe_api", empty_anchor(), 0).unwrap();
    pf.add_table(&mut table, 0).unwrap();
    let mut filter = new_table(c"rust_safe_api", empty_anchor(), 0).unwrap();
    assert_eq!(pf.clear_tables(&mut filter, 0).unwrap(), 1);
});

device_test!(address_pool_query_requires_active_ruleset, |pf| {
    let ticket = pf.begin_addresses().unwrap();
    assert!(pf.address_count(ticket, 0, 0, empty_anchor(), 0).is_err());
});

fn ipv4_address() -> libpfctl::TableAddress {
    let mut address = new_table_address();
    address.pfra_af = libc::AF_INET as u8;
    address.pfra_net = 32;
    address.pfra_u._pfra_ip4addr.s_addr = u32::from_ne_bytes([192, 0, 2, 1]);
    address
}

device_test!(table_address_iteration_grows_buffer, |pf| {
    let mut table = new_table(c"rust_safe_api", empty_anchor(), 0).unwrap();
    pf.add_table(&mut table, 0).unwrap();
    let mut addresses: Vec<_> = (0..130)
        .map(|index| {
            let mut address = ipv4_address();
            address.pfra_u._pfra_ip4addr.s_addr = u32::from_ne_bytes([192, 0, 2, index + 1]);
            address
        })
        .collect();
    assert_eq!(
        pf.table_add_addresses(&mut table, &mut addresses, 0)
            .unwrap(),
        130
    );
    let loaded = pf.all_table_addresses(&mut table, 0).unwrap();
    assert_eq!(loaded.len(), 130);
    assert_eq!(pf.table_addresses(&mut table, 130, 0).unwrap().len(), 130);
    let changes = pf.table_set_addresses(&mut table, &mut [], 0).unwrap();
    assert_eq!(changes.deleted, 130);
});

device_test!(missing_and_duplicate_table_errors, |pf| {
    let mut table = new_table(c"rust_safe_api", empty_anchor(), 0).unwrap();
    assert!(pf.table_stats(&table).unwrap().is_empty());
    assert_eq!(pf.delete_table(&mut table, 0).unwrap(), 0);
    pf.add_table(&mut table, 0).unwrap();
    assert_eq!(pf.add_table(&mut table, 0).unwrap(), 0);
});

device_test!(invalid_rule_queries, |pf| {
    assert!(
        pf.rule(0, 0, empty_anchor(), sys::PF_RULESET_FILTER)
            .is_err()
    );
    assert!(pf.ruleset(c"missing", 0).is_err());
});

device_test!(natlook_rejects_unknown_flow, |pf| {
    let mut key = new_natlook_key();
    key.af = libc::AF_INET as u8;
    key.proto = libc::IPPROTO_TCP as u8;
    key.direction = sys::PF_OUT as u8;
    key.sport = 12345u16.to_be();
    key.dport = 80u16.to_be();
    assert!(pf.natlook(&key).is_err());
});

device_test!(invalid_syncookie_watermarks, |pf| {
    let mut settings = pf.syncookies().unwrap();
    settings.highwater = 80;
    settings.lowwater = 90;
    assert!(pf.set_syncookies(&settings).is_err());
});

device_test!(resource_lifecycle_stress, |_pf| {
    for _ in 0..100 {
        let pf = Pfctl::open().unwrap();
        let status = pf.status().unwrap();
        let _ = status.as_raw();
        let states = pf.states().unwrap();
        assert!(states.is_empty());
    }
});

fn root() -> bool {
    Command::new("id")
        .arg("-u")
        .output()
        .is_ok_and(|output| output.stdout == b"0\n")
}

fn run_in_jail(test: &str) {
    let name = format!("libpfctl_safe_{}_{}", std::process::id(), test);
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
        .env("LIBPFCTL_SAFE_API_JAIL", "1")
        .output()
        .unwrap();
    let _ = Command::new("jail").args(["-r", &name]).output();
    if !output.status.success() {
        panic!(
            "safe API jail test failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
