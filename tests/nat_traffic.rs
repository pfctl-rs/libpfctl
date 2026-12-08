use libpfctl::ffi as sys;
use libpfctl::{
    Direction, Pfctl, PoolType, RuleAction, RuleBuilder, RulesetKind, empty_anchor,
    new_natlook_key, new_table, new_table_address,
};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

#[test]
fn nat_traffic_lookup_and_ethernet_counters() {
    if std::env::var_os("LIBPFCTL_NAT_SERVER").is_some() {
        server();
        return;
    }
    if std::env::var_os("LIBPFCTL_NAT_JAIL").is_none() {
        if !root() {
            eprintln!("skipped: NAT traffic test requires root");
            return;
        }
        run_in_jail();
        return;
    }
    run_router_test();
}

fn run_router_test() {
    let output = Command::new("ifconfig")
        .args(["epair", "create"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let epair = String::from_utf8(output.stdout).unwrap();
    let epair = epair.trim().trim_end_matches(['a', 'b']).to_owned();
    let child_name = format!("nat_server_{}", std::process::id());
    assert!(jail(&child_name, "command=/usr/bin/true").success());
    assert!(interface(&[&format!("{epair}a"), "vnet", &child_name]).success());
    assert!(interface(&[&format!("{epair}b"), "inet", "192.0.2.1/24", "up"]).success());
    let port = TcpListener::bind("0.0.0.0:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let executable = std::env::current_exe().unwrap();
    let mut server = Command::new("jexec")
        .args([&child_name, "env", &format!("LIBPFCTL_NAT_SERVER={port}")])
        .arg(executable)
        .arg("nat_traffic_lookup_and_ethernet_counters")
        .args(["--exact", "--nocapture"])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    thread::sleep(Duration::from_millis(100));
    if let Some(status) = server.try_wait().unwrap() {
        let output = server.wait_with_output().unwrap();
        panic!(
            "server exited early with {status}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let pf = Pfctl::open().unwrap();
    let mut ethernet = pf.begin(RulesetKind::Ethernet, empty_anchor()).unwrap();
    ethernet
        .add_eth_rule(
            &libpfctl::EthRuleBuilder::new(RuleAction::Pass)
                .unwrap()
                .build(),
            empty_anchor(),
        )
        .unwrap();
    ethernet.commit().unwrap();
    drop(pf);
    let pf = Pfctl::open().unwrap();
    let mut table = new_table(c"clients", empty_anchor(), 0).unwrap();
    pf.add_table(&mut table, 0).unwrap();
    let mut table_address = new_table_address();
    table_address.pfra_af = libc::AF_INET as u8;
    table_address.pfra_net = 32;
    table_address.pfra_u._pfra_ip4addr.s_addr = u32::from_ne_bytes([192, 0, 2, 1]);
    let mut addresses = vec![table_address];
    pf.table_set_addresses(&mut table, &mut addresses, 0)
        .unwrap();
    let mut filter = pf.begin(RulesetKind::Filter, empty_anchor()).unwrap();
    filter
        .add_built_rule(
            RuleBuilder::new(RuleAction::Pass)
                .interface(&std::ffi::CString::new(format!("{epair}b")).unwrap())
                .unwrap()
                .source_table(c"clients")
                .unwrap()
                .keep_state()
                .source_tracking(100),
            empty_anchor(),
        )
        .unwrap();
    filter.commit().unwrap();
    let mut nat = pf.begin(RulesetKind::Nat, empty_anchor()).unwrap();
    nat.add_built_rule(
        RuleBuilder::new(RuleAction::Nat)
            .direction(Direction::Out)
            .interface(&std::ffi::CString::new(format!("{epair}b")).unwrap())
            .unwrap()
            .translation(Ipv4Addr::new(198, 51, 100, 1), PoolType::RoundRobin),
        empty_anchor(),
    )
    .unwrap();
    nat.commit().unwrap();
    pf.enable().unwrap();

    let mut client = connect_with_retry(format!("192.0.2.2:{port}").parse().unwrap());
    client.write_all(b"x").unwrap();
    let mut byte = [0];
    client.read_exact(&mut byte).unwrap();
    let local = client.local_addr().unwrap();
    let mut key = new_natlook_key();
    key.af = libc::AF_INET as u8;
    key.direction = sys::PF_IN as u8;
    key.proto = libc::IPPROTO_TCP as u8;
    key.sport = local.port().to_be();
    key.dport = port.to_be();
    set_address(&mut key.saddr, Ipv4Addr::new(198, 51, 100, 1));
    set_address(&mut key.daddr, Ipv4Addr::new(192, 0, 2, 2));
    let translated = pf.natlook(&key).unwrap();
    assert_eq!(address(&translated.saddr), Ipv4Addr::new(192, 0, 2, 1));

    let mut rules = pf.eth_rules(empty_anchor()).unwrap();
    let call = rules.next().unwrap().unwrap();
    assert!(call.evaluations() > 0);
    assert!(call.packets().iter().sum::<u64>() > 0);
    let info = pf.eth_rules_info(empty_anchor()).unwrap();
    assert!(interface(&[&format!("{epair}b"), "down"]).success());
    let cleared = pf.eth_rule(0, info.ticket, empty_anchor(), true).unwrap();
    assert!(cleared.evaluations() > 0);
    assert!(cleared.packets().iter().sum::<u64>() > 0);
    assert!(cleared.bytes().iter().sum::<u64>() > 0);
    let after = pf.eth_rule(0, info.ticket, empty_anchor(), false).unwrap();
    assert_eq!(after.evaluations(), 0);
    assert_eq!(after.packets(), [0, 0]);
    assert_eq!(after.bytes(), [0, 0]);
    drop(client);
    let _ = Command::new("jail").args(["-r", &child_name]).output();
    let _ = server.wait();
}

fn server() {
    assert!(interface(&["lo0", "up"]).success());
    assert!(interface(&["epair0a", "inet", "192.0.2.2/24", "up"]).success());
    assert!(
        Command::new("route")
            .args(["add", "default", "192.0.2.1"])
            .status()
            .unwrap()
            .success()
    );
    let port: u16 = std::env::var("LIBPFCTL_NAT_SERVER")
        .unwrap()
        .parse()
        .unwrap();
    let listener = TcpListener::bind(("192.0.2.2", port)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let (mut stream, _) = (0..100)
        .find_map(|_| match listener.accept() {
            Ok(connection) => Some(Ok(connection)),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20));
                None
            }
            Err(error) => Some(Err(error)),
        })
        .unwrap()
        .unwrap();
    let mut byte = [0];
    stream.read_exact(&mut byte).unwrap();
    stream.write_all(&byte).unwrap();
    thread::sleep(Duration::from_secs(1));
}

#[test]
fn rdr_traffic_and_lookup() {
    if std::env::var_os("LIBPFCTL_RDR_CLIENT").is_some() {
        assert!(interface(&["lo0", "up"]).success());
        assert!(interface(&["epair0a", "inet", "192.0.2.2/24", "up"]).success());
        assert!(
            Command::new("route")
                .args(["add", "default", "192.0.2.1"])
                .status()
                .unwrap()
                .success()
        );
        let port: u16 = std::env::var("LIBPFCTL_RDR_CLIENT")
            .unwrap()
            .parse()
            .unwrap();
        let mut client = connect_with_retry(format!("198.51.100.2:{port}").parse().unwrap());
        client.write_all(b"r").unwrap();
        let mut byte = [0];
        client.read_exact(&mut byte).unwrap();
        return;
    }
    if std::env::var_os("LIBPFCTL_RDR_JAIL").is_none() {
        if root() {
            run_rdr_in_jail();
        } else {
            eprintln!("skipped: RDR traffic test requires root");
        }
        return;
    }

    let output = Command::new("ifconfig")
        .args(["epair", "create"])
        .output()
        .unwrap();
    let epair = String::from_utf8(output.stdout).unwrap();
    let epair = epair.trim().trim_end_matches(['a', 'b']).to_owned();
    let child_name = format!("rdr_client_{}", std::process::id());
    assert!(jail(&child_name, "command=/usr/bin/true").success());
    assert!(interface(&[&format!("{epair}a"), "vnet", &child_name]).success());
    assert!(interface(&[&format!("{epair}b"), "inet", "192.0.2.1/24", "up"]).success());
    let listener = TcpListener::bind("192.0.2.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let executable = std::env::current_exe().unwrap();
    let mut client = Command::new("jexec")
        .args([&child_name, "env", &format!("LIBPFCTL_RDR_CLIENT={port}")])
        .arg(executable)
        .arg("rdr_traffic_and_lookup")
        .args(["--exact", "--nocapture"])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let pf = Pfctl::open().unwrap();
    let interface_name = std::ffi::CString::new(format!("{epair}b")).unwrap();
    let mut rdr = pf.begin(RulesetKind::Rdr, empty_anchor()).unwrap();
    rdr.add_built_rule(
        RuleBuilder::new(RuleAction::Rdr)
            .direction(Direction::In)
            .interface(&interface_name)
            .unwrap()
            .destination_ipv4(Ipv4Addr::new(198, 51, 100, 2))
            .destination_port(port)
            .translation(Ipv4Addr::new(192, 0, 2, 1), PoolType::RoundRobin),
        empty_anchor(),
    )
    .unwrap();
    rdr.commit().unwrap();
    let mut filter = pf.begin(RulesetKind::Filter, empty_anchor()).unwrap();
    filter
        .add_built_rule(
            RuleBuilder::new(RuleAction::Pass)
                .interface(&interface_name)
                .unwrap()
                .keep_state(),
            empty_anchor(),
        )
        .unwrap();
    filter.commit().unwrap();
    pf.enable().unwrap();

    let (mut stream, peer) = (0..100)
        .find_map(|_| match listener.accept() {
            Ok(connection) => Some(Ok(connection)),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20));
                None
            }
            Err(error) => Some(Err(error)),
        })
        .unwrap()
        .unwrap();
    let mut byte = [0];
    stream.read_exact(&mut byte).unwrap();
    stream.write_all(&byte).unwrap();

    let mut key = new_natlook_key();
    key.af = libc::AF_INET as u8;
    key.direction = sys::PF_OUT as u8;
    key.proto = libc::IPPROTO_TCP as u8;
    key.sport = peer.port().to_be();
    key.dport = port.to_be();
    set_address(&mut key.saddr, Ipv4Addr::new(192, 0, 2, 2));
    set_address(&mut key.daddr, Ipv4Addr::new(192, 0, 2, 1));
    let translated = pf.natlook(&key).unwrap();
    assert_eq!(address(&translated.daddr), Ipv4Addr::new(198, 51, 100, 2));

    drop(stream);
    let _ = Command::new("jail").args(["-r", &child_name]).output();
    let _ = client.wait();
}

fn connect_with_retry(address: SocketAddr) -> TcpStream {
    for _ in 0..100 {
        if let Ok(stream) = TcpStream::connect_timeout(&address, Duration::from_millis(50)) {
            return stream;
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!("failed to connect to {address}");
}

fn set_address(target: &mut libpfctl::ffi::pf_addr, address: Ipv4Addr) {
    target.__bindgen_anon_1.v4.s_addr = u32::from_ne_bytes(address.octets());
}

fn address(value: &libpfctl::ffi::pf_addr) -> Ipv4Addr {
    Ipv4Addr::from(unsafe { value.__bindgen_anon_1.v4.s_addr }.to_ne_bytes())
}

fn interface(arguments: &[&str]) -> std::process::ExitStatus {
    Command::new("ifconfig").args(arguments).status().unwrap()
}

fn jail(name: &str, command: &str) -> std::process::ExitStatus {
    let mut jail = Command::new("jail");
    jail.args([
        "-c",
        &format!("name={name}"),
        "path=/",
        "vnet=new",
        "persist",
    ]);
    let mut command = command.split_whitespace();
    jail.arg(command.next().unwrap());
    jail.args(command);
    jail.status().unwrap()
}

fn run_rdr_in_jail() {
    let name = format!("libpfctl_rdr_{}", std::process::id());
    let executable = std::env::current_exe().unwrap();
    let output = Command::new("jail")
        .args([
            "-c",
            &format!("name={name}"),
            "path=/",
            "vnet=new",
            "persist",
            "children.max=8",
            &format!("command={}", executable.display()),
            "rdr_traffic_and_lookup",
            "--exact",
            "--nocapture",
        ])
        .env("LIBPFCTL_RDR_JAIL", "1")
        .output()
        .unwrap();
    let _ = Command::new("jail").args(["-r", &name]).output();
    assert!(
        output.status.success(),
        "RDR test failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn root() -> bool {
    Command::new("id")
        .arg("-u")
        .output()
        .is_ok_and(|output| output.stdout == b"0\n")
}

fn run_in_jail() {
    let name = format!("libpfctl_nat_{}", std::process::id());
    let executable = std::env::current_exe().unwrap();
    let output = Command::new("jail")
        .args([
            "-c",
            &format!("name={name}"),
            "path=/",
            "vnet=new",
            "persist",
            "children.max=8",
            &format!("command={}", executable.display()),
            "nat_traffic_lookup_and_ethernet_counters",
            "--exact",
            "--nocapture",
        ])
        .env("LIBPFCTL_NAT_JAIL", "1")
        .output()
        .unwrap();
    let _ = Command::new("jail").args(["-r", &name]).output();
    assert!(
        output.status.success(),
        "NAT test failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
