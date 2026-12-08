use libpfctl::ffi as sys;
use libpfctl::{
    Pfctl, RuleAction, RuleBuilder, RulesetKind, empty_anchor, new_state_filter, new_state_kill,
};
use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::Command;
use std::thread;

macro_rules! state_test {
    ($name:ident, $body:expr) => {
        #[test]
        fn $name() {
            if std::env::var_os("LIBPFCTL_STATE_JAIL").is_none() {
                if !root() {
                    eprintln!("skipped: state tests require root");
                    return;
                }
                run_in_jail(stringify!($name));
                return;
            }
            let body: fn(&Pfctl) = $body;
            let pf = Pfctl::open().unwrap();
            install_stateful_rule(&pf);
            body(&pf);
        }
    };
}

state_test!(live_state_iteration_and_filtering, |pf| {
    with_connection(|| {
        let states = pf.states().unwrap();
        assert!(!states.is_empty());
        assert!(states.iter().count() >= 2);
        let mut filter = new_state_filter();
        filter.proto = libc::IPPROTO_TCP as u16;
        let filtered = pf.filtered_states(&mut filter).unwrap();
        assert!(!filtered.is_empty());
        filter.af = libc::AF_INET6 as u8;
        assert!(pf.filtered_states(&mut filter).unwrap().is_empty());
        filter.af = libc::AF_INET as u8;
        filter.ifname[..8].copy_from_slice(&[
            b'm' as i8, b'i' as i8, b's' as i8, b's' as i8, b'i' as i8, b'n' as i8, b'g' as i8, 0,
        ]);
        assert!(pf.filtered_states(&mut filter).unwrap().is_empty());
        let mut calls = 0;
        pf.for_each_state(|state| {
            assert_ne!(state.id, 0);
            calls += 1;
            0
        })
        .unwrap();
        assert!(calls >= 2);
        let info = pf
            .rules_info(empty_anchor(), sys::PF_RULESET_FILTER)
            .unwrap();
        let call = pf
            .rule(0, info.ticket, empty_anchor(), sys::PF_RULESET_FILTER)
            .unwrap();
        assert!(call.evaluations() > 0);
        assert!(call.packets().iter().sum::<u64>() > 0);
        assert!(call.bytes().iter().sum::<u64>() > 0);
        pf.clear_rule_counters(0, info.ticket, empty_anchor(), sys::PF_RULESET_FILTER)
            .unwrap();
        let cleared = pf
            .rule(0, info.ticket, empty_anchor(), sys::PF_RULESET_FILTER)
            .unwrap();
        assert_eq!(cleared.evaluations(), 0);
        assert_eq!(cleared.packets(), [0, 0]);
        assert_eq!(cleared.bytes(), [0, 0]);
    });
});

state_test!(kill_live_states, |pf| {
    with_connection(|| {
        assert!(!pf.states().unwrap().is_empty());
        assert!(pf.kill_states(&new_state_kill()).unwrap() >= 1);
        assert!(pf.states().unwrap().is_empty());
    });
});

state_test!(selective_state_kill_preserves_other_states, |pf| {
    with_connection_pair(|port, other_port| {
        let states = pf.states().unwrap();
        let ids_for_port = |port: u16| {
            states
                .iter()
                .filter(|state| state.key[0].port.contains(&port.to_be()))
                .map(|state| state.id)
                .collect::<BTreeSet<_>>()
        };
        let killed = ids_for_port(port);
        let survivors = ids_for_port(other_port);
        assert_eq!(killed.len(), 2);
        assert_eq!(survivors.len(), 2);
        assert!(killed.is_disjoint(&survivors));
        let mut filter = new_state_kill();
        filter.af = libc::AF_INET as u8;
        filter.dst.port[0] = port.to_be();
        filter.dst.port[1] = port.to_be();
        filter.dst.port_op = sys::PF_OP_EQ as u8;
        assert!(pf.kill_states(&filter).unwrap() >= 1);
        assert_eq!(
            pf.states()
                .unwrap()
                .iter()
                .map(|state| state.id)
                .collect::<BTreeSet<_>>(),
            survivors
        );
    });
});

state_test!(tracked_source_is_visible, |pf| {
    with_connection(|| {
        let nodes = pf.source_nodes().unwrap();
        assert_eq!(nodes.len(), 1);
        let node = &nodes[0];
        assert_eq!(node.af, libc::AF_INET as u8);
        assert_eq!(
            unsafe { node.addr.__bindgen_anon_1.v4.s_addr }.to_ne_bytes(),
            [127, 0, 0, 1]
        );
        assert!(node.states > 0);
        let mut visited = Vec::new();
        pf.for_each_source_node(|node| {
            visited.push((
                node.af,
                unsafe { node.addr.__bindgen_anon_1.v4.s_addr }.to_ne_bytes(),
            ));
            0
        })
        .unwrap();
        assert_eq!(visited, [(libc::AF_INET as u8, [127, 0, 0, 1])]);
    });
});

state_test!(quick_udp_port_range, |pf| {
    use std::net::UdpSocket;
    let mut tx = pf.begin(RulesetKind::Filter, empty_anchor()).unwrap();
    for rule in [
        RuleBuilder::new(RuleAction::Pass)
            .quick()
            .ipv4()
            .protocol(libc::IPPROTO_UDP as u8)
            .destination_port_range(18001, 18002),
        RuleBuilder::new(RuleAction::Block)
            .ipv4()
            .protocol(libc::IPPROTO_UDP as u8),
    ] {
        tx.add_built_rule(rule, empty_anchor()).unwrap();
    }
    tx.commit().unwrap();
    let ticket = pf
        .rules_info(empty_anchor(), sys::PF_RULESET_FILTER)
        .unwrap()
        .ticket;
    let blocked = || {
        pf.rule(1, ticket, empty_anchor(), sys::PF_RULESET_FILTER)
            .unwrap()
            .packets()
            .iter()
            .sum::<u64>()
    };
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    for port in 18000..=18003 {
        let receiver = UdpSocket::bind(("127.0.0.1", port)).unwrap();
        receiver
            .set_read_timeout(Some(std::time::Duration::from_millis(500)))
            .unwrap();
        let before = blocked();
        let sent = sender.send_to(b"x", receiver.local_addr().unwrap());
        let mut buf = [0; 1];
        if (18001..=18002).contains(&port) {
            assert_eq!(sent.unwrap(), 1);
            assert_eq!(receiver.recv(&mut buf).unwrap(), 1);
            assert_eq!(&buf, b"x");
            assert_eq!(blocked(), before);
        } else {
            if let Err(error) = sent {
                assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
            }
            assert!(matches!(
                receiver.recv(&mut buf).unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ));
            assert!(blocked() > before);
        }
    }
});

state_test!(udp_state_filtering, |pf| {
    let server = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let client = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .send_to(b"udp", server.local_addr().unwrap())
        .unwrap();
    let mut buffer = [0; 3];
    server.recv_from(&mut buffer).unwrap();
    let mut filter = new_state_filter();
    filter.proto = libc::IPPROTO_UDP as u16;
    assert!(!pf.filtered_states(&mut filter).unwrap().is_empty());
});

state_test!(state_callback_panic_is_propagated, |pf| {
    with_connection(|| {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = pf.for_each_state(|_| panic!("state callback"));
        }));
        assert!(result.is_err());
    });
});

fn install_stateful_rule(pf: &Pfctl) {
    assert!(
        Command::new("ifconfig")
            .args(["lo0", "inet", "127.0.0.1/8", "up"])
            .status()
            .unwrap()
            .success()
    );
    let mut tx = pf.begin(RulesetKind::Filter, empty_anchor()).unwrap();
    tx.add_built_rule(
        RuleBuilder::new(RuleAction::Pass)
            .ipv4()
            .keep_state()
            .source_tracking(100),
        empty_anchor(),
    )
    .unwrap();
    tx.commit().unwrap();
    pf.enable().unwrap();
}

fn with_connection(check: impl FnOnce()) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let (finished_tx, finished_rx) = std::sync::mpsc::channel();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut byte = [0];
        stream.read_exact(&mut byte).unwrap();
        stream.write_all(&byte).unwrap();
        finished_rx.recv().unwrap();
        drop(stream);
    });
    let mut client = TcpStream::connect(address).unwrap();
    client.write_all(b"x").unwrap();
    let mut byte = [0];
    client.read_exact(&mut byte).unwrap();
    check();
    drop(client);
    finished_tx.send(()).unwrap();
    server.join().unwrap();
}

fn with_connection_pair(check: impl FnOnce(u16, u16)) {
    let listener1 = TcpListener::bind("127.0.0.1:0").unwrap();
    let listener2 = TcpListener::bind("127.0.0.1:0").unwrap();
    let address1 = listener1.local_addr().unwrap();
    let address2 = listener2.local_addr().unwrap();
    let server1 = thread::spawn(move || {
        let (stream, _) = listener1.accept().unwrap();
        stream
    });
    let server2 = thread::spawn(move || {
        let (stream, _) = listener2.accept().unwrap();
        stream
    });
    let client1 = TcpStream::connect(address1).unwrap();
    let client2 = TcpStream::connect(address2).unwrap();
    check(address1.port(), address2.port());
    drop((client1, client2));
    drop((server1.join().unwrap(), server2.join().unwrap()));
}

fn root() -> bool {
    Command::new("id")
        .arg("-u")
        .output()
        .is_ok_and(|output| output.stdout == b"0\n")
}

fn run_in_jail(test: &str) {
    let name = format!("libpfctl_state_{}_{}", std::process::id(), test);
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
        .env("LIBPFCTL_STATE_JAIL", "1")
        .output()
        .unwrap();
    let _ = Command::new("jail").args(["-r", &name]).output();
    assert!(
        output.status.success(),
        "state test failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
