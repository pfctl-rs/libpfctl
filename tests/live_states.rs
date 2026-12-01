use libpfctl::ffi as sys;
use libpfctl::{Pfctl, empty_anchor, new_rule, new_state_filter, new_state_kill};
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
        let mut calls = 0;
        pf.for_each_state(|state| {
            assert_ne!(state.id, 0);
            calls += 1;
            0
        })
        .unwrap();
        assert!(calls >= 2);
    });
});

state_test!(kill_live_states, |pf| {
    with_connection(|| {
        assert!(!pf.states().unwrap().is_empty());
        assert!(pf.kill_states(&new_state_kill()).unwrap() >= 1);
        assert!(pf.states().unwrap().is_empty());
    });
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
    let mut tx = pf
        .begin_rules(sys::PF_RULESET_FILTER, empty_anchor())
        .unwrap();
    let mut rule = new_rule();
    rule.action = sys::PF_PASS as u8;
    rule.af = libc::AF_INET as u8;
    rule.keep_state = sys::PF_STATE_NORMAL as u8;
    rule.max_src_states = 100;
    rule.rule_flag = sys::PFRULE_RULESRCTRACK;
    rule.rtableid = -1;
    tx.add_rule(&rule, empty_anchor()).unwrap();
    tx.commit().unwrap();
    pf.enable().unwrap();
}

fn with_connection(check: impl FnOnce()) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut byte = [0];
        stream.read_exact(&mut byte).unwrap();
        stream.write_all(&byte).unwrap();
    });
    let mut client = TcpStream::connect(address).unwrap();
    client.write_all(b"x").unwrap();
    let mut byte = [0];
    client.read_exact(&mut byte).unwrap();
    check();
    drop(client);
    server.join().unwrap();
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
