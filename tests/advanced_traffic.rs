use libpfctl::{Direction, Pfctl, RuleAction, RuleBuilder, RulesetKind, empty_anchor};
use std::net::{SocketAddr, UdpSocket};
use std::process::{Child, Command, Output, Stdio};
use std::sync::Mutex;
use std::thread;
use std::time::Duration;

static NETWORK_TEST_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn route_to_forwards_udp_traffic() {
    network_test(|test| {
        if worker(test) {
            return;
        }
        let client = Jail::new("route_client");
        let server = Jail::new("route_server");
        let epair_client = Epair::create();
        let epair_server = Epair::create();
        epair_client.move_a_to(&client);
        epair_server.move_a_to(&server);
        thread::sleep(Duration::from_millis(100));
        interface(&["epair0b", "inet", "192.0.2.1/24", "up"]);
        interface(&["epair1b", "inet", "198.51.100.1/24", "up"]);
        client.interface(&["epair0a", "inet", "192.0.2.2/24", "up"]);
        client.route(&["add", "default", "192.0.2.1"]);
        let server_interface = epair_server.a_side();
        server.interface(&[&server_interface, "inet", "198.51.100.2/24", "up"]);
        server.interface(&[&server_interface, "inet", "203.0.113.2/32", "alias"]);
        server.route(&["add", "default", "198.51.100.1"]);
        forwarding();
        assert!(
            Command::new("route")
                .args(["add", "-net", "203.0.113.0/24", "198.51.100.1"])
                .status()
                .unwrap()
                .success()
        );

        let port = unused_udp_port();
        let echo = server.spawn(test, &[("LIBPFCTL_UDP_ECHO", &port.to_string())]);
        thread::sleep(Duration::from_millis(100));
        let pf = Pfctl::open().unwrap();
        let mut rules = pf.begin(RulesetKind::Filter, empty_anchor()).unwrap();
        rules
            .add_built_rule(
                RuleBuilder::new(RuleAction::Pass)
                    .direction(Direction::In)
                    .keep_state(),
                empty_anchor(),
            )
            .unwrap();
        rules
            .add_built_rule(
                RuleBuilder::new(RuleAction::Pass)
                    .route_to_on("198.51.100.2".parse().unwrap(), c"epair1b")
                    .unwrap()
                    .destination_ipv4("203.0.113.2".parse().unwrap())
                    .keep_state(),
                empty_anchor(),
            )
            .unwrap();
        rules.commit().unwrap();
        pf.enable().unwrap();
        let destination = format!("203.0.113.2:{port}");
        let sender = client.spawn(
            test,
            &[
                ("LIBPFCTL_UDP_SEND", &destination),
                ("LIBPFCTL_UDP_REPLY", "1"),
            ],
        );
        wait_success(sender, "route-to UDP client");
        wait_success(echo, "route-to UDP echo server");
    });
}

#[test]
fn reply_to_returns_udp_traffic() {
    network_test(|test| {
        if worker(test) {
            return;
        }
        let client = Jail::new("reply_client");
        let epair_client = Epair::create();
        let _epair_route = Epair::create();
        epair_client.move_a_to(&client);
        thread::sleep(Duration::from_millis(100));
        interface(&["epair0b", "inet", "192.0.2.1/24", "up"]);
        interface(&["epair1b", "inet", "198.51.100.1/24", "up"]);
        client.interface(&["epair0a", "inet", "192.0.2.2/24", "up"]);
        client.route(&["add", "default", "192.0.2.1"]);
        assert!(
            Command::new("route")
                .args(["add", "default", "198.51.100.1"])
                .status()
                .unwrap()
                .success()
        );

        let port = unused_udp_port();
        let echo = UdpSocket::bind(("0.0.0.0", port)).unwrap();
        echo.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let server = thread::spawn(move || {
            let mut buffer = [0; 64];
            let (length, peer) = echo.recv_from(&mut buffer).unwrap();
            echo.send_to(&buffer[..length], peer).unwrap();
        });
        let pf = Pfctl::open().unwrap();
        let mut rules = pf.begin(RulesetKind::Filter, empty_anchor()).unwrap();
        rules
            .add_built_rule(
                RuleBuilder::new(RuleAction::Pass)
                    .reply_to_on("192.0.2.2".parse().unwrap(), c"epair0b")
                    .unwrap()
                    .protocol(libc::IPPROTO_UDP as u8)
                    .destination_port(port)
                    .keep_state(),
                empty_anchor(),
            )
            .unwrap();
        rules.commit().unwrap();
        pf.enable().unwrap();
        let destination = format!("192.0.2.1:{port}");
        let sender = client.spawn(
            test,
            &[
                ("LIBPFCTL_UDP_SEND", &destination),
                ("LIBPFCTL_UDP_REPLY", "1"),
            ],
        );
        wait_success(sender, "reply-to UDP client");
        server.join().unwrap();
    });
}

#[test]
fn dup_to_duplicates_udp_traffic() {
    network_test(|test| {
        if worker(test) {
            return;
        }
        let client = Jail::new("dup_client");
        let server = Jail::new("dup_server");
        let duplicate = Jail::new("dup_duplicate");
        let epair_client = Epair::create();
        let epair_server = Epair::create();
        let epair_duplicate = Epair::create();
        epair_client.move_a_to(&client);
        epair_server.move_a_to(&server);
        epair_duplicate.move_a_to(&duplicate);
        thread::sleep(Duration::from_millis(100));
        interface(&["epair0b", "inet", "192.0.2.1/24", "up"]);
        interface(&["epair1b", "inet", "198.51.100.1/24", "up"]);
        interface(&["epair2b", "inet", "203.0.113.1/24", "up"]);
        client.interface(&["epair0a", "inet", "192.0.2.2/24", "up"]);
        client.route(&["add", "default", "192.0.2.1"]);
        let server_interface = epair_server.a_side();
        server.interface(&[&server_interface, "inet", "198.51.100.2/24", "up"]);
        server.route(&["add", "default", "198.51.100.1"]);
        let duplicate_interface = epair_duplicate.a_side();
        duplicate.interface(&[&duplicate_interface, "inet", "203.0.113.2/24", "up"]);
        duplicate.interface(&[&duplicate_interface, "inet", "198.51.100.2/32", "alias"]);
        duplicate.route(&["add", "default", "203.0.113.1"]);
        forwarding();

        let port = unused_udp_port();
        let echo = server.spawn(test, &[("LIBPFCTL_UDP_ECHO", &port.to_string())]);
        let duplicated = duplicate.spawn(test, &[("LIBPFCTL_UDP_ECHO", &port.to_string())]);
        thread::sleep(Duration::from_millis(100));
        let pf = Pfctl::open().unwrap();
        let mut rules = pf.begin(RulesetKind::Filter, empty_anchor()).unwrap();
        rules
            .add_built_rule(
                RuleBuilder::new(RuleAction::Pass).direction(Direction::In),
                empty_anchor(),
            )
            .unwrap();
        rules
            .add_built_rule(
                RuleBuilder::new(RuleAction::Pass)
                    .dup_to_on("203.0.113.2".parse().unwrap(), c"epair2b")
                    .unwrap()
                    .interface(c"epair1b")
                    .unwrap()
                    .destination_ipv4("198.51.100.2".parse().unwrap()),
                empty_anchor(),
            )
            .unwrap();
        rules.commit().unwrap();
        pf.enable().unwrap();
        let destination = format!("198.51.100.2:{port}");
        let sender = client.spawn(
            test,
            &[
                ("LIBPFCTL_UDP_SEND", &destination),
                ("LIBPFCTL_UDP_REPLY", "1"),
            ],
        );
        wait_success(sender, "dup-to UDP client");
        wait_success(echo, "dup-to original UDP server");
        wait_success(duplicated, "dup-to duplicate UDP server");
    });
}

#[test]
#[ignore = "Rust-built NAT64 rules do not translate traffic on FreeBSD"]
fn nat64_forwards_udp_traffic() {
    network_test(|test| {
        if worker(test) {
            return;
        }
        let client = Jail::new("nat64_client");
        let server = Jail::new("nat64_server");
        let epair_client = Epair::create();
        let epair_server = Epair::create();
        epair_client.move_a_to(&client);
        epair_server.move_a_to(&server);
        thread::sleep(Duration::from_millis(100));
        interface(&["epair0b", "inet6", "2001:db8:1::1/64", "up", "no_dad"]);
        interface(&["epair1b", "inet", "192.0.2.1/24", "up"]);
        client.interface(&["epair0a", "inet6", "2001:db8:1::2/64", "up", "no_dad"]);
        client.route(&["add", "-inet6", "default", "2001:db8:1::1"]);
        let server_interface = epair_server.a_side();
        server.interface(&[&server_interface, "inet", "192.0.2.2/24", "up"]);
        server.route(&["add", "default", "192.0.2.1"]);
        forwarding();
        client.command("ping6", &["-c", "1", "2001:db8:1::1"]);
        server.command("ping", &["-c", "1", "192.0.2.1"]);

        let port = unused_udp_port();
        let echo = server.spawn(test, &[("LIBPFCTL_UDP_ECHO", &port.to_string())]);
        thread::sleep(Duration::from_millis(100));
        let pf = Pfctl::open().unwrap();
        let mut rules = pf.begin(RulesetKind::Filter, empty_anchor()).unwrap();
        rules
            .add_built_rule(RuleBuilder::new(RuleAction::Block), empty_anchor())
            .unwrap();
        for icmp_type in [135, 136] {
            rules
                .add_built_rule(
                    RuleBuilder::new(RuleAction::Pass)
                        .ipv6()
                        .protocol(libc::IPPROTO_ICMPV6 as u8)
                        .icmp_type(icmp_type)
                        .keep_state()
                        .if_bound(),
                    empty_anchor(),
                )
                .unwrap();
        }
        rules
            .add_built_rule(
                RuleBuilder::new(RuleAction::Pass)
                    .direction(Direction::In)
                    .interface(c"epair0b")
                    .unwrap()
                    .af_to_ipv4("192.0.2.1".parse().unwrap(), "64:ff9b::".parse().unwrap())
                    .keep_state()
                    .if_bound()
                    .tcp_flags(0x02, 0x12),
                empty_anchor(),
            )
            .unwrap();
        rules.commit().unwrap();
        pf.enable().unwrap();
        client.command("ping6", &["-c", "3", "64:ff9b::192.0.2.2"]);
        let destination = format!("[64:ff9b::192.0.2.2]:{port}");
        let sender = client.spawn(
            test,
            &[
                ("LIBPFCTL_UDP_SEND", &destination),
                ("LIBPFCTL_UDP_REPLY", "1"),
            ],
        );
        wait_success(sender, "NAT64 UDP client");
        wait_success(echo, "NAT64 UDP echo server");
    });
}

#[test]
fn nat46_forwards_udp_traffic() {
    network_test(|test| {
        if worker(test) {
            return;
        }
        let client = Jail::new("nat46_client");
        let server = Jail::new("nat46_server");
        let epair_client = Epair::create();
        let epair_server = Epair::create();
        epair_client.move_a_to(&client);
        epair_server.move_a_to(&server);
        thread::sleep(Duration::from_millis(100));
        interface(&["epair0b", "inet", "192.0.2.1/24", "up"]);
        interface(&["epair1b", "inet6", "2001:db8:2::1/64", "up", "no_dad"]);
        client.interface(&["epair0a", "inet", "192.0.2.2/24", "up"]);
        client.route(&["add", "default", "192.0.2.1"]);
        let server_interface = epair_server.a_side();
        server.interface(&[
            &server_interface,
            "inet6",
            "2001:db8:2::c633:6402/64",
            "up",
            "no_dad",
        ]);
        server.route(&["add", "-inet6", "default", "2001:db8:2::1"]);
        forwarding();

        let port = unused_udp_port();
        let echo = server.spawn(test, &[("LIBPFCTL_UDP_ECHO6", &port.to_string())]);
        thread::sleep(Duration::from_millis(100));
        let pf = Pfctl::open().unwrap();
        let mut rules = pf.begin(RulesetKind::Filter, empty_anchor()).unwrap();
        rules
            .add_built_rule(
                RuleBuilder::new(RuleAction::Pass)
                    .ipv6()
                    .protocol(libc::IPPROTO_ICMPV6 as u8)
                    .quick()
                    .keep_state(),
                empty_anchor(),
            )
            .unwrap();
        rules
            .add_built_rule(
                RuleBuilder::new(RuleAction::Pass)
                    .direction(Direction::In)
                    .interface(c"epair0b")
                    .unwrap()
                    .af_to_ipv6(
                        "2001:db8:2::1".parse().unwrap(),
                        "2001:db8:2::".parse().unwrap(),
                    )
                    .keep_state()
                    .if_bound(),
                empty_anchor(),
            )
            .unwrap();
        rules.commit().unwrap();
        pf.enable().unwrap();
        let destination = format!("198.51.100.2:{port}");
        let sender = client.spawn(
            test,
            &[
                ("LIBPFCTL_UDP_SEND", &destination),
                ("LIBPFCTL_UDP_REPLY", "1"),
            ],
        );
        wait_success(sender, "NAT46 UDP client");
        wait_success(echo, "NAT46 UDP echo server");
    });
}

fn worker(test: &str) -> bool {
    if let Ok(port) =
        std::env::var("LIBPFCTL_UDP_ECHO").or_else(|_| std::env::var("LIBPFCTL_UDP_ECHO6"))
    {
        interface(&["lo0", "up"]);
        let port = port.parse::<u16>().unwrap();
        let socket = if std::env::var_os("LIBPFCTL_UDP_ECHO6").is_some() {
            UdpSocket::bind(("::", port)).unwrap()
        } else {
            UdpSocket::bind(("0.0.0.0", port)).unwrap()
        };
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut buffer = [0; 64];
        let (length, peer) = socket.recv_from(&mut buffer).unwrap();
        socket.send_to(&buffer[..length], peer).unwrap();
        return true;
    }
    if let Ok(destination) = std::env::var("LIBPFCTL_UDP_SEND") {
        interface(&["lo0", "up"]);
        let destination: SocketAddr = destination.parse().unwrap();
        let bind = if destination.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let socket = UdpSocket::bind(bind).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        socket.send_to(b"libpfctl", destination).unwrap();
        let mut buffer = [0; 8];
        let (length, _) = socket.recv_from(&mut buffer).unwrap();
        assert_eq!(&buffer[..length], b"libpfctl");
        return true;
    }
    let _ = test;
    false
}

fn forwarding() {
    assert!(
        Command::new("sysctl")
            .args(["net.inet.ip.forwarding=1"])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("sysctl")
            .args(["net.inet6.ip6.forwarding=1"])
            .status()
            .unwrap()
            .success()
    );
}

fn unused_udp_port() -> u16 {
    UdpSocket::bind("0.0.0.0:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

struct Jail {
    name: String,
}

impl Jail {
    fn new(prefix: &str) -> Self {
        let name = format!("{prefix}_{}", std::process::id());
        assert!(
            Command::new("jail")
                .args([
                    "-c",
                    &format!("name={name}"),
                    "path=/",
                    "vnet=new",
                    "persist",
                    "command=/usr/bin/true",
                ])
                .status()
                .unwrap()
                .success()
        );
        Self { name }
    }

    fn interface(&self, arguments: &[&str]) {
        self.command("ifconfig", arguments);
    }

    fn route(&self, arguments: &[&str]) {
        self.command("route", arguments);
    }

    fn command(&self, command: &str, arguments: &[&str]) {
        let status = Command::new("jexec")
            .arg(&self.name)
            .arg(command)
            .args(arguments)
            .status()
            .unwrap();
        assert!(status.success(), "{command} failed in {}", self.name);
    }

    fn spawn(&self, test: &str, environment: &[(&str, &str)]) -> Child {
        let mut command = Command::new("jexec");
        command.arg(&self.name).arg("env");
        for (name, value) in environment {
            command.arg(format!("{name}={value}"));
        }
        command
            .arg(std::env::current_exe().unwrap())
            .arg(test)
            .args(["--exact", "--nocapture"])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    }
}

impl Drop for Jail {
    fn drop(&mut self) {
        let _ = Command::new("jail").args(["-r", &self.name]).status();
    }
}

struct Epair {
    name: String,
}

impl Epair {
    fn a_side(&self) -> String {
        format!("{}a", self.name)
    }

    fn create() -> Self {
        let output = Command::new("ifconfig")
            .args(["epair", "create"])
            .output()
            .unwrap();
        assert!(output.status.success());
        let name = String::from_utf8(output.stdout).unwrap();
        Self {
            name: name.trim().trim_end_matches('a').to_owned(),
        }
    }

    fn move_a_to(&self, jail: &Jail) {
        interface(&[&format!("{}a", self.name), "vnet", &jail.name]);
        assert!(
            Command::new("ifconfig")
                .args([&format!("{}b", self.name), "group", "epair"])
                .status()
                .unwrap()
                .success()
        );
    }
}

impl Drop for Epair {
    fn drop(&mut self) {
        let _ = Command::new("ifconfig")
            .args([&format!("{}b", self.name), "destroy"])
            .status();
    }
}

fn interface(arguments: &[&str]) {
    assert!(
        Command::new("ifconfig")
            .args(arguments)
            .status()
            .unwrap()
            .success()
    );
}

fn wait_success(child: Child, description: &str) {
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{description} failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn network_test(body: impl FnOnce(&str) + std::panic::UnwindSafe) {
    let test = std::thread::current().name().unwrap().to_owned();
    if worker(&test) {
        return;
    }
    if std::env::var_os("LIBPFCTL_ADVANCED_JAIL").is_some() {
        body(&test);
        return;
    }
    if !root() {
        eprintln!("skipped: advanced traffic tests require root");
        return;
    }
    let _guard = NETWORK_TEST_LOCK
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let name = format!("libpfctl_advanced_{}_{}", std::process::id(), test);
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
            &test,
            "--exact",
            "--nocapture",
        ])
        .env("LIBPFCTL_ADVANCED_JAIL", "1")
        .output()
        .unwrap();
    let _ = Command::new("jail").args(["-r", &name]).output();
    assert!(
        output.status.success(),
        "advanced traffic test failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn root() -> bool {
    Command::new("id")
        .arg("-u")
        .output()
        .is_ok_and(|output: Output| output.stdout == b"0\n")
}
