use crate::{
    Direction, EthRule, PoolAddress, PoolType, Result, Rule, RuleAction, ScrubFlags, StateMode,
    Timeout, new_eth_rule, new_pool_address, new_rule,
};
use libpfctl_sys as sys;
use std::ffi::{CStr, c_char};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Clone, Copy)]
enum PoolRoute {
    Route,
    Reply,
    Duplicate,
}

impl PoolRoute {
    fn kind(self) -> u8 {
        match self {
            Self::Route => sys::PF_ROUTETO as u8,
            Self::Reply => sys::PF_REPLYTO as u8,
            Self::Duplicate => sys::PF_DUPTO as u8,
        }
    }

    fn direction(self) -> u8 {
        match self {
            Self::Reply => Direction::In as u8,
            _ => Direction::Out as u8,
        }
    }
}

#[derive(Clone)]
pub struct RuleBuilder {
    rule: Rule,
    pool: Option<PoolAddress>,
    route_pool: Option<PoolAddress>,
    redirect_pool: Option<PoolAddress>,
}

pub struct BuiltRule {
    pub(crate) rule: Rule,
    pub(crate) pool: Option<PoolAddress>,
    pub(crate) route_pool: Option<PoolAddress>,
    pub(crate) redirect_pool: Option<PoolAddress>,
}

impl BuiltRule {
    pub fn rule(&self) -> &Rule {
        &self.rule
    }

    pub fn pool_address(&self) -> Option<&PoolAddress> {
        self.pool.as_ref()
    }

    pub fn route_pool_address(&self) -> Option<&PoolAddress> {
        self.route_pool.as_ref()
    }

    pub fn redirect_pool_address(&self) -> Option<&PoolAddress> {
        self.redirect_pool.as_ref()
    }
}

impl RuleBuilder {
    pub fn new(action: RuleAction) -> Self {
        let mut rule = new_rule();
        rule.action = action as u8;
        rule.rtableid = -1;
        Self {
            rule,
            pool: None,
            route_pool: None,
            redirect_pool: None,
        }
    }

    pub fn direction(mut self, direction: Direction) -> Self {
        self.rule.direction = direction as u8;
        self
    }

    pub fn quick(mut self) -> Self {
        self.rule.quick = 1;
        self
    }

    pub fn natpass(mut self) -> Self {
        self.rule.natpass = 1;
        self
    }

    pub fn interface(mut self, interface: &CStr) -> Result<Self> {
        write_array(&mut self.rule.ifname, interface, "interface")?;
        Ok(self)
    }

    pub fn ipv4(mut self) -> Self {
        self.rule.af = libc::AF_INET as u8;
        self
    }

    pub fn ipv6(mut self) -> Self {
        self.rule.af = libc::AF_INET6 as u8;
        self
    }

    pub fn source_ipv4(self, address: Ipv4Addr) -> Self {
        self.source_ipv4_network(address, 32).unwrap()
    }

    pub fn source_ipv4_network(mut self, address: Ipv4Addr, prefix: u8) -> Result<Self> {
        set_rule_ipv4(&mut self.rule.src, address, prefix)?;
        self.rule.af = libc::AF_INET as u8;
        Ok(self)
    }

    pub fn destination_ipv4(self, address: Ipv4Addr) -> Self {
        self.destination_ipv4_network(address, 32).unwrap()
    }

    pub fn destination_ipv4_network(mut self, address: Ipv4Addr, prefix: u8) -> Result<Self> {
        set_rule_ipv4(&mut self.rule.dst, address, prefix)?;
        self.rule.af = libc::AF_INET as u8;
        Ok(self)
    }

    pub fn source_ipv6(self, address: Ipv6Addr) -> Self {
        self.source_ipv6_network(address, 128).unwrap()
    }

    pub fn source_ipv6_network(mut self, address: Ipv6Addr, prefix: u8) -> Result<Self> {
        set_rule_ipv6(&mut self.rule.src, address, prefix)?;
        self.rule.af = libc::AF_INET6 as u8;
        Ok(self)
    }

    pub fn destination_ipv6(self, address: Ipv6Addr) -> Self {
        self.destination_ipv6_network(address, 128).unwrap()
    }

    pub fn destination_ipv6_network(mut self, address: Ipv6Addr, prefix: u8) -> Result<Self> {
        set_rule_ipv6(&mut self.rule.dst, address, prefix)?;
        self.rule.af = libc::AF_INET6 as u8;
        Ok(self)
    }

    pub fn source_negated(mut self) -> Self {
        self.rule.src.neg = 1;
        self
    }

    pub fn destination_negated(mut self) -> Self {
        self.rule.dst.neg = 1;
        self
    }

    pub fn source_dynamic_interface(mut self, interface: &CStr) -> Result<Self> {
        set_dynamic_interface(&mut self.rule.src.addr, interface)?;
        Ok(self)
    }

    pub fn destination_dynamic_interface(mut self, interface: &CStr) -> Result<Self> {
        set_dynamic_interface(&mut self.rule.dst.addr, interface)?;
        Ok(self)
    }

    pub fn source_table(mut self, table: &CStr) -> Result<Self> {
        self.rule.src.addr.type_ = sys::PF_ADDR_TABLE as u8;
        write_array(unsafe { &mut self.rule.src.addr.v.tblname }, table, "table")?;
        Ok(self)
    }

    pub fn destination_table(mut self, table: &CStr) -> Result<Self> {
        self.rule.dst.addr.type_ = sys::PF_ADDR_TABLE as u8;
        write_array(unsafe { &mut self.rule.dst.addr.v.tblname }, table, "table")?;
        Ok(self)
    }

    pub fn source_port(mut self, port: u16) -> Self {
        self.rule.src.port = [port.to_be(), port.to_be()];
        self.rule.src.port_op = sys::PF_OP_EQ as u8;
        self
    }

    pub fn destination_port(mut self, port: u16) -> Self {
        self.rule.dst.port = [port.to_be(), port.to_be()];
        self.rule.dst.port_op = sys::PF_OP_EQ as u8;
        self
    }

    pub fn source_port_range(mut self, start: u16, end: u16) -> Self {
        self.rule.src.port = [start.to_be(), end.to_be()];
        self.rule.src.port_op = sys::PF_OP_RRG as u8;
        self
    }

    pub fn destination_port_range(mut self, start: u16, end: u16) -> Self {
        self.rule.dst.port = [start.to_be(), end.to_be()];
        self.rule.dst.port_op = sys::PF_OP_RRG as u8;
        self
    }

    pub fn label(mut self, label: &CStr) -> Result<Self> {
        write_array(&mut self.rule.label[0], label, "label")?;
        Ok(self)
    }

    pub fn protocol(mut self, protocol: u8) -> Self {
        self.rule.proto = protocol;
        self
    }

    pub fn icmp_type(mut self, icmp_type: u8) -> Self {
        self.rule.type_ = u16::from(icmp_type) + 1;
        self
    }

    pub fn tcp_flags(mut self, flags: u8, flagset: u8) -> Self {
        self.rule.flags = flags;
        self.rule.flagset = flagset;
        self
    }

    pub fn state_mode(mut self, mode: StateMode) -> Self {
        self.rule.keep_state = mode as u8;
        self
    }

    pub fn keep_state(self) -> Self {
        self.state_mode(StateMode::Normal)
    }

    pub fn if_bound(mut self) -> Self {
        self.rule.rule_flag |= sys::PFRULE_IFBOUND;
        self
    }

    pub fn source_tracking(mut self, maximum_states: u32) -> Self {
        self.rule.max_src_states = maximum_states;
        self.rule.max_src_nodes = maximum_states;
        self.rule.max_src_conn = maximum_states;
        self.rule.rule_flag = sys::PFRULE_RULESRCTRACK;
        self
    }

    pub fn identifier(mut self, identifier: u32) -> Self {
        self.rule.ridentifier = identifier;
        self
    }

    pub fn translation(mut self, address: Ipv4Addr, pool_type: PoolType) -> Self {
        self.rule.af = libc::AF_INET as u8;
        self.rule.nat.opts = pool_type as u8;
        self.rule.nat.tblidx = -1;
        self.rule.__bindgen_anon_1.rpool.opts = pool_type as u8;
        self.rule.__bindgen_anon_1.rpool.tblidx = -1;
        self.pool = Some(pool_address(address));
        self
    }

    pub fn translation_ipv6(mut self, address: Ipv6Addr, pool_type: PoolType) -> Self {
        self.rule.af = libc::AF_INET6 as u8;
        self.rule.nat.opts = pool_type as u8;
        self.rule.nat.tblidx = -1;
        self.rule.__bindgen_anon_1.rpool.opts = pool_type as u8;
        self.rule.__bindgen_anon_1.rpool.tblidx = -1;
        self.pool = Some(pool_address_ipv6(address));
        self
    }

    pub fn translation_dynamic_interface(
        mut self,
        interface: &CStr,
        pool_type: PoolType,
    ) -> Result<Self> {
        if self.rule.af == 0 {
            self.rule.af = libc::AF_INET as u8;
        }
        self.rule.nat.opts = pool_type as u8;
        self.rule.nat.tblidx = -1;
        self.rule.__bindgen_anon_1.rpool.opts = pool_type as u8;
        self.rule.__bindgen_anon_1.rpool.tblidx = -1;
        let mut address = new_pool_address();
        address.af = self.rule.af;
        set_dynamic_interface(&mut address.addr.addr, interface)?;
        self.pool = Some(address);
        Ok(self)
    }

    pub fn rpool_proxy_port(mut self, start: u16, end: u16) -> Self {
        self.rule.__bindgen_anon_1.rpool.proxy_port = [start, end];
        self
    }

    pub fn nat64(mut self, address: Ipv4Addr, pool_type: PoolType) -> Self {
        self = self.translation(address, pool_type);
        self.rule.af = libc::AF_INET6 as u8;
        self.rule.naf = libc::AF_INET as u8;
        self.rule.rule_flag |= sys::PFRULE_AFTO;
        self
    }

    pub fn nat46(mut self, address: Ipv6Addr, pool_type: PoolType) -> Self {
        self = self.translation_ipv6(address, pool_type);
        self.rule.af = libc::AF_INET as u8;
        self.rule.naf = libc::AF_INET6 as u8;
        self.rule.rule_flag |= sys::PFRULE_AFTO;
        self
    }

    pub fn af_to_ipv4(mut self, source: Ipv4Addr, destination: Ipv6Addr) -> Self {
        self = self.nat64(source, PoolType::None);
        self.rule.nat.tblidx = 0;
        self.rule.__bindgen_anon_1.rdr.tblidx = 0;
        set_rule_ipv6(&mut self.rule.dst, destination, 96).unwrap();
        self.redirect_pool = Some(pool_address_ipv6_network(destination, 96));
        self
    }

    pub fn af_to_ipv6(mut self, source: Ipv6Addr, destination: Ipv6Addr) -> Self {
        self = self.nat46(source, PoolType::None);
        self.rule.nat.tblidx = 0;
        self.rule.__bindgen_anon_1.rdr.tblidx = 0;
        self.redirect_pool = Some(pool_address_ipv6_network(destination, 96));
        self
    }

    pub fn route_to(self, address: Ipv4Addr) -> Self {
        self.route(PoolRoute::Route, address)
    }

    pub fn route_to_on(self, address: Ipv4Addr, interface: &CStr) -> Result<Self> {
        self.route_on(PoolRoute::Route, address, interface)
    }

    pub fn reply_to(self, address: Ipv4Addr) -> Self {
        self.route(PoolRoute::Reply, address)
    }

    pub fn reply_to_on(self, address: Ipv4Addr, interface: &CStr) -> Result<Self> {
        self.route_on(PoolRoute::Reply, address, interface)
    }

    pub fn dup_to(self, address: Ipv4Addr) -> Self {
        self.route(PoolRoute::Duplicate, address)
    }

    pub fn dup_to_on(self, address: Ipv4Addr, interface: &CStr) -> Result<Self> {
        self.route_on(PoolRoute::Duplicate, address, interface)
    }

    fn route(mut self, route: PoolRoute, address: Ipv4Addr) -> Self {
        self.rule.rt = route.kind();
        self.rule.direction = route.direction();
        self.routing(address);
        self
    }

    fn route_on(mut self, route: PoolRoute, address: Ipv4Addr, interface: &CStr) -> Result<Self> {
        self = self.route(route, address);
        write_array(
            &mut self.route_pool.as_mut().unwrap().addr.ifname,
            interface,
            "route interface",
        )?;
        Ok(self)
    }

    fn routing(&mut self, address: Ipv4Addr) {
        self.rule.route.opts = PoolType::RoundRobin as u8;
        self.rule.route.tblidx = -1;
        self.route_pool = Some(pool_address(address));
    }

    pub fn scrub(mut self, flags: ScrubFlags) -> Self {
        self.rule.scrub_flags = flags.bits();
        self
    }

    pub fn modulate(self) -> Self {
        self.state_mode(StateMode::Modulate)
    }

    pub fn syncookies(self) -> Self {
        self.state_mode(StateMode::Synproxy)
    }

    pub fn os_fingerprint(mut self, fingerprint: u32) -> Self {
        self.rule.os_fingerprint = fingerprint;
        self
    }

    pub fn tag(mut self, tag: &CStr) -> Result<Self> {
        write_array(&mut self.rule.tagname, tag, "tag")?;
        Ok(self)
    }

    pub fn tagged(mut self, tag: &CStr) -> Result<Self> {
        write_array(&mut self.rule.match_tagname, tag, "tag")?;
        Ok(self)
    }

    pub fn max_states(mut self, maximum: u32) -> Self {
        self.rule.max_states = maximum;
        self
    }

    pub fn timeout(mut self, timeout: Timeout, seconds: u32) -> Result<Self> {
        let index = timeout as usize;
        if index >= self.rule.timeout.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "timeout is not supported by this libpfctl ABI",
            )
            .into());
        }
        self.rule.timeout[index] = seconds;
        Ok(self)
    }

    pub fn build(self) -> Result<BuiltRule> {
        match RuleAction::try_from(self.rule.action)? {
            RuleAction::Nat | RuleAction::Rdr | RuleAction::Binat if self.rule.nat.opts == 0 => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "translation rule requires an address pool",
                )
                .into());
            }
            _ => {}
        }
        Ok(BuiltRule {
            rule: self.rule,
            pool: self.pool,
            route_pool: self.route_pool,
            redirect_pool: self.redirect_pool,
        })
    }

    pub fn as_raw(&self) -> &Rule {
        &self.rule
    }
}

#[derive(Clone)]
pub struct EthRuleBuilder {
    rule: EthRule,
}

impl EthRuleBuilder {
    pub fn new(action: RuleAction) -> Result<Self> {
        if !matches!(action, RuleAction::Pass | RuleAction::Block) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Ethernet rules must pass or block",
            )
            .into());
        }
        let mut rule = new_eth_rule();
        rule.action = action as u8;
        Ok(Self { rule })
    }

    pub fn direction(mut self, direction: Direction) -> Self {
        self.rule.direction = direction as u8;
        self
    }

    pub fn interface(mut self, interface: &CStr) -> Result<Self> {
        write_array(&mut self.rule.ifname, interface, "interface")?;
        Ok(self)
    }

    pub fn protocol(mut self, protocol: u16) -> Self {
        self.rule.proto = protocol;
        self
    }

    pub fn build(self) -> EthRule {
        self.rule
    }
}

pub fn pool_address(address: Ipv4Addr) -> PoolAddress {
    let mut result = new_pool_address();
    result.af = libc::AF_INET as u8;
    result.addr.addr.v.a.addr.__bindgen_anon_1.v4.s_addr = u32::from_ne_bytes(address.octets());
    result.addr.addr.v.a.mask.__bindgen_anon_1.addr32 = [u32::MAX, 0, 0, 0];
    result
}

pub fn pool_address_ipv6(address: Ipv6Addr) -> PoolAddress {
    pool_address_ipv6_network(address, 128)
}

fn pool_address_ipv6_network(address: Ipv6Addr, prefix: u8) -> PoolAddress {
    let mut result = new_pool_address();
    result.af = libc::AF_INET6 as u8;
    result
        .addr
        .addr
        .v
        .a
        .addr
        .__bindgen_anon_1
        .v6
        .__u6_addr
        .__u6_addr8 = address.octets();
    result.addr.addr.v.a.mask.__bindgen_anon_1.addr32 = ipv6_mask(prefix);
    result
}

fn ipv6_mask(prefix: u8) -> [u32; 4] {
    std::array::from_fn(|index| {
        let bits = prefix.saturating_sub(index as u8 * 32).min(32);
        if bits == 0 {
            0
        } else {
            u32::MAX << (32 - bits)
        }
        .to_be()
    })
}

fn set_rule_ipv4(target: &mut sys::pf_rule_addr, address: Ipv4Addr, prefix: u8) -> Result<()> {
    if prefix > 32 {
        return Err(invalid_prefix(prefix, 32));
    }
    target.addr.v.a.addr.__bindgen_anon_1.v4.s_addr = u32::from_ne_bytes(address.octets());
    target.addr.v.a.mask.__bindgen_anon_1.addr32 = [ipv4_mask(prefix), 0, 0, 0];
    Ok(())
}

fn set_rule_ipv6(target: &mut sys::pf_rule_addr, address: Ipv6Addr, prefix: u8) -> Result<()> {
    if prefix > 128 {
        return Err(invalid_prefix(prefix, 128));
    }
    target
        .addr
        .v
        .a
        .addr
        .__bindgen_anon_1
        .v6
        .__u6_addr
        .__u6_addr8 = address.octets();
    target.addr.v.a.mask.__bindgen_anon_1.addr32 = ipv6_mask(prefix);
    Ok(())
}

fn set_dynamic_interface(target: &mut sys::pf_addr_wrap, interface: &CStr) -> Result<()> {
    target.type_ = sys::PF_ADDR_DYNIFTL as u8;
    write_array(unsafe { &mut target.v.ifname }, interface, "interface")?;
    target.v.a.mask.__bindgen_anon_1.addr32 = [u32::MAX; 4];
    Ok(())
}

fn ipv4_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        (u32::MAX << (32 - prefix)).to_be()
    }
}

fn invalid_prefix(prefix: u8, maximum: u8) -> crate::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("prefix length {prefix} exceeds {maximum}"),
    )
    .into()
}

fn write_array<const N: usize>(target: &mut [c_char; N], value: &CStr, field: &str) -> Result<()> {
    let bytes = value.to_bytes_with_nul();
    if bytes.len() > N {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{field} exceeds {} bytes", N - 1),
        )
        .into());
    }
    for (target, source) in target.iter_mut().zip(bytes) {
        *target = *source as c_char;
    }
    Ok(())
}
