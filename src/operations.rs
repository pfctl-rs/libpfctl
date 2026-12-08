use crate::{
    Error, EthRule, EthRuleCall, Natlook, NatlookKey, Pfctl, PoolAddress, Result, Rule, RuleCall,
    RulesInfo, Ruleset, StateKill, Table, TableAddress, TableChanges, check,
};
use libpfctl_sys as sys;
use std::ffi::{CStr, CString};
use std::io;
use std::mem::MaybeUninit;
use std::net::{Ipv4Addr, Ipv6Addr};

// Address operations identify the table by name and anchor. PF rejects creation flags here.
fn table_key(table: &Table) -> Table {
    Table {
        pfrt_flags: 0,
        ..*table
    }
}

impl Pfctl {
    pub fn eth_ruleset_count(&self, path: &CStr) -> Result<u32> {
        let mut info = zeroed::<sys::pfctl_eth_rulesets_info>();
        check(unsafe { sys::pfctl_get_eth_rulesets_info(self.fd(), &mut info, path.as_ptr()) })?;
        Ok(info.nr)
    }

    pub fn eth_ruleset(&self, path: &CStr, number: i32) -> Result<sys::pfctl_eth_ruleset_info> {
        let mut info = zeroed::<sys::pfctl_eth_ruleset_info>();
        check(unsafe { sys::pfctl_get_eth_ruleset(self.fd(), path.as_ptr(), number, &mut info) })?;
        Ok(info)
    }

    pub fn eth_rules_info(&self, path: &CStr) -> Result<RulesInfo> {
        let mut info = zeroed::<sys::pfctl_eth_rules_info>();
        check(unsafe { sys::pfctl_get_eth_rules_info(self.fd(), &mut info, path.as_ptr()) })?;
        Ok(RulesInfo {
            count: info.nr,
            ticket: info.ticket,
        })
    }

    pub fn eth_rule(
        &self,
        number: u32,
        ticket: u32,
        path: &CStr,
        clear: bool,
    ) -> Result<EthRuleCall> {
        let mut rule = zeroed::<EthRule>();
        let mut anchor_call = anchor_call_buffer();
        check(unsafe {
            sys::pfctl_get_eth_rule(
                self.fd(),
                number,
                ticket,
                path.as_ptr(),
                &mut rule,
                clear,
                anchor_call.as_mut_ptr(),
            )
        })?;
        Ok(EthRuleCall {
            rule,
            anchor_call: buffer_to_cstring(&anchor_call),
        })
    }

    /// # Safety
    ///
    /// All pointers reachable from `rule` must be valid for reads as required by
    /// `pfctl_add_eth_rule`, and referenced strings must be NUL-terminated.
    pub unsafe fn add_eth_rule(
        &self,
        rule: &EthRule,
        anchor: &CStr,
        anchor_call: &CStr,
        ticket: u32,
    ) -> Result<()> {
        check(unsafe {
            sys::pfctl_add_eth_rule(
                self.fd(),
                rule,
                anchor.as_ptr(),
                anchor_call.as_ptr(),
                ticket,
            )
        })
    }

    pub fn rules_info(&self, path: &CStr, ruleset: u32) -> Result<RulesInfo> {
        let mut info = zeroed::<sys::pfctl_rules_info>();
        check(unsafe {
            sys::pfctl_get_rules_info_h(
                self.handle.as_ptr(),
                &mut info,
                ruleset_action(ruleset)?,
                path.as_ptr(),
            )
        })?;
        Ok(RulesInfo {
            count: info.nr,
            ticket: info.ticket,
        })
    }

    pub fn rule(&self, number: u32, ticket: u32, anchor: &CStr, ruleset: u32) -> Result<RuleCall> {
        self.get_rule(number, ticket, anchor, ruleset, false)
    }

    pub fn clear_rule_counters(
        &self,
        number: u32,
        ticket: u32,
        anchor: &CStr,
        ruleset: u32,
    ) -> Result<RuleCall> {
        self.get_rule(number, ticket, anchor, ruleset, true)
    }

    fn get_rule(
        &self,
        number: u32,
        ticket: u32,
        anchor: &CStr,
        ruleset: u32,
        clear: bool,
    ) -> Result<RuleCall> {
        let mut rule = zeroed::<Rule>();
        let mut anchor_call = anchor_call_buffer();
        check(unsafe {
            sys::pfctl_get_clear_rule_h(
                self.handle.as_ptr(),
                number,
                ticket,
                anchor.as_ptr(),
                ruleset_action(ruleset)?,
                &mut rule,
                anchor_call.as_mut_ptr(),
                clear,
            )
        })?;
        Ok(RuleCall {
            rule,
            anchor_call: buffer_to_cstring(&anchor_call),
        })
    }

    /// # Safety
    ///
    /// All pointers reachable from `rule` must be valid for reads as required by
    /// `pfctl_add_rule_h`, and referenced structures must remain alive for the call.
    pub unsafe fn add_rule(
        &self,
        rule: &Rule,
        anchor: &CStr,
        anchor_call: &CStr,
        ticket: u32,
        pool_ticket: u32,
    ) -> Result<()> {
        check(unsafe {
            sys::pfctl_add_rule_h(
                self.handle.as_ptr(),
                rule,
                anchor.as_ptr(),
                anchor_call.as_ptr(),
                ticket,
                pool_ticket,
            )
        })
    }

    pub fn set_keep_counters(&self, keep: bool) -> Result<()> {
        check(unsafe { sys::pfctl_set_keepcounters(self.fd(), keep) })
    }

    pub fn creator_ids(&self, capacity: usize) -> Result<Vec<u32>> {
        let mut creators = vec![0; capacity.saturating_add(1)];
        let mut len = capacity;
        check(unsafe {
            sys::pfctl_get_creatorids(self.handle.as_ptr(), creators.as_mut_ptr(), &mut len)
        })?;
        creators.truncate(len);
        Ok(creators)
    }

    pub fn clear_states_matching(&self, filter: &StateKill) -> Result<u32> {
        self.change_states(filter, false)
    }

    pub fn kill_states(&self, filter: &StateKill) -> Result<u32> {
        self.change_states(filter, true)
    }

    fn change_states(&self, filter: &StateKill, kill: bool) -> Result<u32> {
        let mut killed = 0;
        let result = unsafe {
            if kill {
                sys::pfctl_kill_states_h(self.handle.as_ptr(), filter, &mut killed)
            } else {
                sys::pfctl_clear_states_h(self.handle.as_ptr(), filter, &mut killed)
            }
        };
        check(result)?;
        Ok(killed)
    }

    pub fn set_status_interface(&self, interface: &CStr) -> Result<()> {
        check(unsafe { sys::pfctl_set_statusif(self.handle.as_ptr(), interface.as_ptr()) })
    }

    pub fn natlook(&self, key: &NatlookKey) -> Result<Natlook> {
        let mut result = zeroed::<Natlook>();
        check(unsafe { sys::pfctl_natlook(self.handle.as_ptr(), key, &mut result) })?;
        Ok(result)
    }

    pub fn begin_addresses(&self) -> Result<u32> {
        let mut ticket = 0;
        check(unsafe { sys::pfctl_begin_addrs(self.handle.as_ptr(), &mut ticket) })?;
        Ok(ticket)
    }

    pub fn add_address(&self, address: &mut PoolAddress, which: i32) -> Result<()> {
        check(unsafe { sys::pfctl_add_addr(self.handle.as_ptr(), address, which) })
    }

    pub fn address_count(
        &self,
        ticket: u32,
        rule_number: u32,
        rule_action: u8,
        anchor: &CStr,
        which: i32,
    ) -> Result<u32> {
        let mut count = 0;
        check(unsafe {
            sys::pfctl_get_addrs(
                self.handle.as_ptr(),
                ticket,
                rule_number,
                rule_action,
                anchor.as_ptr(),
                &mut count,
                which,
            )
        })?;
        Ok(count)
    }

    pub fn address(
        &self,
        ticket: u32,
        rule_number: u32,
        rule_action: u8,
        anchor: &CStr,
        number: u32,
        which: i32,
    ) -> Result<PoolAddress> {
        let mut address = zeroed::<PoolAddress>();
        check(unsafe {
            sys::pfctl_get_addr(
                self.handle.as_ptr(),
                ticket,
                rule_number,
                rule_action,
                anchor.as_ptr(),
                number,
                &mut address,
                which,
            )
        })?;
        Ok(address)
    }

    pub fn ruleset_count(&self, path: &CStr) -> Result<u32> {
        let mut count = 0;
        check(unsafe { sys::pfctl_get_rulesets(self.handle.as_ptr(), path.as_ptr(), &mut count) })?;
        Ok(count)
    }

    pub fn ruleset(&self, path: &CStr, number: u32) -> Result<Ruleset> {
        let mut ruleset = zeroed::<Ruleset>();
        check(unsafe {
            sys::pfctl_get_ruleset(self.handle.as_ptr(), path.as_ptr(), number, &mut ruleset)
        })?;
        Ok(ruleset)
    }

    pub fn table_add_addresses(
        &self,
        table: &mut Table,
        addresses: &mut [TableAddress],
        flags: i32,
    ) -> Result<u32> {
        let mut added = 0;
        check(unsafe {
            sys::pfctl_table_add_addrs_h(
                self.handle.as_ptr(),
                &mut table_key(table),
                addresses.as_mut_ptr(),
                c_len(addresses.len())?,
                &mut added,
                flags,
            )
        })?;
        Ok(nonnegative(added))
    }

    pub fn table_delete_addresses(
        &self,
        table: &mut Table,
        addresses: &mut [TableAddress],
        flags: i32,
    ) -> Result<u32> {
        let mut deleted = 0;
        check(unsafe {
            sys::pfctl_table_del_addrs_h(
                self.handle.as_ptr(),
                &mut table_key(table),
                addresses.as_mut_ptr(),
                c_len(addresses.len())?,
                &mut deleted,
                flags,
            )
        })?;
        Ok(nonnegative(deleted))
    }

    pub fn table_set_addresses(
        &self,
        table: &mut Table,
        addresses: &mut [TableAddress],
        flags: i32,
    ) -> Result<TableChanges> {
        let mut remaining = 0;
        let mut changes = TableChanges::default();
        let mut added = 0;
        let mut deleted = 0;
        let mut changed = 0;
        check(unsafe {
            sys::pfctl_table_set_addrs(
                self.fd(),
                &mut table_key(table),
                addresses.as_mut_ptr(),
                c_len(addresses.len())?,
                &mut remaining,
                &mut added,
                &mut deleted,
                &mut changed,
                flags,
            )
        })?;
        changes.added = nonnegative(added);
        changes.deleted = nonnegative(deleted);
        changes.changed = nonnegative(changed);
        changes.remaining = nonnegative(remaining);
        Ok(changes)
    }

    pub fn table_addresses(
        &self,
        table: &mut Table,
        capacity: usize,
        flags: i32,
    ) -> Result<Vec<TableAddress>> {
        let mut size = c_len(capacity)?;
        let mut addresses = vec![zeroed::<TableAddress>(); capacity];
        check(unsafe {
            sys::pfctl_table_get_addrs(
                self.fd(),
                &mut table_key(table),
                addresses.as_mut_ptr(),
                &mut size,
                flags,
            )
        })?;
        let size = usize::try_from(size).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "libpfctl returned a negative address count",
            )
        })?;
        if size > capacity {
            return Err(io::Error::new(
                io::ErrorKind::OutOfMemory,
                format!("table contains {size} addresses, exceeding capacity {capacity}"),
            )
            .into());
        }
        addresses.truncate(size);
        Ok(addresses)
    }

    pub fn all_table_addresses(&self, table: &mut Table, flags: i32) -> Result<Vec<TableAddress>> {
        let mut capacity = 64usize;
        loop {
            let mut addresses = vec![zeroed::<TableAddress>(); capacity];
            let mut size = c_len(capacity)?;
            check(unsafe {
                sys::pfctl_table_get_addrs(
                    self.fd(),
                    &mut table_key(table),
                    addresses.as_mut_ptr(),
                    &mut size,
                    flags,
                )
            })?;
            let size = usize::try_from(size).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "libpfctl returned a negative address count",
                )
            })?;
            if size <= capacity {
                addresses.truncate(size);
                return Ok(addresses);
            }
            capacity = size;
        }
    }

    pub fn clear_tables(&self, filter: &mut Table, flags: i32) -> Result<u32> {
        let mut deleted = 0;
        check(unsafe {
            sys::pfctl_clear_tables(self.handle.as_ptr(), filter, &mut deleted, flags)
        })?;
        Ok(nonnegative(deleted))
    }

    pub fn add_table(&self, table: &mut Table, flags: i32) -> Result<u32> {
        let mut added = 0;
        check(unsafe { sys::pfctl_add_table(self.handle.as_ptr(), table, &mut added, flags) })?;
        Ok(nonnegative(added))
    }

    pub fn delete_table(&self, table: &mut Table, flags: i32) -> Result<u32> {
        let mut deleted = 0;
        check(unsafe { sys::pfctl_del_table(self.handle.as_ptr(), table, &mut deleted, flags) })?;
        Ok(nonnegative(deleted))
    }

    pub fn clear_table_stats(&self, filter: &Table, flags: i32) -> Result<u32> {
        let mut zeroed = 0;
        check(unsafe {
            sys::pfctl_clear_tstats(self.handle.as_ptr(), filter, &mut zeroed, flags)
        })?;
        Ok(nonnegative(zeroed))
    }

    pub fn clear_table_addresses(&self, filter: &Table, flags: i32) -> Result<u32> {
        let mut deleted = 0;
        check(unsafe {
            sys::pfctl_clear_addrs(self.handle.as_ptr(), filter, &mut deleted, flags)
        })?;
        Ok(nonnegative(deleted))
    }
}

pub fn new_table(name: &CStr, anchor: &CStr, flags: u32) -> Result<Table> {
    let mut table = zeroed::<Table>();
    write_c_char_array(&mut table.pfrt_name, name, "table name")?;
    write_c_char_array(&mut table.pfrt_anchor, anchor, "anchor")?;
    table.pfrt_flags = flags;
    Ok(table)
}

pub fn new_state_kill() -> StateKill {
    zeroed()
}

pub fn new_state_filter() -> crate::StateFilter {
    zeroed()
}

pub fn new_natlook_key() -> NatlookKey {
    zeroed()
}

pub fn new_pool_address() -> PoolAddress {
    zeroed()
}

pub fn new_rule() -> Rule {
    zeroed()
}

pub fn new_eth_rule() -> EthRule {
    zeroed()
}

pub fn new_table_address() -> TableAddress {
    zeroed()
}

pub fn table_address_ipv4(address: Ipv4Addr) -> TableAddress {
    table_address_ipv4_network(address, 32).unwrap()
}

pub fn table_address_ipv4_network(address: Ipv4Addr, prefix: u8) -> Result<TableAddress> {
    if prefix > 32 {
        return Err(invalid_prefix(prefix, 32));
    }
    let mut result = new_table_address();
    result.pfra_af = libc::AF_INET as u8;
    result.pfra_net = prefix;
    result.pfra_u._pfra_ip4addr.s_addr = u32::from_ne_bytes(address.octets());
    Ok(result)
}

pub fn table_address_ipv6(address: Ipv6Addr) -> TableAddress {
    table_address_ipv6_network(address, 128).unwrap()
}

pub fn table_address_ipv6_network(address: Ipv6Addr, prefix: u8) -> Result<TableAddress> {
    if prefix > 128 {
        return Err(invalid_prefix(prefix, 128));
    }
    let mut result = new_table_address();
    result.pfra_af = libc::AF_INET6 as u8;
    result.pfra_net = prefix;
    result.pfra_u._pfra_ip6addr.__u6_addr.__u6_addr8 = address.octets();
    Ok(result)
}

pub fn negate_table_address(mut address: TableAddress, negated: bool) -> TableAddress {
    address.pfra_not = u8::from(negated);
    address
}

fn invalid_prefix(prefix: u8, maximum: u8) -> Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("prefix length {prefix} exceeds {maximum}"),
    )
    .into()
}

fn ruleset_action(ruleset: u32) -> Result<u32> {
    match ruleset {
        sys::PF_RULESET_SCRUB => Ok(sys::PF_SCRUB),
        sys::PF_RULESET_FILTER => Ok(sys::PF_PASS),
        sys::PF_RULESET_NAT => Ok(sys::PF_NAT),
        sys::PF_RULESET_BINAT => Ok(sys::PF_BINAT),
        sys::PF_RULESET_RDR => Ok(sys::PF_RDR),
        _ => Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid ruleset").into()),
    }
}

pub(crate) fn zeroed<T>() -> T {
    unsafe { MaybeUninit::<T>::zeroed().assume_init() }
}

fn anchor_call_buffer() -> Vec<std::os::raw::c_char> {
    vec![0; sys::MAXPATHLEN as usize]
}

fn buffer_to_cstring(buffer: &[std::os::raw::c_char]) -> CString {
    unsafe { CStr::from_ptr(buffer.as_ptr()) }.to_owned()
}

fn write_c_char_array<const N: usize>(
    target: &mut [std::os::raw::c_char; N],
    value: &CStr,
    field: &str,
) -> Result<()> {
    let bytes = value.to_bytes_with_nul();
    if bytes.len() > N {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{field} exceeds {} bytes", N - 1),
        )
        .into());
    }
    for (target, source) in target.iter_mut().zip(bytes.iter().copied()) {
        *target = source as std::os::raw::c_char;
    }
    Ok(())
}

fn c_len(len: usize) -> Result<i32> {
    i32::try_from(len).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "buffer length exceeds C int range",
        )
        .into()
    })
}

fn nonnegative(value: i32) -> u32 {
    debug_assert!(value >= 0);
    value.max(0) as u32
}
