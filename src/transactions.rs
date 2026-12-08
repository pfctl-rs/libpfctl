use crate::{
    BuiltRule, EthRule, Pfctl, PoolAddress, Result, Rule, RuleBuilder, RulesetKind, check,
    empty_anchor,
};
use libpfctl_sys as sys;
use std::ffi::{CStr, c_void};
use std::mem::{size_of, zeroed};
use std::os::fd::AsRawFd;

pub struct MultiRuleTransaction<'pf> {
    pf: &'pf Pfctl,
    elements: Vec<sys::pfioc_trans_pfioc_trans_e>,
    pool_ticket: u32,
    active: bool,
}

pub struct RuleTransaction<'pf> {
    pf: &'pf Pfctl,
    element: sys::pfioc_trans_pfioc_trans_e,
    pool_ticket: u32,
    active: bool,
}

impl Pfctl {
    pub fn begin_many(&self, rulesets: &[RulesetKind]) -> Result<MultiRuleTransaction<'_>> {
        self.begin_many_on(rulesets, empty_anchor())
    }

    pub fn begin_many_on(
        &self,
        rulesets: &[RulesetKind],
        anchor: &CStr,
    ) -> Result<MultiRuleTransaction<'_>> {
        if rulesets.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "transaction requires at least one ruleset",
            )
            .into());
        }
        let mut elements: Vec<_> = rulesets
            .iter()
            .map(|ruleset| transaction_element(*ruleset as u32, anchor))
            .collect::<Result<_>>()?;
        let mut transaction = sys::pfioc_trans {
            size: elements.len() as i32,
            esize: size_of::<sys::pfioc_trans_pfioc_trans_e>() as i32,
            array: elements.as_mut_ptr(),
        };
        ioctl(self.as_raw_fd(), sys::LIBPFCTL_DIOCXBEGIN, &mut transaction)?;
        let pool_ticket = match self.begin_addresses() {
            Ok(ticket) => ticket,
            Err(error) => {
                let _ = ioctl(
                    self.as_raw_fd(),
                    sys::LIBPFCTL_DIOCXROLLBACK,
                    &mut transaction,
                );
                return Err(error);
            }
        };
        Ok(MultiRuleTransaction {
            pf: self,
            elements,
            pool_ticket,
            active: true,
        })
    }

    pub fn begin(&self, ruleset: RulesetKind, anchor: &CStr) -> Result<RuleTransaction<'_>> {
        self.begin_rules(ruleset as u32, anchor)
    }

    pub fn begin_rules(&self, ruleset: u32, anchor: &CStr) -> Result<RuleTransaction<'_>> {
        let mut element = transaction_element(ruleset, anchor)?;
        let mut transaction = sys::pfioc_trans {
            size: 1,
            esize: size_of::<sys::pfioc_trans_pfioc_trans_e>() as i32,
            array: &mut element,
        };
        ioctl(self.as_raw_fd(), sys::LIBPFCTL_DIOCXBEGIN, &mut transaction)?;
        let pool_ticket = match self.begin_addresses() {
            Ok(ticket) => ticket,
            Err(error) => {
                let _ = ioctl(
                    self.as_raw_fd(),
                    sys::LIBPFCTL_DIOCXROLLBACK,
                    &mut transaction,
                );
                return Err(error);
            }
        };
        Ok(RuleTransaction {
            pf: self,
            element,
            pool_ticket,
            active: true,
        })
    }
}

impl MultiRuleTransaction<'_> {
    pub fn add_rule(
        &mut self,
        ruleset: RulesetKind,
        rule: &Rule,
        anchor_call: &CStr,
    ) -> Result<()> {
        let element = self
            .elements
            .iter()
            .find(|element| element.rs_num == ruleset as i32)
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "ruleset is not part of this transaction",
                )
            })?;
        let anchor = unsafe { CStr::from_ptr(element.anchor.as_ptr()) };
        unsafe {
            self.pf
                .add_rule(rule, anchor, anchor_call, element.ticket, self.pool_ticket)
        }
    }

    pub fn add_built_rule(
        &mut self,
        ruleset: RulesetKind,
        builder: RuleBuilder,
        anchor_call: &CStr,
    ) -> Result<()> {
        let element = self
            .elements
            .iter()
            .find(|element| element.rs_num == ruleset as i32)
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "ruleset is not part of this transaction",
                )
            })?;
        let anchor = unsafe { CStr::from_ptr(element.anchor.as_ptr()) };
        add_built_rule(self.pf, builder, anchor, anchor_call, element.ticket)
    }

    pub fn add_eth_rule(&mut self, rule: &EthRule, anchor_call: &CStr) -> Result<()> {
        let element = self
            .elements
            .iter()
            .find(|element| element.rs_num == RulesetKind::Ethernet as i32)
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "Ethernet rules are not part of this transaction",
                )
            })?;
        let anchor = unsafe { CStr::from_ptr(element.anchor.as_ptr()) };
        unsafe {
            self.pf
                .add_eth_rule(rule, anchor, anchor_call, element.ticket)
        }
    }

    pub fn commit(mut self) -> Result<()> {
        self.finish(sys::LIBPFCTL_DIOCXCOMMIT)
    }

    pub fn rollback(mut self) -> Result<()> {
        self.finish(sys::LIBPFCTL_DIOCXROLLBACK)
    }

    fn finish(&mut self, request: u32) -> Result<()> {
        let mut transaction = sys::pfioc_trans {
            size: self.elements.len() as i32,
            esize: size_of::<sys::pfioc_trans_pfioc_trans_e>() as i32,
            array: self.elements.as_mut_ptr(),
        };
        ioctl(self.pf.as_raw_fd(), request, &mut transaction)?;
        self.active = false;
        Ok(())
    }
}

impl Drop for MultiRuleTransaction<'_> {
    fn drop(&mut self) {
        if self.active {
            let mut transaction = sys::pfioc_trans {
                size: self.elements.len() as i32,
                esize: size_of::<sys::pfioc_trans_pfioc_trans_e>() as i32,
                array: self.elements.as_mut_ptr(),
            };
            let _ = unsafe {
                libc::ioctl(
                    self.pf.as_raw_fd(),
                    sys::LIBPFCTL_DIOCXROLLBACK.into(),
                    &mut transaction,
                )
            };
        }
    }
}

impl RuleTransaction<'_> {
    pub fn ticket(&self) -> u32 {
        self.element.ticket
    }

    pub fn pool_ticket(&self) -> u32 {
        self.pool_ticket
    }

    pub fn add_built_rule(&mut self, builder: RuleBuilder, anchor_call: &CStr) -> Result<()> {
        let anchor = unsafe { CStr::from_ptr(self.element.anchor.as_ptr()) };
        add_built_rule(self.pf, builder, anchor, anchor_call, self.element.ticket)
    }

    pub fn add_pool_address(&self, address: &mut PoolAddress, which: i32) -> Result<()> {
        address.action = sys::PF_CHANGE_ADD_TAIL;
        address.ticket = self.pool_ticket;
        self.pf.add_address(address, which)
    }

    pub fn add_rule(&mut self, rule: &Rule, anchor_call: &CStr) -> Result<()> {
        let anchor = unsafe { CStr::from_ptr(self.element.anchor.as_ptr()) };
        unsafe {
            self.pf.add_rule(
                rule,
                anchor,
                anchor_call,
                self.element.ticket,
                self.pool_ticket,
            )
        }
    }

    pub fn add_eth_rule(&mut self, rule: &EthRule, anchor_call: &CStr) -> Result<()> {
        let anchor = unsafe { CStr::from_ptr(self.element.anchor.as_ptr()) };
        unsafe {
            self.pf
                .add_eth_rule(rule, anchor, anchor_call, self.element.ticket)
        }
    }

    pub fn commit(mut self) -> Result<()> {
        self.finish(sys::LIBPFCTL_DIOCXCOMMIT)
    }

    pub fn rollback(mut self) -> Result<()> {
        self.finish(sys::LIBPFCTL_DIOCXROLLBACK)
    }

    fn finish(&mut self, request: u32) -> Result<()> {
        let mut transaction = sys::pfioc_trans {
            size: 1,
            esize: size_of::<sys::pfioc_trans_pfioc_trans_e>() as i32,
            array: &mut self.element,
        };
        ioctl(self.pf.as_raw_fd(), request, &mut transaction)?;
        self.active = false;
        Ok(())
    }
}

impl Drop for RuleTransaction<'_> {
    fn drop(&mut self) {
        if self.active {
            let mut transaction = sys::pfioc_trans {
                size: 1,
                esize: size_of::<sys::pfioc_trans_pfioc_trans_e>() as i32,
                array: &mut self.element,
            };
            let _ = unsafe {
                libc::ioctl(
                    self.pf.as_raw_fd(),
                    sys::LIBPFCTL_DIOCXROLLBACK.into(),
                    &mut transaction,
                )
            };
        }
    }
}

fn transaction_element(ruleset: u32, anchor: &CStr) -> Result<sys::pfioc_trans_pfioc_trans_e> {
    let mut element = unsafe { zeroed::<sys::pfioc_trans_pfioc_trans_e>() };
    element.rs_num = ruleset as i32;
    let anchor = anchor.to_bytes_with_nul();
    if anchor.len() > element.anchor.len() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "anchor path is too long",
        )
        .into());
    }
    for (target, source) in element.anchor.iter_mut().zip(anchor) {
        *target = *source as _;
    }
    Ok(element)
}

fn add_built_rule(
    pf: &Pfctl,
    builder: RuleBuilder,
    anchor: &CStr,
    anchor_call: &CStr,
    ticket: u32,
) -> Result<()> {
    let BuiltRule {
        rule,
        pool,
        route_pool,
        redirect_pool,
    } = builder.build()?;
    let pool_ticket = pf.begin_addresses()?;
    let add_pool_address = |mut address: PoolAddress, which: i32| {
        address.action = sys::PF_CHANGE_ADD_TAIL;
        address.ticket = pool_ticket;
        pf.add_address(&mut address, which)
    };
    if let Some(address) = pool {
        let which = if rule.rule_flag & sys::PFRULE_AFTO != 0 {
            sys::PF_NAT as i32
        } else {
            rule.action as i32
        };
        add_pool_address(address, which)?;
        if matches!(
            crate::RuleAction::try_from(rule.action)?,
            crate::RuleAction::Nat | crate::RuleAction::Binat
        ) {
            add_pool_address(address, sys::PF_RDR as i32)?;
        }
    }
    if let Some(address) = redirect_pool {
        add_pool_address(address, sys::PF_RDR as i32)?;
    }
    if let Some(address) = route_pool {
        add_pool_address(address, sys::PF_RT as i32)?;
    }
    unsafe { pf.add_rule(&rule, anchor, anchor_call, ticket, pool_ticket) }
}

fn ioctl<T>(fd: i32, request: u32, value: &mut T) -> Result<()> {
    check(unsafe { libc::ioctl(fd, request.into(), (value as *mut T).cast::<c_void>()) })
}
