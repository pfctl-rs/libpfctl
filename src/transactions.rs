use crate::{EthRule, Pfctl, Result, Rule, check};
use libpfctl_sys as sys;
use std::ffi::{CStr, c_void};
use std::mem::{size_of, zeroed};
use std::os::fd::AsRawFd;

pub struct RuleTransaction<'pf> {
    pf: &'pf Pfctl,
    element: sys::pfioc_trans_pfioc_trans_e,
    pool_ticket: u32,
    active: bool,
}

impl Pfctl {
    pub fn begin_rules(&self, ruleset: u32, anchor: &CStr) -> Result<RuleTransaction<'_>> {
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
        let mut transaction = sys::pfioc_trans {
            size: 1,
            esize: size_of::<sys::pfioc_trans_pfioc_trans_e>() as i32,
            array: &mut element,
        };
        ioctl(self.as_raw_fd(), sys::LIBPFCTL_DIOCXBEGIN, &mut transaction)?;
        let pool_ticket = self.begin_addresses()?;
        Ok(RuleTransaction {
            pf: self,
            element,
            pool_ticket,
            active: true,
        })
    }
}

impl RuleTransaction<'_> {
    pub fn ticket(&self) -> u32 {
        self.element.ticket
    }

    pub fn pool_ticket(&self) -> u32 {
        self.pool_ticket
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

fn ioctl<T>(fd: i32, request: u32, value: &mut T) -> Result<()> {
    check(unsafe { libc::ioctl(fd, request.into(), (value as *mut T).cast::<c_void>()) })
}
