use crate::{EthRuleCall, Pfctl, PoolAddress, Result, RuleCall, Ruleset};
use std::ffi::{CStr, CString};
use std::fmt;
use std::iter::FusedIterator;

#[derive(Clone, Copy)]
pub struct Anchor {
    raw: Ruleset,
}

impl Anchor {
    pub fn name(&self) -> &CStr {
        c_char_array(&self.raw.name)
    }

    pub fn path(&self) -> &CStr {
        c_char_array(&self.raw.path)
    }

    pub fn as_raw(&self) -> &Ruleset {
        &self.raw
    }

    pub fn children<'pf>(&self, pf: &'pf Pfctl) -> Result<Anchors<'pf>> {
        pf.anchors(&self.full_path())
    }

    pub fn rules<'pf>(&self, pf: &'pf Pfctl, ruleset: u32) -> Result<Rules<'pf>> {
        pf.rules(&self.full_path(), ruleset)
    }

    pub fn eth_rules<'pf>(&self, pf: &'pf Pfctl) -> Result<EthRules<'pf>> {
        pf.eth_rules(&self.full_path())
    }

    fn full_path(&self) -> CString {
        if self.path().to_bytes().is_empty() {
            self.name().to_owned()
        } else {
            CString::new(format!(
                "{}/{}",
                self.path().to_string_lossy(),
                self.name().to_string_lossy()
            ))
            .unwrap()
        }
    }
}

impl fmt::Debug for Anchor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Anchor")
            .field("name", &self.name())
            .field("path", &self.path())
            .finish()
    }
}

pub struct Anchors<'pf> {
    pf: &'pf Pfctl,
    path: CString,
    count: u32,
    next: u32,
}

impl Pfctl {
    pub fn root_anchors(&self) -> Result<Anchors<'_>> {
        self.anchors(crate::empty_anchor())
    }

    pub fn anchors(&self, path: &CStr) -> Result<Anchors<'_>> {
        Ok(Anchors {
            pf: self,
            path: path.to_owned(),
            count: self.ruleset_count(path)?,
            next: 0,
        })
    }

    pub fn rules(&self, path: &CStr, ruleset: u32) -> Result<Rules<'_>> {
        let info = self.rules_info(path, ruleset)?;
        Ok(Rules {
            pf: self,
            path: path.to_owned(),
            ruleset,
            count: info.count,
            ticket: info.ticket,
            next: 0,
        })
    }

    pub fn eth_rules(&self, path: &CStr) -> Result<EthRules<'_>> {
        let info = self.eth_rules_info(path)?;
        Ok(EthRules {
            pf: self,
            path: path.to_owned(),
            count: info.count,
            ticket: info.ticket,
            next: 0,
        })
    }

    pub fn addresses(
        &self,
        ticket: u32,
        rule_number: u32,
        rule_action: u8,
        anchor: &CStr,
        which: i32,
    ) -> Result<PoolAddresses<'_>> {
        let count = self.address_count(ticket, rule_number, rule_action, anchor, which)?;
        Ok(PoolAddresses {
            pf: self,
            ticket,
            rule_number,
            rule_action,
            anchor: anchor.to_owned(),
            which,
            count,
            next: 0,
        })
    }
}

impl Iterator for Anchors<'_> {
    type Item = Result<Anchor>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.next >= self.count {
            return None;
        }
        let number = self.next;
        self.next += 1;
        Some(self.pf.ruleset(&self.path, number).map(|mut raw| {
            if raw.path[0] == 0 && !self.path.as_bytes().is_empty() {
                for (target, source) in raw.path.iter_mut().zip(self.path.as_bytes_with_nul()) {
                    *target = *source as _;
                }
            }
            Anchor { raw }
        }))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let remaining = (self.count - self.next) as usize;
        (remaining, Some(remaining))
    }
}

impl ExactSizeIterator for Anchors<'_> {}
impl FusedIterator for Anchors<'_> {}

pub struct Rules<'pf> {
    pf: &'pf Pfctl,
    path: CString,
    ruleset: u32,
    count: u32,
    ticket: u32,
    next: u32,
}

impl Rules<'_> {
    pub fn ticket(&self) -> u32 {
        self.ticket
    }
}

impl Iterator for Rules<'_> {
    type Item = Result<RuleCall>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.next >= self.count {
            return None;
        }
        let number = self.next;
        self.next += 1;
        Some(self.pf.rule(number, self.ticket, &self.path, self.ruleset))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let remaining = (self.count - self.next) as usize;
        (remaining, Some(remaining))
    }
}

impl ExactSizeIterator for Rules<'_> {}
impl FusedIterator for Rules<'_> {}

pub struct EthRules<'pf> {
    pf: &'pf Pfctl,
    path: CString,
    count: u32,
    ticket: u32,
    next: u32,
}

impl EthRules<'_> {
    pub fn ticket(&self) -> u32 {
        self.ticket
    }
}

impl Iterator for EthRules<'_> {
    type Item = Result<EthRuleCall>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.next >= self.count {
            return None;
        }
        let number = self.next;
        self.next += 1;
        Some(self.pf.eth_rule(number, self.ticket, &self.path, false))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let remaining = (self.count - self.next) as usize;
        (remaining, Some(remaining))
    }
}

impl ExactSizeIterator for EthRules<'_> {}
impl FusedIterator for EthRules<'_> {}

pub struct PoolAddresses<'pf> {
    pf: &'pf Pfctl,
    ticket: u32,
    rule_number: u32,
    rule_action: u8,
    anchor: CString,
    which: i32,
    count: u32,
    next: u32,
}

impl Iterator for PoolAddresses<'_> {
    type Item = Result<PoolAddress>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.next >= self.count {
            return None;
        }
        let number = self.next;
        self.next += 1;
        Some(self.pf.address(
            self.ticket,
            self.rule_number,
            self.rule_action,
            &self.anchor,
            number,
            self.which,
        ))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let remaining = (self.count - self.next) as usize;
        (remaining, Some(remaining))
    }
}

impl ExactSizeIterator for PoolAddresses<'_> {}
impl FusedIterator for PoolAddresses<'_> {}

fn c_char_array<const N: usize>(value: &[std::os::raw::c_char; N]) -> &CStr {
    unsafe { CStr::from_ptr(value.as_ptr()) }
}
