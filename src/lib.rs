use libpfctl_sys as sys;
mod builders;
mod callbacks;
mod collections;
mod operations;
mod transactions;
mod types;

use std::error::Error as StdError;
use std::ffi::{CStr, CString, NulError};
use std::fmt;
use std::io;
use std::marker::PhantomData;
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, RawFd};
use std::path::Path;
use std::ptr::NonNull;

pub use builders::{BuiltRule, EthRuleBuilder, RuleBuilder, pool_address, pool_address_ipv6};
pub use collections::{Anchor, Anchors, EthRules, PoolAddresses, Rules};
pub use libpfctl_sys as ffi;
pub use operations::{
    negate_table_address, new_eth_rule, new_natlook_key, new_pool_address, new_rule,
    new_state_filter, new_state_kill, new_table, new_table_address, table_address_ipv4,
    table_address_ipv4_network, table_address_ipv6, table_address_ipv6_network,
};
pub use sys::{pfctl_state, pfctl_status};
pub use transactions::{MultiRuleTransaction, RuleTransaction};
pub use types::{
    Direction, Limit, PoolType, RuleAction, RulesetKind, ScrubFlags, StateMode, TableFlags, Timeout,
};

pub type State = sys::pfctl_state;
pub type StateFilter = sys::pfctl_state_filter;
pub type StateKill = sys::pfctl_kill;
pub type SourceNode = sys::pfctl_src_node;
pub type Rule = sys::pfctl_rule;
pub type EthRule = sys::pfctl_eth_rule;
pub type Ruleset = sys::pfioc_ruleset;
pub type PoolAddress = sys::pfioc_pooladdr;
pub type NatlookKey = sys::pfctl_natlook_key;
pub type Natlook = sys::pfctl_natlook;
pub type Table = sys::pfr_table;
pub type TableAddress = sys::pfr_addr;
pub type TableStats = sys::pfr_tstats;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RulesInfo {
    pub count: u32,
    pub ticket: u32,
}

pub struct RuleCall {
    pub rule: Rule,
    pub anchor_call: CString,
}

impl RuleCall {
    pub fn action(&self) -> Result<RuleAction> {
        RuleAction::try_from(self.rule.action)
    }

    pub fn direction(&self) -> Result<Direction> {
        Direction::try_from(self.rule.direction)
    }

    pub fn evaluations(&self) -> u64 {
        self.rule.evaluations
    }

    pub fn packets(&self) -> [u64; 2] {
        self.rule.packets
    }

    pub fn bytes(&self) -> [u64; 2] {
        self.rule.bytes
    }
}

impl fmt::Debug for RuleCall {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RuleCall")
            .field("number", &self.rule.nr)
            .field("identifier", &self.rule.ridentifier)
            .field("action", &self.rule.action)
            .field("direction", &self.rule.direction)
            .field("evaluations", &self.rule.evaluations)
            .field("packets", &self.rule.packets)
            .field("bytes", &self.rule.bytes)
            .field("anchor_call", &self.anchor_call)
            .finish_non_exhaustive()
    }
}

pub struct EthRuleCall {
    pub rule: EthRule,
    pub anchor_call: CString,
}

impl EthRuleCall {
    pub fn action(&self) -> Result<RuleAction> {
        RuleAction::try_from(self.rule.action)
    }

    pub fn direction(&self) -> Result<Direction> {
        Direction::try_from(self.rule.direction)
    }

    pub fn evaluations(&self) -> u64 {
        self.rule.evaluations
    }

    pub fn packets(&self) -> [u64; 2] {
        self.rule.packets
    }

    pub fn bytes(&self) -> [u64; 2] {
        self.rule.bytes
    }
}

impl fmt::Debug for EthRuleCall {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EthRuleCall")
            .field("number", &self.rule.nr)
            .field("identifier", &self.rule.ridentifier)
            .field("action", &self.rule.action)
            .field("direction", &self.rule.direction)
            .field("evaluations", &self.rule.evaluations)
            .field("packets", &self.rule.packets)
            .field("bytes", &self.rule.bytes)
            .field("anchor_call", &self.anchor_call)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TableChanges {
    pub added: u32,
    pub deleted: u32,
    pub changed: u32,
    pub remaining: u32,
}

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Nul(NulError),
    InvalidSyncookiesMode(sys::pfctl_syncookies_mode),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "libpfctl operation failed: {error}"),
            Self::Nul(error) => write!(f, "string contains an interior NUL byte: {error}"),
            Self::InvalidSyncookiesMode(mode) => {
                write!(f, "libpfctl returned invalid syncookies mode {mode}")
            }
        }
    }
}

impl StdError for Error {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Nul(error) => Some(error),
            Self::InvalidSyncookiesMode(_) => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<NulError> for Error {
    fn from(error: NulError) -> Self {
        Self::Nul(error)
    }
}

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug)]
pub struct Pfctl {
    handle: NonNull<sys::pfctl_handle>,
}

impl Pfctl {
    pub fn open() -> Result<Self> {
        Self::open_c(c"/dev/pf")
    }

    pub fn open_device(path: impl AsRef<Path>) -> Result<Self> {
        let path = CString::new(path.as_ref().as_os_str().as_encoded_bytes())?;
        Self::open_c(&path)
    }

    fn open_c(path: &CStr) -> Result<Self> {
        let handle = unsafe { sys::pfctl_open(path.as_ptr()) };
        let handle = NonNull::new(handle).ok_or_else(io::Error::last_os_error)?;
        Ok(Self { handle })
    }

    pub fn enable(&self) -> Result<()> {
        self.start_stop(true)
    }

    pub fn disable(&self) -> Result<()> {
        self.start_stop(false)
    }

    fn start_stop(&self, start: bool) -> Result<()> {
        check(unsafe { sys::pfctl_startstop(self.handle.as_ptr(), i32::from(start)) })
    }

    pub fn status(&self) -> Result<Status> {
        let raw = unsafe { sys::pfctl_get_status_h(self.handle.as_ptr()) };
        let raw = NonNull::new(raw).ok_or_else(io::Error::last_os_error)?;
        Ok(Status { raw })
    }

    pub fn clear_status(&self) -> Result<()> {
        check(unsafe { sys::pfctl_clear_status(self.handle.as_ptr()) })
    }

    pub fn set_debug(&self, level: u32) -> Result<()> {
        check(unsafe { sys::pfctl_set_debug(self.handle.as_ptr(), level) })
    }

    pub fn timeout(&self, timeout: Timeout) -> Result<u32> {
        let mut seconds = 0;
        check(unsafe {
            sys::pfctl_get_timeout(self.handle.as_ptr(), timeout as u32, &mut seconds)
        })?;
        Ok(seconds)
    }

    pub fn set_timeout(&self, timeout: Timeout, seconds: u32) -> Result<()> {
        check(unsafe { sys::pfctl_set_timeout(self.handle.as_ptr(), timeout as u32, seconds) })
    }

    pub fn limit(&self, index: Limit) -> Result<u32> {
        let mut limit = 0;
        check(unsafe { sys::pfctl_get_limit(self.handle.as_ptr(), index as i32, &mut limit) })?;
        Ok(limit)
    }

    pub fn set_limit(&self, index: Limit, limit: u32) -> Result<()> {
        check(unsafe { sys::pfctl_set_limit(self.handle.as_ptr(), index as i32, limit) })
    }

    pub fn syncookies(&self) -> Result<Syncookies> {
        let mut raw = MaybeUninit::<sys::pfctl_syncookies>::zeroed();
        check(unsafe { sys::pfctl_get_syncookies(self.fd(), raw.as_mut_ptr()) })?;
        let raw = unsafe { raw.assume_init() };
        Ok(Syncookies {
            mode: SyncookiesMode::try_from(raw.mode)?,
            highwater: raw.highwater,
            lowwater: raw.lowwater,
            halfopen_states: raw.halfopen_states,
        })
    }

    pub fn set_syncookies(&self, syncookies: &Syncookies) -> Result<()> {
        let raw = sys::pfctl_syncookies {
            mode: syncookies.mode.into(),
            highwater: syncookies.highwater,
            lowwater: syncookies.lowwater,
            halfopen_states: syncookies.halfopen_states,
        };
        check(unsafe { sys::pfctl_set_syncookies(self.fd(), &raw) })
    }

    pub fn clear_rules(&self, anchor: &CStr) -> Result<()> {
        check(unsafe { sys::pfctl_clear_rules(self.fd(), anchor.as_ptr()) })
    }

    pub fn clear_nat(&self, anchor: &CStr) -> Result<()> {
        check(unsafe { sys::pfctl_clear_nat(self.fd(), anchor.as_ptr()) })
    }

    pub fn clear_eth_rules(&self, anchor: &CStr) -> Result<()> {
        check(unsafe { sys::pfctl_clear_eth_rules(self.fd(), anchor.as_ptr()) })
    }

    pub fn states(&self) -> Result<States> {
        let mut raw = MaybeUninit::<sys::pfctl_states>::zeroed();
        check(unsafe { sys::pfctl_get_states(self.fd(), raw.as_mut_ptr()) })?;
        Ok(States {
            raw: unsafe { raw.assume_init() },
        })
    }

    pub fn as_raw_handle(&self) -> *mut sys::pfctl_handle {
        self.handle.as_ptr()
    }
}

impl AsRawFd for Pfctl {
    fn as_raw_fd(&self) -> RawFd {
        self.fd()
    }
}

impl Pfctl {
    pub(crate) fn fd(&self) -> RawFd {
        unsafe { sys::pfctl_fd(self.handle.as_ptr()) }
    }
}

impl Drop for Pfctl {
    fn drop(&mut self) {
        unsafe { sys::pfctl_close(self.handle.as_ptr()) }
    }
}

#[derive(Debug)]
pub struct Status {
    raw: NonNull<sys::pfctl_status>,
}

impl Status {
    pub fn running(&self) -> bool {
        self.as_raw().running
    }

    pub fn since(&self) -> u32 {
        self.as_raw().since
    }

    pub fn states(&self) -> u64 {
        self.as_raw().states
    }

    pub fn source_nodes(&self) -> u64 {
        self.as_raw().src_nodes
    }

    pub fn interface_name(&self) -> &CStr {
        unsafe { CStr::from_ptr(self.as_raw().ifname.as_ptr()) }
    }

    pub fn counter(&self, id: i32) -> u64 {
        unsafe { sys::pfctl_status_counter(self.raw.as_ptr(), id) }
    }

    pub fn limit_counter(&self, id: i32) -> u64 {
        unsafe { sys::pfctl_status_lcounter(self.raw.as_ptr(), id) }
    }

    pub fn fragment_counter(&self, id: i32) -> u64 {
        unsafe { sys::pfctl_status_fcounter(self.raw.as_ptr(), id) }
    }

    pub fn state_counter(&self, id: i32) -> u64 {
        unsafe { sys::pfctl_status_scounter(self.raw.as_ptr(), id) }
    }

    pub fn as_raw(&self) -> &sys::pfctl_status {
        unsafe { self.raw.as_ref() }
    }
}

impl Drop for Status {
    fn drop(&mut self) {
        unsafe { sys::pfctl_free_status(self.raw.as_ptr()) }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SyncookiesMode {
    Never,
    Always,
    Adaptive,
}

impl From<SyncookiesMode> for sys::pfctl_syncookies_mode {
    fn from(mode: SyncookiesMode) -> Self {
        match mode {
            SyncookiesMode::Never => sys::pfctl_syncookies_mode_PFCTL_SYNCOOKIES_NEVER,
            SyncookiesMode::Always => sys::pfctl_syncookies_mode_PFCTL_SYNCOOKIES_ALWAYS,
            SyncookiesMode::Adaptive => sys::pfctl_syncookies_mode_PFCTL_SYNCOOKIES_ADAPTIVE,
        }
    }
}

impl TryFrom<sys::pfctl_syncookies_mode> for SyncookiesMode {
    type Error = Error;

    fn try_from(mode: sys::pfctl_syncookies_mode) -> Result<Self> {
        match mode {
            sys::pfctl_syncookies_mode_PFCTL_SYNCOOKIES_NEVER => Ok(Self::Never),
            sys::pfctl_syncookies_mode_PFCTL_SYNCOOKIES_ALWAYS => Ok(Self::Always),
            sys::pfctl_syncookies_mode_PFCTL_SYNCOOKIES_ADAPTIVE => Ok(Self::Adaptive),
            _ => Err(Error::InvalidSyncookiesMode(mode)),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Syncookies {
    pub mode: SyncookiesMode,
    pub highwater: u8,
    pub lowwater: u8,
    pub halfopen_states: u32,
}

#[derive(Debug)]
pub struct States {
    raw: sys::pfctl_states,
}

impl States {
    pub fn iter(&self) -> StateIter<'_> {
        StateIter {
            next: self.raw.states.tqh_first,
            marker: PhantomData,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.raw.states.tqh_first.is_null()
    }

    pub fn as_raw(&self) -> &sys::pfctl_states {
        &self.raw
    }
}

impl<'a> IntoIterator for &'a States {
    type Item = &'a pfctl_state;
    type IntoIter = StateIter<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl Drop for States {
    fn drop(&mut self) {
        unsafe { sys::pfctl_free_states(&mut self.raw) }
    }
}

#[derive(Debug)]
pub struct StateIter<'a> {
    next: *mut sys::pfctl_state,
    marker: PhantomData<&'a sys::pfctl_state>,
}

impl<'a> Iterator for StateIter<'a> {
    type Item = &'a pfctl_state;

    fn next(&mut self) -> Option<Self::Item> {
        let current = NonNull::new(self.next)?;
        let state = unsafe { current.as_ref() };
        self.next = state.entry.tqe_next;
        Some(state)
    }
}

pub(crate) fn check(result: i32) -> Result<()> {
    if result == 0 {
        Ok(())
    } else if result == -1 {
        Err(io::Error::last_os_error().into())
    } else {
        Err(io::Error::from_raw_os_error(result).into())
    }
}

pub fn empty_anchor() -> &'static CStr {
    c""
}
