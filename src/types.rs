use crate::{Error, Result};
use libpfctl_sys as sys;
use std::io;

macro_rules! c_enum {
    ($name:ident, $raw:ty, {$($variant:ident = $value:expr),+ $(,)?}) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        #[repr($raw)]
        pub enum $name {$($variant = $value),+}

        impl TryFrom<$raw> for $name {
            type Error = Error;
            fn try_from(value: $raw) -> Result<Self> {
                match value {$(x if x == Self::$variant as $raw => Ok(Self::$variant),)+
                    _ => Err(io::Error::new(io::ErrorKind::InvalidData,
                        format!("invalid {} value {value}", stringify!($name))).into()),
                }
            }
        }
    };
}

c_enum!(RuleAction, u8, {
    Pass = sys::PF_PASS as u8,
    Block = sys::PF_DROP as u8,
    Nat = sys::PF_NAT as u8,
    Rdr = sys::PF_RDR as u8,
    Binat = sys::PF_BINAT as u8,
    Match = sys::PF_MATCH as u8,
});

c_enum!(Direction, u8, {
    InOut = sys::PF_INOUT as u8,
    In = sys::PF_IN as u8,
    Out = sys::PF_OUT as u8,
});

c_enum!(RulesetKind, u32, {
    Filter = sys::PF_RULESET_FILTER,
    Nat = sys::PF_RULESET_NAT,
    Rdr = sys::PF_RULESET_RDR,
    Binat = sys::PF_RULESET_BINAT,
    Ethernet = sys::PF_RULESET_MAX + 2,
});

c_enum!(PoolType, u8, {
    RoundRobin = sys::PF_POOL_ROUNDROBIN as u8,
    Random = sys::PF_POOL_RANDOM as u8,
    SourceHash = sys::PF_POOL_SRCHASH as u8,
    Bitmask = sys::PF_POOL_BITMASK as u8,
});

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TableFlags(i32);

impl TableFlags {
    pub const NONE: Self = Self(0);
    pub const PERSIST: Self = Self(sys::PFR_TFLAG_PERSIST as i32);
    pub const COUNTERS: Self = Self(sys::PFR_TFLAG_COUNTERS as i32);
    pub const INACTIVE: Self = Self(sys::PFR_TFLAG_INACTIVE as i32);

    pub const fn bits(self) -> i32 {
        self.0
    }
}

impl std::ops::BitOr for TableFlags {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}
