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
    None = sys::PF_POOL_NONE as u8,
    RoundRobin = sys::PF_POOL_ROUNDROBIN as u8,
    Random = sys::PF_POOL_RANDOM as u8,
    SourceHash = sys::PF_POOL_SRCHASH as u8,
    Bitmask = sys::PF_POOL_BITMASK as u8,
});

c_enum!(StateMode, u8, {
    None = 0,
    Normal = sys::PF_STATE_NORMAL as u8,
    Modulate = sys::PF_STATE_MODULATE as u8,
    Synproxy = sys::PF_STATE_SYNPROXY as u8,
});

c_enum!(Timeout, u32, {
    TcpFirstPacket = sys::PFTM_TCP_FIRST_PACKET,
    TcpOpening = sys::PFTM_TCP_OPENING,
    TcpEstablished = sys::PFTM_TCP_ESTABLISHED,
    TcpClosing = sys::PFTM_TCP_CLOSING,
    TcpFinWait = sys::PFTM_TCP_FIN_WAIT,
    TcpClosed = sys::PFTM_TCP_CLOSED,
    UdpFirstPacket = sys::PFTM_UDP_FIRST_PACKET,
    UdpSingle = sys::PFTM_UDP_SINGLE,
    UdpMultiple = sys::PFTM_UDP_MULTIPLE,
    IcmpFirstPacket = sys::PFTM_ICMP_FIRST_PACKET,
    IcmpErrorReply = sys::PFTM_ICMP_ERROR_REPLY,
    OtherFirstPacket = sys::PFTM_OTHER_FIRST_PACKET,
    OtherSingle = sys::PFTM_OTHER_SINGLE,
    OtherMultiple = sys::PFTM_OTHER_MULTIPLE,
    Fragment = sys::PFTM_FRAG,
    Interval = sys::PFTM_INTERVAL,
    AdaptiveStart = sys::PFTM_ADAPTIVE_START,
    AdaptiveEnd = sys::PFTM_ADAPTIVE_END,
    SourceNode = sys::PFTM_SRC_NODE,
    TimestampDifference = sys::PFTM_TS_DIFF,
    SctpFirstPacket = sys::PFTM_SCTP_FIRST_PACKET,
    SctpOpening = sys::PFTM_SCTP_OPENING,
    SctpEstablished = sys::PFTM_SCTP_ESTABLISHED,
    SctpClosing = sys::PFTM_SCTP_CLOSING,
    SctpClosed = sys::PFTM_SCTP_CLOSED,
});

c_enum!(Limit, i32, {
    States = sys::PF_LIMIT_STATES as i32,
    SourceNodes = sys::PF_LIMIT_SRC_NODES as i32,
    Fragments = sys::PF_LIMIT_FRAGS as i32,
    TableEntries = sys::PF_LIMIT_TABLE_ENTRIES as i32,
    Anchors = sys::PF_LIMIT_ANCHORS as i32,
    EthernetAnchors = sys::PF_LIMIT_ETH_ANCHORS as i32,
});

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ScrubFlags(u16);

impl ScrubFlags {
    pub const NONE: Self = Self(0);
    pub const NO_DF: Self = Self(sys::PFRULE_NODF as u16);
    pub const RANDOM_ID: Self = Self(sys::PFRULE_RANDOMID as u16);
    pub const REASSEMBLE_TCP: Self = Self(sys::PFRULE_REASSEMBLE_TCP as u16);

    pub const fn bits(self) -> u16 {
        self.0
    }

    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
}

impl std::ops::BitOr for ScrubFlags {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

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
