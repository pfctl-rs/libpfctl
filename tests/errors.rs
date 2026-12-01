use libpfctl::{Error, SyncookiesMode, ffi as sys};
use std::error::Error as _;
use std::ffi::CString;
use std::io;

#[test]
fn io_error_display_and_source() {
    let error = Error::from(io::Error::from_raw_os_error(libc::EINVAL));
    assert!(error.to_string().contains("libpfctl operation failed"));
    assert!(error.source().is_some());
}

#[test]
fn nul_error_display_and_source() {
    let error = Error::from(CString::new(b"a\0b").unwrap_err());
    assert!(error.to_string().contains("interior NUL"));
    assert!(error.source().is_some());
}

#[test]
fn syncookies_modes_round_trip_and_reject_invalid_values() {
    for mode in [
        SyncookiesMode::Never,
        SyncookiesMode::Always,
        SyncookiesMode::Adaptive,
    ] {
        let raw: sys::pfctl_syncookies_mode = mode.into();
        assert_eq!(SyncookiesMode::try_from(raw).unwrap(), mode);
    }
    let error = SyncookiesMode::try_from(255).unwrap_err();
    assert!(matches!(error, Error::InvalidSyncookiesMode(_)));
    assert!(error.to_string().contains("invalid syncookies mode"));
    assert!(error.source().is_none());
}
