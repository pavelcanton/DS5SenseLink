//! Programmatic Bluetooth ACL disconnect via Win32 `IOCTL_BTH_DISCONNECT_DEVICE` (`0x0041_000C`)
//! and Zero-PII Bluetooth MAC packing/masking helpers (strictly Zero-Unpair & Zero-PII).

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Win32 Bluetooth ACL disconnect IOCTL (`CTL_CODE(FILE_DEVICE_BLUETOOTH, 3, METHOD_BUFFERED, FILE_ANY_ACCESS)`).
/// Drops ONLY the active Bluetooth ACL link without unpairing the controller.
pub const IOCTL_BTH_DISCONNECT_DEVICE: u32 = 0x0041_000C;

/// Maximum 48-bit Bluetooth address value (`FF:FF:FF:FF:FF:FF`, reserved broadcast).
const MAX_BTH_ADDR_48BIT: u64 = 0x0000_FFFF_FFFF_FFFF;

/// Safety cap on enumerated local Bluetooth radios protecting against broken drivers.
const MAX_ENUMERATED_BT_RADIOS: usize = 64;

/// Deterministic locally-administered unicast test MAC (`02:11:22:33:44:55`) for `MockTransport`.
pub const SYNTHETIC_MOCK_BT_MAC_BYTES: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];

/// Packed 48-bit Windows `BTH_ADDR` matching [`SYNTHETIC_MOCK_BT_MAC_BYTES`].
pub const SYNTHETIC_MOCK_BTH_ADDR: u64 = 0x0000_0211_2233_4455;

/// Redacted placeholder returned when masking an invalid or absent Bluetooth MAC.
pub const REDACTED_BT_MAC: &str = "**:**:**:**:**:**";

pub type RawBtHandle = isize;

pub const WIN32_BT_ERROR_FILE_NOT_FOUND: u32 = 2;
pub const WIN32_BT_ERROR_ACCESS_DENIED: u32 = 5;
pub const WIN32_BT_ERROR_GEN_FAILURE: u32 = 31;
pub const WIN32_BT_ERROR_NO_MORE_ITEMS: u32 = 259;
pub const WIN32_BT_ERROR_NO_SUCH_DEVICE: u32 = 433;
pub const WIN32_BT_ERROR_SERVICE_NOT_ACTIVE: u32 = 1062;
pub const WIN32_BT_ERROR_DEVICE_NOT_CONNECTED: u32 = 1167;
pub const WIN32_BT_ERROR_NOT_FOUND: u32 = 1168;
pub const WIN32_BT_ERROR_NOT_CONNECTED: u32 = 2250;

/// Returns `true` when `mac` is a usable non-reserved 6-byte Bluetooth MAC
/// (rejects all-zero `00:00:00:00:00:00` and broadcast `FF:FF:FF:FF:FF:FF`).
pub const fn is_valid_bt_mac_bytes(mac: [u8; 6]) -> bool {
    let all_zero = mac[0] == 0x00
        && mac[1] == 0x00
        && mac[2] == 0x00
        && mac[3] == 0x00
        && mac[4] == 0x00
        && mac[5] == 0x00;
    let all_ff = mac[0] == 0xFF
        && mac[1] == 0xFF
        && mac[2] == 0xFF
        && mac[3] == 0xFF
        && mac[4] == 0xFF
        && mac[5] == 0xFF;
    !all_zero && !all_ff
}

/// Returns `true` when `bth_addr` fits in 48 bits and is neither all-zero nor broadcast.
pub const fn is_valid_bth_addr(bth_addr: u64) -> bool {
    bth_addr != 0 && bth_addr < MAX_BTH_ADDR_48BIT
}

/// Packs canonical OUI-first 6-byte MAC (`[b0, b1, b2, b3, b4, b5]` for `b0:b1:b2:b3:b4:b5`)
/// into a 48-bit Windows `BTH_ADDR` (`u64`), rejecting all-zero and broadcast MACs.
pub const fn pack_bt_mac_to_bth_addr(mac: [u8; 6]) -> Option<u64> {
    if !is_valid_bt_mac_bytes(mac) {
        return None;
    }
    Some(
        ((mac[0] as u64) << 40)
            | ((mac[1] as u64) << 32)
            | ((mac[2] as u64) << 24)
            | ((mac[3] as u64) << 16)
            | ((mac[4] as u64) << 8)
            | (mac[5] as u64),
    )
}

/// Unpacks a validated 48-bit Windows `BTH_ADDR` (`u64`) into canonical OUI-first bytes,
/// returning `None` for out-of-range (>48-bit), all-zero, or broadcast addresses.
pub const fn unpack_bth_addr_to_bt_mac(bth_addr: u64) -> Option<[u8; 6]> {
    if !is_valid_bth_addr(bth_addr) {
        return None;
    }
    Some([
        ((bth_addr >> 40) & 0xFF) as u8,
        ((bth_addr >> 32) & 0xFF) as u8,
        ((bth_addr >> 24) & 0xFF) as u8,
        ((bth_addr >> 16) & 0xFF) as u8,
        ((bth_addr >> 8) & 0xFF) as u8,
        (bth_addr & 0xFF) as u8,
    ])
}

/// Parses a strict `AA:BB:CC:DD:EE:FF` Bluetooth MAC string (e.g. from `PairingInfo::mac_address`)
/// into canonical OUI-first `[u8; 6]` bytes, rejecting malformed, all-zero, and broadcast MACs.
pub fn parse_bt_mac_str(mac: &str) -> Option<[u8; 6]> {
    let raw = mac.as_bytes();
    if raw.len() != 17 {
        return None;
    }
    let mut out = [0u8; 6];
    for (idx, dst) in out.iter_mut().enumerate() {
        let off = idx * 3;
        if idx > 0 && raw[off - 1] != b':' {
            return None;
        }
        let hi = hex_nibble(raw[off])?;
        let lo = hex_nibble(raw[off + 1])?;
        *dst = (hi << 4) | lo;
    }
    is_valid_bt_mac_bytes(out).then_some(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'A'..=b'F' => Some(b - b'A' + 10),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

/// Masks a 6-byte Bluetooth MAC to its OUI prefix (`AA:BB:CC:**:**:**`) for Zero-PII display/logging.
pub fn mask_bt_mac_bytes(mac: [u8; 6]) -> String {
    if !is_valid_bt_mac_bytes(mac) {
        return REDACTED_BT_MAC.to_string();
    }
    format!("{:02X}:{:02X}:{:02X}:**:**:**", mac[0], mac[1], mac[2])
}

/// Masks a 48-bit Windows `BTH_ADDR` to its OUI prefix (`AA:BB:CC:**:**:**`) or `**:**:**:**:**:**`.
pub fn mask_bth_addr(bth_addr: u64) -> String {
    unpack_bth_addr_to_bt_mac(bth_addr)
        .map(mask_bt_mac_bytes)
        .unwrap_or_else(|| REDACTED_BT_MAC.to_string())
}

/// Successful Bluetooth ACL disconnect summary (Zero-PII: never contains the full MAC).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BtDisconnectOutcome {
    /// Zero-PII OUI-masked Bluetooth MAC (`AA:BB:CC:**:**:**`).
    pub masked_mac: String,
    /// Number of local Bluetooth radios queried before ACL disconnect succeeded.
    pub radios_tried: usize,
}

/// Classified failure modes for programmatic Bluetooth ACL disconnect (Zero-PII).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum BtDisconnectError {
    #[error("invalid or reserved Bluetooth MAC address")]
    InvalidAddress,

    #[error("no local Bluetooth radio found")]
    NoBluetoothRadio,

    #[error(
        "access denied disconnecting Bluetooth ACL link for {masked_mac} after {radios_tried} radio(s)"
    )]
    AccessDenied {
        masked_mac: String,
        radios_tried: usize,
    },

    #[error(
        "Bluetooth device {masked_mac} is not connected across {radios_tried} radio(s)"
    )]
    NotConnected {
        masked_mac: String,
        radios_tried: usize,
    },

    #[error("Bluetooth ACL disconnect requires Windows")]
    UnsupportedPlatform,

    #[error(
        "Bluetooth ACL disconnect failed for {masked_mac} after {radios_tried} radio(s) (Win32 error {os_error})"
    )]
    Io {
        masked_mac: String,
        radios_tried: usize,
        os_error: u32,
    },
}

/// Injectable Bluetooth ACL disconnect backend (strictly `IOCTL_BTH_DISCONNECT_DEVICE`,
/// never unpairs controllers).
pub trait BtDisconnectBackend: Send + Sync {
    /// Cleanly drops the Bluetooth ACL link for `bth_addr` (48-bit Windows `BTH_ADDR`)
    /// without unpairing the device from Windows.
    fn disconnect_bt_device(
        &self,
        bth_addr: u64,
    ) -> Result<BtDisconnectOutcome, BtDisconnectError>;
}

/// Narrow OS abstraction seam for Bluetooth radio enumeration and `IOCTL_BTH_DISCONNECT_DEVICE`
/// (`TEST-008`). Strictly excludes any device-removal/unpair operations.
pub trait BtRadioOsOps: Send + Sync {
    fn find_first_radio(&self) -> Result<(RawBtHandle, RawBtHandle), u32>;
    fn find_next_radio(&self, find_handle: RawBtHandle) -> Result<Option<RawBtHandle>, u32>;
    fn close_radio_find(&self, find_handle: RawBtHandle);
    fn ioctl_disconnect_device(
        &self,
        radio_handle: RawBtHandle,
        bth_addr_le: &[u8; 8],
    ) -> Result<(), u32>;
    fn close_radio_handle(&self, radio_handle: RawBtHandle);
}

const fn is_valid_raw_handle(handle: RawBtHandle) -> bool {
    handle != 0 && handle != -1
}

const fn is_no_radio_error(win32_err: u32) -> bool {
    matches!(
        win32_err,
        WIN32_BT_ERROR_NO_MORE_ITEMS
            | WIN32_BT_ERROR_FILE_NOT_FOUND
            | WIN32_BT_ERROR_NO_SUCH_DEVICE
            | WIN32_BT_ERROR_SERVICE_NOT_ACTIVE
            | WIN32_BT_ERROR_DEVICE_NOT_CONNECTED
            | WIN32_BT_ERROR_NOT_FOUND
    )
}

const fn is_not_connected_error(win32_err: u32) -> bool {
    matches!(
        win32_err,
        WIN32_BT_ERROR_DEVICE_NOT_CONNECTED
            | WIN32_BT_ERROR_NOT_FOUND
            | WIN32_BT_ERROR_FILE_NOT_FOUND
            | WIN32_BT_ERROR_NO_SUCH_DEVICE
            | WIN32_BT_ERROR_NOT_CONNECTED
    )
}

struct OwnedRadioFind<'a> {
    ops: &'a dyn BtRadioOsOps,
    handle: Option<RawBtHandle>,
}

impl<'a> OwnedRadioFind<'a> {
    fn new(ops: &'a dyn BtRadioOsOps, handle: RawBtHandle) -> Self {
        Self {
            ops,
            handle: is_valid_raw_handle(handle).then_some(handle),
        }
    }

    fn raw(&self) -> RawBtHandle {
        self.handle.unwrap_or(0)
    }
}

impl Drop for OwnedRadioFind<'_> {
    fn drop(&mut self) {
        if let Some(h) = self.handle.take() {
            self.ops.close_radio_find(h);
        }
    }
}

struct OwnedRadioHandle<'a> {
    ops: &'a dyn BtRadioOsOps,
    handle: Option<RawBtHandle>,
}

impl<'a> OwnedRadioHandle<'a> {
    fn new(ops: &'a dyn BtRadioOsOps, handle: RawBtHandle) -> Self {
        Self {
            ops,
            handle: is_valid_raw_handle(handle).then_some(handle),
        }
    }

    fn raw(&self) -> RawBtHandle {
        self.handle.unwrap_or(0)
    }
}

impl Drop for OwnedRadioHandle<'_> {
    fn drop(&mut self) {
        if let Some(h) = self.handle.take() {
            self.ops.close_radio_handle(h);
        }
    }
}

/// Executes `IOCTL_BTH_DISCONNECT_DEVICE` across all local Bluetooth radios exposed by `ops`,
/// guaranteeing RAII cleanup of every `HBLUETOOTH_RADIO_FIND` and radio `HANDLE`.
pub fn disconnect_bt_device_with_ops(
    ops: &dyn BtRadioOsOps,
    bth_addr: u64,
) -> Result<BtDisconnectOutcome, BtDisconnectError> {
    let Some(mac_bytes) = unpack_bth_addr_to_bt_mac(bth_addr) else {
        return Err(BtDisconnectError::InvalidAddress);
    };
    let masked_mac = mask_bt_mac_bytes(mac_bytes);
    let bth_addr_le = bth_addr.to_le_bytes();

    let (find_raw, first_radio_raw) = match ops.find_first_radio() {
        Ok(pair) => pair,
        Err(WIN32_BT_ERROR_ACCESS_DENIED) => {
            return Err(BtDisconnectError::AccessDenied {
                masked_mac,
                radios_tried: 0,
            });
        }
        Err(code) if is_no_radio_error(code) => {
            return Err(BtDisconnectError::NoBluetoothRadio);
        }
        Err(os_error) => {
            return Err(BtDisconnectError::Io {
                masked_mac,
                radios_tried: 0,
                os_error,
            });
        }
    };

    let first_guard = is_valid_raw_handle(first_radio_raw)
        .then(|| OwnedRadioHandle::new(ops, first_radio_raw));
    if !is_valid_raw_handle(find_raw) {
        // `first_guard` drops automatically here, closing any stray radio handle.
        drop(first_guard);
        return Err(BtDisconnectError::NoBluetoothRadio);
    }
    let find_guard = OwnedRadioFind::new(ops, find_raw);

    let mut current_radio = first_guard;
    let mut radios_tried: usize = 0;
    let mut saw_access_denied = false;
    let mut other_os_error: Option<u32> = None;

    while let Some(radio_guard) = current_radio.take() {
        if radios_tried >= MAX_ENUMERATED_BT_RADIOS {
            drop(radio_guard);
            break;
        }
        radios_tried += 1;
        let ioctl_res = ops.ioctl_disconnect_device(radio_guard.raw(), &bth_addr_le);
        // Close this radio handle immediately before querying the next radio or returning.
        drop(radio_guard);

        match ioctl_res {
            Ok(()) => {
                return Ok(BtDisconnectOutcome {
                    masked_mac,
                    radios_tried,
                });
            }
            Err(WIN32_BT_ERROR_ACCESS_DENIED) => {
                saw_access_denied = true;
            }
            Err(code) if is_not_connected_error(code) => {}
            Err(code) => {
                if other_os_error.is_none() {
                    other_os_error = Some(code);
                }
            }
        }

        if radios_tried >= MAX_ENUMERATED_BT_RADIOS {
            break;
        }

        match ops.find_next_radio(find_guard.raw()) {
            Ok(Some(next_raw)) if is_valid_raw_handle(next_raw) => {
                current_radio = Some(OwnedRadioHandle::new(ops, next_raw));
            }
            Ok(Some(_) | None) => break,
            Err(WIN32_BT_ERROR_NO_MORE_ITEMS) => break,
            Err(WIN32_BT_ERROR_ACCESS_DENIED) => {
                saw_access_denied = true;
                break;
            }
            Err(code) => {
                if other_os_error.is_none() {
                    other_os_error = Some(code);
                }
                break;
            }
        }
    }

    if radios_tried == 0 {
        if saw_access_denied {
            return Err(BtDisconnectError::AccessDenied {
                masked_mac,
                radios_tried: 0,
            });
        }
        if let Some(os_error) = other_os_error {
            return Err(BtDisconnectError::Io {
                masked_mac,
                radios_tried: 0,
                os_error,
            });
        }
        return Err(BtDisconnectError::NoBluetoothRadio);
    }

    if saw_access_denied {
        Err(BtDisconnectError::AccessDenied {
            masked_mac,
            radios_tried,
        })
    } else if let Some(os_error) = other_os_error {
        Err(BtDisconnectError::Io {
            masked_mac,
            radios_tried,
            os_error,
        })
    } else {
        Err(BtDisconnectError::NotConnected {
            masked_mac,
            radios_tried,
        })
    }
}

/// Native Win32 Bluetooth ACL disconnect backend using `BluetoothFindFirstRadio`,
/// `BluetoothFindNextRadio`, `BluetoothFindRadioClose`, and `DeviceIoControl` with
/// `IOCTL_BTH_DISCONNECT_DEVICE` (`0x0041_000C`). Never unpairs controllers.
#[derive(Debug, Clone, Copy, Default)]
pub struct Win32BtDisconnectBackend;

impl Win32BtDisconnectBackend {
    pub const fn new() -> Self {
        Self
    }
}

impl BtDisconnectBackend for Win32BtDisconnectBackend {
    fn disconnect_bt_device(
        &self,
        bth_addr: u64,
    ) -> Result<BtDisconnectOutcome, BtDisconnectError> {
        #[cfg(windows)]
        {
            disconnect_bt_device_with_ops(&win32_bt::Win32BtRadioOsOps, bth_addr)
        }
        #[cfg(not(windows))]
        {
            if unpack_bth_addr_to_bt_mac(bth_addr).is_none() {
                return Err(BtDisconnectError::InvalidAddress);
            }
            Err(BtDisconnectError::UnsupportedPlatform)
        }
    }
}

#[cfg(windows)]
mod win32_bt {
    use std::ffi::c_void;

    use windows::Win32::Devices::Bluetooth::{
        BLUETOOTH_FIND_RADIO_PARAMS, BluetoothFindFirstRadio, BluetoothFindNextRadio,
        BluetoothFindRadioClose, HBLUETOOTH_RADIO_FIND,
    };
    use windows::Win32::Foundation::{CloseHandle, GetLastError, HANDLE};
    use windows::Win32::System::IO::DeviceIoControl;

    use super::{
        BtRadioOsOps, IOCTL_BTH_DISCONNECT_DEVICE, RawBtHandle, WIN32_BT_ERROR_GEN_FAILURE,
        WIN32_BT_ERROR_NO_MORE_ITEMS, is_valid_raw_handle,
    };

    fn to_handle(raw: RawBtHandle) -> HANDLE {
        HANDLE(raw as *mut c_void)
    }

    fn to_find_handle(raw: RawBtHandle) -> HBLUETOOTH_RADIO_FIND {
        HBLUETOOTH_RADIO_FIND(raw as *mut c_void)
    }

    fn decode_win32_err(e: &windows::core::Error, last_err: u32) -> u32 {
        if last_err != 0 {
            return last_err;
        }
        let hr = e.code().0 as u32;
        if (hr & 0xFFFF_0000) == 0x8007_0000 {
            (hr & 0xFFFF).max(1)
        } else if hr != 0 {
            hr
        } else {
            WIN32_BT_ERROR_GEN_FAILURE
        }
    }

    struct Win32HandleGuard(HANDLE);

    impl Win32HandleGuard {
        fn into_raw(mut self) -> RawBtHandle {
            let raw = self.0.0 as RawBtHandle;
            self.0 = HANDLE::default();
            raw
        }
    }

    impl Drop for Win32HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                // SAFETY: [WAIVER-002] Closing an owned local Bluetooth radio handle once.
                let _ = unsafe { CloseHandle(self.0) };
            }
        }
    }

    struct Win32RadioFindGuard(HBLUETOOTH_RADIO_FIND);

    impl Win32RadioFindGuard {
        fn into_raw(mut self) -> RawBtHandle {
            let raw = self.0.0 as RawBtHandle;
            self.0 = HBLUETOOTH_RADIO_FIND::default();
            raw
        }
    }

    impl Drop for Win32RadioFindGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                // SAFETY: [WAIVER-002] Closing an owned `HBLUETOOTH_RADIO_FIND` enumerator once.
                let _ = unsafe { BluetoothFindRadioClose(self.0) };
            }
        }
    }

    #[derive(Debug, Clone, Copy, Default)]
    pub(super) struct Win32BtRadioOsOps;

    impl BtRadioOsOps for Win32BtRadioOsOps {
        fn find_first_radio(&self) -> Result<(RawBtHandle, RawBtHandle), u32> {
            let params = BLUETOOTH_FIND_RADIO_PARAMS {
                dwSize: std::mem::size_of::<BLUETOOTH_FIND_RADIO_PARAMS>() as u32,
            };
            let mut radio = HANDLE::default();
            // SAFETY: [WAIVER-002] `params.dwSize` is initialized and `radio` is writable stack storage.
            let res = unsafe { BluetoothFindFirstRadio(&params, &mut radio) };
            let radio_guard = Win32HandleGuard(radio);
            match res {
                Ok(find_h) => {
                    let find_guard = Win32RadioFindGuard(find_h);
                    if find_h.is_invalid() {
                        return Err(WIN32_BT_ERROR_NO_MORE_ITEMS);
                    }
                    Ok((find_guard.into_raw(), radio_guard.into_raw()))
                }
                Err(e) => {
                    // SAFETY: [WAIVER-002] Reading thread-local Win32 error before `radio_guard` drops.
                    let last = unsafe { GetLastError().0 };
                    Err(decode_win32_err(&e, last))
                }
            }
        }

        fn find_next_radio(&self, find_handle: RawBtHandle) -> Result<Option<RawBtHandle>, u32> {
            if !is_valid_raw_handle(find_handle) {
                return Ok(None);
            }
            let mut radio = HANDLE::default();
            // SAFETY: [WAIVER-002] `find_handle` is a live `HBLUETOOTH_RADIO_FIND` and `radio` is writable stack storage.
            let res = unsafe { BluetoothFindNextRadio(to_find_handle(find_handle), &mut radio) };
            let radio_guard = Win32HandleGuard(radio);
            match res {
                Ok(()) => {
                    if radio.is_invalid() {
                        Ok(None)
                    } else {
                        Ok(Some(radio_guard.into_raw()))
                    }
                }
                Err(e) => {
                    // SAFETY: [WAIVER-002] Reading thread-local Win32 error before `radio_guard` drops.
                    let last = unsafe { GetLastError().0 };
                    let code = decode_win32_err(&e, last);
                    if code == WIN32_BT_ERROR_NO_MORE_ITEMS {
                        Ok(None)
                    } else {
                        Err(code)
                    }
                }
            }
        }

        fn close_radio_find(&self, find_handle: RawBtHandle) {
            if is_valid_raw_handle(find_handle) {
                // SAFETY: [WAIVER-002] Closing an owned `HBLUETOOTH_RADIO_FIND` handle once.
                let _ = unsafe { BluetoothFindRadioClose(to_find_handle(find_handle)) };
            }
        }

        fn ioctl_disconnect_device(
            &self,
            radio_handle: RawBtHandle,
            bth_addr_le: &[u8; 8],
        ) -> Result<(), u32> {
            let mut bytes_returned: u32 = 0;
            // SAFETY: [WAIVER-002] `radio_handle` is an open local Bluetooth radio handle,
            // `bth_addr_le` is a valid 8-byte `BTH_ADDR` input buffer, and `bytes_returned` is
            // writable stack storage for synchronous `DeviceIoControl`.
            let res = unsafe {
                DeviceIoControl(
                    to_handle(radio_handle),
                    IOCTL_BTH_DISCONNECT_DEVICE,
                    Some(bth_addr_le.as_ptr().cast::<c_void>()),
                    std::mem::size_of::<[u8; 8]>() as u32,
                    None,
                    0,
                    Some(&mut bytes_returned),
                    None,
                )
            };
            match res {
                Ok(()) => Ok(()),
                Err(e) => {
                    // SAFETY: [WAIVER-002] Reading immediate thread-local Win32 error after DeviceIoControl.
                    let last = unsafe { GetLastError().0 };
                    Err(decode_win32_err(&e, last))
                }
            }
        }

        fn close_radio_handle(&self, radio_handle: RawBtHandle) {
            if is_valid_raw_handle(radio_handle) {
                // SAFETY: [WAIVER-002] Closing an owned local Bluetooth radio handle once.
                let _ = unsafe { CloseHandle(to_handle(radio_handle)) };
            }
        }
    }
}
