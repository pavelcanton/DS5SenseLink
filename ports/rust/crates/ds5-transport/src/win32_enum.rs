//! Native Windows SetupAPI & HID enumeration + passive DS5Dongle/Pico BOOTSEL detection.

use ds5_protocol::constants::{
    BT_INPUT_REPORT_SIZE, DUALSENSE_EDGE_PID, DUALSENSE_PID, FEATURE_REPORT_DS5_DONGLE_CONFIG_ID,
    FEATURE_REPORT_DS5_DONGLE_TELEMETRY_ID, FEATURE_REPORT_DS5_DONGLE_VERSION_ID, SONY_VID,
};
use serde::{Deserialize, Serialize};

use crate::error::TransportError;
use crate::types::{ConnectionMode, DeviceInfo};

pub const HID_USAGE_PAGE_GENERIC_DESKTOP: u16 = 0x01;
pub const HID_USAGE_GAMEPAD: u16 = 0x05;
/// Generous upper bound protecting against infinite enumeration loops on broken drivers (`BUG-003`).
pub const MAX_ENUMERATED_INTERFACES: u32 = 65_536;
/// Upper bound on HID feature capability descriptors protecting against malformed firmware (`PROTO-031`).
pub const MAX_HID_FEATURE_CAPS: u16 = 16_384;

const BT_PATH_MARKERS: &[&str] = &[
    "00001124-0000-1000-8000-00805f9b34fb",
    "bthenum",
    "#bth",
    "bthle",
];

const PICO_VID_MARKER: &str = "vid_2e8a";
const PICO_BOOTSEL_MARKERS: &[&str] = &[
    "vid_2e8a&pid_0003",
    "vid_2e8a&pid_000f",
    "rp2350",
    "rpi-rp2",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DongleConnectionKind {
    UsbOrDongle,
    Bluetooth,
    PicoBootsel,
    None,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DongleProbeStatus {
    pub connection_kind: DongleConnectionKind,
    pub dualsense_usb_count: usize,
    pub dualsense_bt_count: usize,
    pub pico_bootsel_detected: bool,
    pub pico_usb_detected: bool,
}

/// Decoded HID device attributes, usage, report byte lengths, and feature report IDs (`SEC-012` / `PROTO-031`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HidProbeRecord {
    pub vid: u16,
    pub pid: u16,
    pub usage_page: u16,
    pub usage: u16,
    pub input_report_len: usize,
    pub output_report_len: usize,
    pub feature_report_len: usize,
    pub product_string: Option<String>,
    pub serial_string: Option<String>,
    pub feature_report_ids: Vec<u8>,
}

/// Step outcome for `SetupDiEnumDeviceInterfaces` iteration (`BUG-003`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InterfaceEnumStep {
    Item(Option<String>),
    EndOfList,
    OsError { index: u32, code: u32, msg: String },
}

/// Injectable SetupAPI / HID enumeration backend seam for deterministic hardware-free testing (`TEST-008`).
pub trait SetupApiBackend: Send + Sync {
    fn list_interface_paths(&self, usb_device_class: bool) -> Result<Vec<String>, TransportError>;
    fn probe_hid_device(&self, path: &str) -> Option<HidProbeRecord>;
    fn removable_volume_labels(&self) -> Vec<String>;
}

pub fn infer_connection_mode(device_path: &str, input_report_len: usize) -> ConnectionMode {
    if input_report_len >= BT_INPUT_REPORT_SIZE {
        return ConnectionMode::Bluetooth;
    }
    let lower = device_path.to_ascii_lowercase();
    if BT_PATH_MARKERS.iter().any(|m| lower.contains(m)) {
        ConnectionMode::Bluetooth
    } else {
        ConnectionMode::Usb
    }
}

/// Strictly allow ONLY read-only DS5Dongle vendor feature report IDs (`0xF7`, `0xF8`, `0xF9`).
/// Flash write IDs (`0xF6`, `0xFA`, `0xFB`) are ALWAYS rejected.
pub fn is_allowed_dongle_ro_feature_id(report_id: u8) -> bool {
    matches!(
        report_id,
        FEATURE_REPORT_DS5_DONGLE_CONFIG_ID
            | FEATURE_REPORT_DS5_DONGLE_VERSION_ID
            | FEATURE_REPORT_DS5_DONGLE_TELEMETRY_ID
    )
}

pub fn has_any_dongle_ro_feature(feature_ids: &[u8]) -> bool {
    feature_ids
        .iter()
        .copied()
        .any(is_allowed_dongle_ro_feature_id)
}

pub fn is_non_sony_path(path: &str) -> bool {
    let low = path.to_ascii_lowercase();
    (low.contains("vid_") || low.contains("vid&")) && !low.contains("054c")
}

pub fn clean_utf16_buf(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .to_string()
}

/// Unpacks `SP_DEVICE_INTERFACE_DETAIL_DATA_W` 32-bit aligned words (skipping 4-byte `cbSize`) into a clean UTF-16 path.
pub fn decode_interface_detail_words(aligned_words: &[u32]) -> Option<String> {
    if aligned_words.len() <= 1 {
        return None;
    }
    let mut u16_slice = Vec::with_capacity((aligned_words.len() - 1) * 2);
    for &word in &aligned_words[1..] {
        u16_slice.push((word & 0xFFFF) as u16);
        u16_slice.push((word >> 16) as u16);
    }
    let path = clean_utf16_buf(&u16_slice);
    if path.is_empty() { None } else { Some(path) }
}

/// Iterates device interfaces up to `max_items` (`65_536`), terminating cleanly on `EndOfList`
/// (`ERROR_NO_MORE_ITEMS`) while propagating unexpected SetupAPI errors (`BUG-003`).
pub fn collect_enumerated_interface_paths<F>(
    max_items: u32,
    mut step_fn: F,
) -> Result<Vec<String>, TransportError>
where
    F: FnMut(u32) -> InterfaceEnumStep,
{
    let mut paths = Vec::new();
    for idx in 0..max_items {
        match step_fn(idx) {
            InterfaceEnumStep::Item(Some(path)) => paths.push(path),
            InterfaceEnumStep::Item(None) => {}
            InterfaceEnumStep::EndOfList => break,
            InterfaceEnumStep::OsError { index, code, msg } => {
                return Err(TransportError::Io(format!(
                    "SetupDiEnumDeviceInterfaces failed at index {index} (Win32 {code}): {msg}"
                )));
            }
        }
    }
    Ok(paths)
}

/// Collects and deduplicates Feature Report IDs across both `HidP_GetValueCaps` and `HidP_GetButtonCaps`,
/// allocating exact `NumberFeatureValueCaps` / `NumberFeatureButtonCaps` bounded by `MAX_HID_FEATURE_CAPS` (`PROTO-031`).
pub fn collect_feature_ids_with_caps<FV, FB>(
    num_value_caps: u16,
    num_button_caps: u16,
    fetch_value_ids: FV,
    fetch_button_ids: FB,
) -> Vec<u8>
where
    FV: FnOnce(u16) -> Option<Vec<u8>>,
    FB: FnOnce(u16) -> Option<Vec<u8>>,
{
    let mut ids = Vec::new();
    if num_value_caps > 0
        && num_value_caps <= MAX_HID_FEATURE_CAPS
        && let Some(v_ids) = fetch_value_ids(num_value_caps)
    {
        for id in v_ids {
            if !ids.contains(&id) {
                ids.push(id);
            }
        }
    }
    if num_button_caps > 0
        && num_button_caps <= MAX_HID_FEATURE_CAPS
        && let Some(b_ids) = fetch_button_ids(num_button_caps)
    {
        for id in b_ids {
            if !ids.contains(&id) {
                ids.push(id);
            }
        }
    }
    ids
}

pub fn classify_dongle_probe(
    hid_devices: &[DeviceInfo],
    usb_markers: &[&str],
    bootsel_volume_detected: bool,
) -> DongleProbeStatus {
    let usb_cnt = hid_devices
        .iter()
        .filter(|d| d.connection_mode == ConnectionMode::Usb)
        .count();
    let bt_cnt = hid_devices
        .iter()
        .filter(|d| d.connection_mode == ConnectionMode::Bluetooth)
        .count();
    let low_markers: Vec<String> = usb_markers.iter().map(|m| m.to_ascii_lowercase()).collect();
    let pico_usb = low_markers.iter().any(|m| m.contains(PICO_VID_MARKER));
    let pico_bootsel = bootsel_volume_detected
        || low_markers.iter().any(|m| {
            PICO_BOOTSEL_MARKERS.iter().any(|bm| m.contains(bm))
                || (m.contains(PICO_VID_MARKER) && m.contains("bootsel"))
        });

    let connection_kind = if usb_cnt > 0 {
        DongleConnectionKind::UsbOrDongle
    } else if bt_cnt > 0 {
        DongleConnectionKind::Bluetooth
    } else if pico_bootsel {
        DongleConnectionKind::PicoBootsel
    } else {
        DongleConnectionKind::None
    };

    DongleProbeStatus {
        connection_kind,
        dualsense_usb_count: usb_cnt,
        dualsense_bt_count: bt_cnt,
        pico_bootsel_detected: pico_bootsel,
        pico_usb_detected: pico_usb,
    }
}

pub fn enumerate_dualsense_with_backend(
    backend: &dyn SetupApiBackend,
) -> Result<Vec<DeviceInfo>, TransportError> {
    let paths = backend.list_interface_paths(false)?;
    let mut found = Vec::new();
    for path in paths {
        if is_non_sony_path(&path) {
            continue;
        }
        let Some(rec) = backend.probe_hid_device(&path) else {
            continue;
        };
        if rec.vid != SONY_VID || (rec.pid != DUALSENSE_PID && rec.pid != DUALSENSE_EDGE_PID) {
            continue;
        }
        if rec.usage_page != HID_USAGE_PAGE_GENERIC_DESKTOP || rec.usage != HID_USAGE_GAMEPAD {
            continue;
        }
        let default_name = if rec.pid == DUALSENSE_EDGE_PID {
            "DualSense Edge Wireless Controller"
        } else {
            "DualSense Wireless Controller"
        };
        let name = rec
            .product_string
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| default_name.to_string());
        let serial = rec.serial_string.unwrap_or_default();
        // PROTO-031: detect DS5Dongle on ANY of 0xF7 / 0xF8 / 0xF9 consistently with win32_hid.rs.
        let is_ds5_dongle = has_any_dongle_ro_feature(&rec.feature_report_ids);

        found.push(DeviceInfo {
            connection_mode: infer_connection_mode(&path, rec.input_report_len),
            path,
            vid: rec.vid,
            pid: rec.pid,
            product_name: name,
            serial,
            is_edge: rec.pid == DUALSENSE_EDGE_PID,
            is_ds5_dongle,
            firmware_version: None,
            update_version: None,
            hardware_info: None,
            build_date: None,
        });
    }

    found.sort_by(|a, b| {
        let ord_a = u8::from(a.connection_mode != ConnectionMode::Usb);
        let ord_b = u8::from(b.connection_mode != ConnectionMode::Usb);
        ord_a.cmp(&ord_b).then_with(|| {
            a.path
                .to_ascii_lowercase()
                .cmp(&b.path.to_ascii_lowercase())
        })
    });
    Ok(found)
}

pub fn probe_ds5_dongle_status_with_backend(backend: &dyn SetupApiBackend) -> DongleProbeStatus {
    let devices = enumerate_dualsense_with_backend(backend).unwrap_or_default();
    let usb_paths = backend.list_interface_paths(true).unwrap_or_default();
    let markers: Vec<String> = usb_paths
        .into_iter()
        .map(|p| p.to_ascii_lowercase())
        .filter(|low| {
            low.contains(PICO_VID_MARKER) || PICO_BOOTSEL_MARKERS.iter().any(|bm| low.contains(bm))
        })
        .collect();
    let refs: Vec<&str> = markers.iter().map(String::as_str).collect();
    let bootsel = backend.removable_volume_labels().into_iter().any(|lbl| {
        let up = lbl.trim().to_ascii_uppercase();
        up == "RPI-RP2" || up == "RP2350"
    });
    classify_dongle_probe(&devices, &refs, bootsel)
}

pub fn enumerate_dualsense_devices() -> Result<Vec<DeviceInfo>, TransportError> {
    #[cfg(windows)]
    {
        enumerate_dualsense_with_backend(&Win32SetupApiBackend)
    }
    #[cfg(not(windows))]
    {
        Ok(Vec::new())
    }
}

pub fn probe_ds5_dongle_status() -> DongleProbeStatus {
    #[cfg(windows)]
    {
        probe_ds5_dongle_status_with_backend(&Win32SetupApiBackend)
    }
    #[cfg(not(windows))]
    {
        classify_dongle_probe(&[], &[], false)
    }
}

#[cfg(windows)]
pub use win32_impl::Win32SetupApiBackend;

#[cfg(windows)]
pub(crate) fn query_hid_caps_and_usage(
    handle: windows::Win32::Foundation::HANDLE,
) -> Option<(u16, u16, usize, usize, usize)> {
    win32_impl::query_hid_caps_win32(handle)
}

#[cfg(windows)]
pub(crate) fn collect_feature_report_ids(handle: windows::Win32::Foundation::HANDLE) -> Vec<u8> {
    win32_impl::collect_feature_report_ids_win32(handle)
}

#[cfg(windows)]
mod win32_impl {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;

    use windows::Win32::Devices::DeviceAndDriverInstallation::{
        DIGCF_DEVICEINTERFACE, DIGCF_PRESENT, HDEVINFO, SP_DEVICE_INTERFACE_DATA,
        SP_DEVICE_INTERFACE_DETAIL_DATA_W, SetupDiDestroyDeviceInfoList,
        SetupDiEnumDeviceInterfaces, SetupDiGetClassDevsW, SetupDiGetDeviceInterfaceDetailW,
    };
    use windows::Win32::Devices::HumanInterfaceDevice::{
        HIDD_ATTRIBUTES, HIDP_BUTTON_CAPS, HIDP_CAPS, HIDP_STATUS_SUCCESS, HIDP_VALUE_CAPS,
        HidD_FreePreparsedData, HidD_GetAttributes, HidD_GetHidGuid, HidD_GetPreparsedData,
        HidD_GetProductString, HidD_GetSerialNumberString, HidP_Feature, HidP_GetButtonCaps,
        HidP_GetCaps, HidP_GetValueCaps, PHIDP_PREPARSED_DATA,
    };
    use windows::Win32::Foundation::{CloseHandle, ERROR_NO_MORE_ITEMS, GetLastError, HANDLE};
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE, GetDriveTypeW,
        GetLogicalDrives, GetVolumeInformationW, OPEN_EXISTING,
    };
    use windows::Win32::System::Diagnostics::Debug::{
        SEM_FAILCRITICALERRORS, SEM_NOOPENFILEERRORBOX, SetThreadErrorMode, THREAD_ERROR_MODE,
    };
    use windows::core::{GUID, PCWSTR};

    use super::*;

    const DRIVE_REMOVABLE: u32 = 2;
    const GUID_USB_DEVICE: GUID = GUID::from_u128(0xA5DCBF10_6530_11D2_901F_00C04FB951ED);

    struct DevInfoGuard(HDEVINFO);
    impl Drop for DevInfoGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                // SAFETY: [WAIVER-002] `self.0` was returned by `SetupDiGetClassDevsW` and is destroyed once.
                let _ = unsafe { SetupDiDestroyDeviceInfoList(self.0) };
            }
        }
    }

    struct PreparsedGuard(PHIDP_PREPARSED_DATA);
    impl Drop for PreparsedGuard {
        fn drop(&mut self) {
            if self.0.0 != 0 {
                // SAFETY: [WAIVER-002] `self.0` was allocated by `HidD_GetPreparsedData` and is freed once.
                let _ = unsafe { HidD_FreePreparsedData(self.0) };
            }
        }
    }

    fn wide_nul(s: &str) -> Vec<u16> {
        let mut v: Vec<u16> = std::ffi::OsStr::new(s).encode_wide().collect();
        v.push(0);
        v
    }

    pub(crate) fn query_hid_caps_win32(handle: HANDLE) -> Option<(u16, u16, usize, usize, usize)> {
        let mut preparsed = PHIDP_PREPARSED_DATA::default();
        // SAFETY: [WAIVER-002] `handle` is an open HID handle and `preparsed` is writable stack storage.
        if unsafe { HidD_GetPreparsedData(handle, &mut preparsed) } == 0 || preparsed.0 == 0 {
            return None;
        }
        let _guard = PreparsedGuard(preparsed);
        let mut caps = HIDP_CAPS::default();
        // SAFETY: [WAIVER-002] `preparsed` is valid while `_guard` is alive and `caps` is writable.
        if unsafe { HidP_GetCaps(preparsed, &mut caps) } != HIDP_STATUS_SUCCESS {
            return None;
        }
        Some((
            caps.UsagePage,
            caps.Usage,
            usize::from(caps.InputReportByteLength),
            usize::from(caps.OutputReportByteLength),
            usize::from(caps.FeatureReportByteLength),
        ))
    }

    pub(crate) fn collect_feature_report_ids_win32(handle: HANDLE) -> Vec<u8> {
        let mut preparsed = PHIDP_PREPARSED_DATA::default();
        // SAFETY: [WAIVER-002] `handle` is an open HID handle and `preparsed` is writable stack storage.
        if unsafe { HidD_GetPreparsedData(handle, &mut preparsed) } == 0 || preparsed.0 == 0 {
            return Vec::new();
        }
        let _guard = PreparsedGuard(preparsed);
        let mut caps = HIDP_CAPS::default();
        // SAFETY: [WAIVER-002] `preparsed` is valid while `_guard` is alive.
        if unsafe { HidP_GetCaps(preparsed, &mut caps) } != HIDP_STATUS_SUCCESS {
            return Vec::new();
        }
        collect_feature_ids_with_caps(
            caps.NumberFeatureValueCaps,
            caps.NumberFeatureButtonCaps,
            |mut len| {
                let mut val_caps = vec![HIDP_VALUE_CAPS::default(); usize::from(len)];
                // SAFETY: [WAIVER-002] `val_caps` has exact capacity `len` and `preparsed` is live.
                let st = unsafe {
                    HidP_GetValueCaps(HidP_Feature, val_caps.as_mut_ptr(), &mut len, preparsed)
                };
                (st == HIDP_STATUS_SUCCESS).then(|| {
                    val_caps[..usize::from(len).min(val_caps.len())]
                        .iter()
                        .map(|vc| vc.ReportID)
                        .collect()
                })
            },
            |mut len| {
                let mut btn_caps = vec![HIDP_BUTTON_CAPS::default(); usize::from(len)];
                // SAFETY: [WAIVER-002] `btn_caps` has exact capacity `len` and `preparsed` is live.
                let st = unsafe {
                    HidP_GetButtonCaps(HidP_Feature, btn_caps.as_mut_ptr(), &mut len, preparsed)
                };
                (st == HIDP_STATUS_SUCCESS).then(|| {
                    btn_caps[..usize::from(len).min(btn_caps.len())]
                        .iter()
                        .map(|bc| bc.ReportID)
                        .collect()
                })
            },
        )
    }

    fn extract_interface_path(dev_info: HDEVINFO, iface: &SP_DEVICE_INTERFACE_DATA) -> Option<String> {
        let mut needed: u32 = 0;
        // SAFETY: [WAIVER-002] Standard 2-call SetupDiGetDeviceInterfaceDetailW required-size probe.
        let _ = unsafe {
            SetupDiGetDeviceInterfaceDetailW(dev_info, iface, None, 0, Some(&mut needed), None)
        };
        let header_size = std::mem::size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>();
        if (needed as usize) < header_size || (needed as usize) > 4096 {
            return None;
        }
        let mut aligned_buf = vec![0u32; (needed as usize).div_ceil(std::mem::size_of::<u32>())];
        aligned_buf[0] = header_size as u32;
        // SAFETY: [WAIVER-002] `aligned_buf` is 4-byte aligned, `>= needed` bytes, with valid `cbSize` prefix.
        let ok = unsafe {
            SetupDiGetDeviceInterfaceDetailW(
                dev_info,
                iface,
                Some(aligned_buf.as_mut_ptr().cast::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>()),
                needed,
                None,
                None,
            )
        };
        ok.ok().and_then(|()| decode_interface_detail_words(&aligned_buf))
    }

    #[derive(Debug, Clone, Copy, Default)]
    pub struct Win32SetupApiBackend;

    impl SetupApiBackend for Win32SetupApiBackend {
        fn list_interface_paths(&self, usb_device_class: bool) -> Result<Vec<String>, TransportError> {
            let class_guid = if usb_device_class {
                GUID_USB_DEVICE
            } else {
                // SAFETY: [WAIVER-002] Returns the static Windows HID device interface class GUID.
                unsafe { HidD_GetHidGuid() }
            };
            // SAFETY: [WAIVER-002] Valid GUID pointer; returned handle is wrapped immediately in `DevInfoGuard`.
            let dev_info = unsafe {
                SetupDiGetClassDevsW(
                    Some(&class_guid),
                    None,
                    None,
                    DIGCF_PRESENT | DIGCF_DEVICEINTERFACE,
                )
            }
            .map_err(|e| TransportError::Io(format!("SetupDiGetClassDevsW failed: {e}")))?;
            if dev_info.is_invalid() {
                return Err(TransportError::Io("SetupDiGetClassDevsW invalid handle".into()));
            }
            let _guard = DevInfoGuard(dev_info);
            collect_enumerated_interface_paths(MAX_ENUMERATED_INTERFACES, |idx| {
                let mut iface = SP_DEVICE_INTERFACE_DATA {
                    cbSize: std::mem::size_of::<SP_DEVICE_INTERFACE_DATA>() as u32,
                    ..Default::default()
                };
                // SAFETY: [WAIVER-002] `dev_info` is live inside `_guard` and `iface.cbSize` is initialized.
                match unsafe { SetupDiEnumDeviceInterfaces(dev_info, None, &class_guid, idx, &mut iface) } {
                    Ok(()) => InterfaceEnumStep::Item(extract_interface_path(dev_info, &iface)),
                    Err(e) => {
                        // SAFETY: [WAIVER-002] Reading immediate thread-local Win32 error after SetupDiEnumDeviceInterfaces.
                        let last_err = unsafe { GetLastError() };
                        if last_err == ERROR_NO_MORE_ITEMS {
                            InterfaceEnumStep::EndOfList
                        } else {
                            InterfaceEnumStep::OsError {
                                index: idx,
                                code: last_err.0,
                                msg: e.to_string(),
                            }
                        }
                    }
                }
            })
        }

        fn probe_hid_device(&self, path: &str) -> Option<HidProbeRecord> {
            if path.contains('\0') {
                return None;
            }
            let wide = wide_nul(path);
            // SAFETY: [WAIVER-002] `wide` is NUL-terminated UTF-16; `dwDesiredAccess = 0` queries metadata only.
            let handle = unsafe {
                CreateFileW(
                    PCWSTR(wide.as_ptr()),
                    0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    None,
                    OPEN_EXISTING,
                    FILE_FLAGS_AND_ATTRIBUTES(0),
                    None,
                )
            }
            .ok()?;

            let record = (|| {
                let mut attrs = HIDD_ATTRIBUTES {
                    Size: std::mem::size_of::<HIDD_ATTRIBUTES>() as u32,
                    ..Default::default()
                };
                // SAFETY: [WAIVER-002] `handle` is open and `attrs.Size` is initialized.
                if unsafe { HidD_GetAttributes(handle, &mut attrs) } == 0 {
                    return None;
                }
                let (usage_page, usage, in_len, out_len, feat_len) = query_hid_caps_win32(handle)?;
                let mut str_buf = [0u16; 128];
                // SAFETY: [WAIVER-002] `str_buf` is writable 256-byte UTF-16 stack buffer.
                let prod_ok = unsafe {
                    HidD_GetProductString(handle, str_buf.as_mut_ptr().cast::<c_void>(), 256)
                };
                let product_string = (prod_ok != 0).then(|| clean_utf16_buf(&str_buf));
                str_buf.fill(0);
                // SAFETY: [WAIVER-002] `str_buf` is writable 256-byte UTF-16 stack buffer.
                let ser_ok = unsafe {
                    HidD_GetSerialNumberString(handle, str_buf.as_mut_ptr().cast::<c_void>(), 256)
                };
                let serial_string = (ser_ok != 0).then(|| clean_utf16_buf(&str_buf));
                Some(HidProbeRecord {
                    vid: attrs.VendorID,
                    pid: attrs.ProductID,
                    usage_page,
                    usage,
                    input_report_len: in_len,
                    output_report_len: out_len,
                    feature_report_len: feat_len,
                    product_string,
                    serial_string,
                    feature_report_ids: collect_feature_report_ids_win32(handle),
                })
            })();
            // SAFETY: [WAIVER-002] `handle` was opened by `CreateFileW` above and is closed once.
            let _ = unsafe { CloseHandle(handle) };
            record
        }

        fn removable_volume_labels(&self) -> Vec<String> {
            let mut prev_mode = THREAD_ERROR_MODE(0);
            // SAFETY: [WAIVER-002] Temporarily suppresses removable-drive popups; restored before return.
            let mode_set = unsafe {
                SetThreadErrorMode(
                    SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX,
                    Some(&mut prev_mode),
                )
                .is_ok()
            };
            let mut labels = Vec::new();
            // SAFETY: [WAIVER-002] Read-only bitmask query of mounted logical drives.
            let mask = unsafe { GetLogicalDrives() };
            for idx in 0..26u32 {
                if (mask & (1u32 << idx)) == 0 {
                    continue;
                }
                let root = wide_nul(&format!("{}:\\", char::from(b'A' + idx as u8)));
                // SAFETY: [WAIVER-002] `root` is NUL-terminated UTF-16 drive root.
                if unsafe { GetDriveTypeW(PCWSTR(root.as_ptr())) } == DRIVE_REMOVABLE {
                    let mut vol_name = [0u16; 64];
                    // SAFETY: [WAIVER-002] `root` is NUL-terminated and `vol_name` is writable UTF-16 buffer.
                    if unsafe {
                        GetVolumeInformationW(PCWSTR(root.as_ptr()), Some(&mut vol_name), None, None, None, None)
                    }
                    .is_ok()
                    {
                        labels.push(clean_utf16_buf(&vol_name));
                    }
                }
            }
            if mode_set {
                // SAFETY: [WAIVER-002] Restores previous thread error mode saved above.
                let _ = unsafe { SetThreadErrorMode(prev_mode, None) };
            }
            labels
        }
    }
}
