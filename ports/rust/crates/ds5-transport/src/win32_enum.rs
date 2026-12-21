//! Native Windows SetupAPI & HID enumeration + passive DS5Dongle/Pico BOOTSEL detection.

use ds5_protocol::constants::{
    BT_INPUT_REPORT_SIZE, DUALSENSE_EDGE_PID, DUALSENSE_PID, FEATURE_REPORT_DS5_DONGLE_CONFIG_ID,
    FEATURE_REPORT_DS5_DONGLE_TELEMETRY_ID, FEATURE_REPORT_DS5_DONGLE_VERSION_ID, SONY_VID,
};
use serde::{Deserialize, Serialize};

use crate::error::TransportError;
use crate::types::{ConnectionMode, DeviceInfo};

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

/// Strictly allow ONLY read-only DS5Dongle vendor feature report IDs (0xF7, 0xF8, 0xF9).
/// Flash write IDs (0xF6, 0xFA, 0xFB) are ALWAYS rejected.
pub fn is_allowed_dongle_ro_feature_id(report_id: u8) -> bool {
    matches!(
        report_id,
        FEATURE_REPORT_DS5_DONGLE_CONFIG_ID
            | FEATURE_REPORT_DS5_DONGLE_VERSION_ID
            | FEATURE_REPORT_DS5_DONGLE_TELEMETRY_ID
    )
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

pub fn enumerate_dualsense_devices() -> Result<Vec<DeviceInfo>, TransportError> {
    #[cfg(windows)]
    {
        win32_impl::enumerate_dualsense_win32()
    }
    #[cfg(not(windows))]
    {
        Ok(Vec::new())
    }
}

pub fn probe_ds5_dongle_status() -> DongleProbeStatus {
    let devices = enumerate_dualsense_devices().unwrap_or_default();
    #[cfg(windows)]
    {
        let markers = win32_impl::scan_usb_pico_markers();
        let refs: Vec<&str> = markers.iter().map(String::as_str).collect();
        let bootsel = win32_impl::detect_pico_bootsel_volume();
        classify_dongle_probe(&devices, &refs, bootsel)
    }
    #[cfg(not(windows))]
    {
        classify_dongle_probe(&devices, &[], false)
    }
}

#[cfg(windows)]
pub(crate) fn supports_feature_report_id(
    handle: windows::Win32::Foundation::HANDLE,
    report_id: u8,
) -> bool {
    win32_impl::supports_feature_report_id_win32(handle, report_id)
}

#[cfg(windows)]
pub(crate) fn query_hid_caps(
    handle: windows::Win32::Foundation::HANDLE,
) -> Option<(usize, usize, usize)> {
    win32_impl::query_hid_caps_win32(handle)
}

#[cfg(windows)]
mod win32_impl {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;

    use windows::Win32::Devices::DeviceAndDriverInstallation::{
        DIGCF_DEVICEINTERFACE, DIGCF_PRESENT, SP_DEVICE_INTERFACE_DATA,
        SP_DEVICE_INTERFACE_DETAIL_DATA_W, SetupDiDestroyDeviceInfoList,
        SetupDiEnumDeviceInterfaces, SetupDiGetClassDevsW, SetupDiGetDeviceInterfaceDetailW,
    };
    use windows::Win32::Devices::HumanInterfaceDevice::{
        HIDD_ATTRIBUTES, HIDP_CAPS, HIDP_STATUS_SUCCESS, HIDP_VALUE_CAPS, HidD_FreePreparsedData,
        HidD_GetAttributes, HidD_GetHidGuid, HidD_GetPreparsedData, HidD_GetProductString,
        HidD_GetSerialNumberString, HidP_Feature, HidP_GetCaps, HidP_GetValueCaps,
        PHIDP_PREPARSED_DATA,
    };
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE, GetDriveTypeW,
        GetLogicalDrives, GetVolumeInformationW, OPEN_EXISTING,
    };
    use windows::Win32::System::Diagnostics::Debug::{
        SEM_FAILCRITICALERRORS, SEM_NOOPENFILEERRORBOX, SetThreadErrorMode, THREAD_ERROR_MODE,
    };
    use windows::core::{GUID, PCWSTR};

    use super::*;

    const HID_USAGE_PAGE_GENERIC_DESKTOP: u16 = 0x01;
    const HID_USAGE_GAMEPAD: u16 = 0x05;
    const DRIVE_REMOVABLE: u32 = 2;
    const GUID_USB_DEVICE: GUID = GUID::from_u128(0xA5DCBF10_6530_11D2_901F_00C04FB951ED);

    fn wide_nul(s: &str) -> Vec<u16> {
        let mut v: Vec<u16> = std::ffi::OsStr::new(s).encode_wide().collect();
        v.push(0);
        v
    }

    fn clean_utf16_buf(buf: &[u16]) -> String {
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..end])
            .chars()
            .filter(|c| !c.is_control())
            .collect::<String>()
            .trim()
            .to_string()
    }

    pub(crate) fn query_hid_caps_win32(handle: HANDLE) -> Option<(usize, usize, usize)> {
        let mut preparsed = PHIDP_PREPARSED_DATA::default();
        // SAFETY: `handle` is an open HID device handle and `preparsed` is a valid out pointer. (WAIVER-002)
        if unsafe { HidD_GetPreparsedData(handle, &mut preparsed) } == 0 || preparsed.0 == 0 {
            return None;
        }
        let mut caps = HIDP_CAPS::default();
        // SAFETY: `preparsed` was returned by HidD_GetPreparsedData; freed unconditionally below. (WAIVER-002)
        let status = unsafe { HidP_GetCaps(preparsed, &mut caps) };
        // SAFETY: Matching free for successful HidD_GetPreparsedData. (WAIVER-002)
        let _ = unsafe { HidD_FreePreparsedData(preparsed) };
        if status == HIDP_STATUS_SUCCESS {
            Some((
                usize::from(caps.InputReportByteLength),
                usize::from(caps.OutputReportByteLength),
                usize::from(caps.FeatureReportByteLength),
            ))
        } else {
            None
        }
    }

    /// Zero-transfer check via `HidP_GetValueCaps` verifying a Feature Report ID is declared in
    /// the HID descriptor before issuing any `IOCTL_HID_GET_FEATURE`.
    pub(crate) fn supports_feature_report_id_win32(handle: HANDLE, report_id: u8) -> bool {
        let mut preparsed = PHIDP_PREPARSED_DATA::default();
        // SAFETY: `handle` is an open HID handle. (WAIVER-002)
        if unsafe { HidD_GetPreparsedData(handle, &mut preparsed) } == 0 || preparsed.0 == 0 {
            return false;
        }
        let mut caps = HIDP_CAPS::default();
        // SAFETY: `preparsed` is valid until HidD_FreePreparsedData below. (WAIVER-002)
        let ok = unsafe { HidP_GetCaps(preparsed, &mut caps) } == HIDP_STATUS_SUCCESS;
        let mut found = false;
        if ok && caps.NumberFeatureValueCaps > 0 {
            let count = usize::from(caps.NumberFeatureValueCaps).min(1024);
            let mut len = count as u16;
            let mut val_caps = vec![HIDP_VALUE_CAPS::default(); count];
            // SAFETY: `val_caps` has capacity `len` elements and `preparsed` is valid. (WAIVER-002)
            let st = unsafe {
                HidP_GetValueCaps(HidP_Feature, val_caps.as_mut_ptr(), &mut len, preparsed)
            };
            if st == HIDP_STATUS_SUCCESS {
                let actual = usize::from(len).min(val_caps.len());
                found = val_caps[..actual].iter().any(|vc| vc.ReportID == report_id);
            }
        }
        // SAFETY: Matching free for successful HidD_GetPreparsedData. (WAIVER-002)
        let _ = unsafe { HidD_FreePreparsedData(preparsed) };
        found
    }

    fn extract_interface_path(
        dev_info: windows::Win32::Devices::DeviceAndDriverInstallation::HDEVINFO,
        iface: &SP_DEVICE_INTERFACE_DATA,
    ) -> Option<String> {
        let mut needed: u32 = 0;
        // SAFETY: Standard 2-call SetupDiGetDeviceInterfaceDetailW size probe. (WAIVER-002)
        let _ = unsafe {
            SetupDiGetDeviceInterfaceDetailW(dev_info, iface, None, 0, Some(&mut needed), None)
        };
        let header_size = std::mem::size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>();
        if (needed as usize) < header_size || (needed as usize) > 4096 {
            return None;
        }
        // Allocate u32-aligned storage so casting to SP_DEVICE_INTERFACE_DETAIL_DATA_W is aligned.
        let word_count = (needed as usize).div_ceil(std::mem::size_of::<u32>());
        let mut aligned_buf = vec![0u32; word_count];
        // cbSize must equal sizeof(SP_DEVICE_INTERFACE_DETAIL_DATA_W) (8 on x64, 6 on x86).
        aligned_buf[0] = header_size as u32;

        // SAFETY: `aligned_buf` is 4-byte aligned, >= `needed` bytes, with valid `cbSize` prefix. (WAIVER-002)
        let ok = unsafe {
            SetupDiGetDeviceInterfaceDetailW(
                dev_info,
                iface,
                Some(
                    aligned_buf
                        .as_mut_ptr()
                        .cast::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>(),
                ),
                needed,
                None,
                None,
            )
        };
        if ok.is_err() {
            return None;
        }
        let mut u16_slice = Vec::with_capacity(aligned_buf.len().saturating_sub(1) * 2);
        for &word in &aligned_buf[1..] {
            u16_slice.push((word & 0xFFFF) as u16);
            u16_slice.push((word >> 16) as u16);
        }
        let path = clean_utf16_buf(&u16_slice);
        if path.is_empty() { None } else { Some(path) }
    }

    fn is_non_sony_path(path: &str) -> bool {
        let low = path.to_ascii_lowercase();
        (low.contains("vid_") || low.contains("vid&")) && !low.contains("054c")
    }

    fn probe_single_hid_path(path: &str) -> Option<DeviceInfo> {
        if is_non_sony_path(path) {
            return None;
        }
        let wide = wide_nul(path);
        // Zero desired access (`0`) probes metadata/caps without opening exclusive read/write.
        // SAFETY: `wide` is NUL-terminated UTF-16. (WAIVER-002)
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

        let result = (|| {
            let mut attrs = HIDD_ATTRIBUTES {
                Size: std::mem::size_of::<HIDD_ATTRIBUTES>() as u32,
                ..Default::default()
            };
            // SAFETY: `handle` is open and `attrs.Size` is initialized. (WAIVER-002)
            if unsafe { HidD_GetAttributes(handle, &mut attrs) } == 0 {
                return None;
            }
            if attrs.VendorID != SONY_VID
                || (attrs.ProductID != DUALSENSE_PID && attrs.ProductID != DUALSENSE_EDGE_PID)
            {
                return None;
            }
            let mut preparsed = PHIDP_PREPARSED_DATA::default();
            // SAFETY: `handle` is open. (WAIVER-002)
            if unsafe { HidD_GetPreparsedData(handle, &mut preparsed) } == 0 || preparsed.0 == 0 {
                return None;
            }
            let mut caps = HIDP_CAPS::default();
            // SAFETY: `preparsed` valid until freed right below. (WAIVER-002)
            let st = unsafe { HidP_GetCaps(preparsed, &mut caps) };
            // SAFETY: Free preparsed data. (WAIVER-002)
            let _ = unsafe { HidD_FreePreparsedData(preparsed) };
            if st != HIDP_STATUS_SUCCESS
                || caps.UsagePage != HID_USAGE_PAGE_GENERIC_DESKTOP
                || caps.Usage != HID_USAGE_GAMEPAD
            {
                return None;
            }

            let mut prod_buf = [0u16; 128];
            // SAFETY: `prod_buf` is valid writable UTF-16 buffer. (WAIVER-002)
            let prod_ok = unsafe {
                HidD_GetProductString(
                    handle,
                    prod_buf.as_mut_ptr().cast::<c_void>(),
                    (prod_buf.len() * 2) as u32,
                )
            };
            let default_name = if attrs.ProductID == DUALSENSE_EDGE_PID {
                "DualSense Edge Wireless Controller"
            } else {
                "DualSense Wireless Controller"
            };
            let name = if prod_ok != 0 {
                let s = clean_utf16_buf(&prod_buf);
                if s.is_empty() {
                    default_name.to_string()
                } else {
                    s
                }
            } else {
                default_name.to_string()
            };

            let mut serial_buf = [0u16; 128];
            // SAFETY: `serial_buf` is valid writable UTF-16 buffer. (WAIVER-002)
            let ser_ok = unsafe {
                HidD_GetSerialNumberString(
                    handle,
                    serial_buf.as_mut_ptr().cast::<c_void>(),
                    (serial_buf.len() * 2) as u32,
                )
            };
            let serial = if ser_ok != 0 {
                clean_utf16_buf(&serial_buf)
            } else {
                String::new()
            };
            let is_ds5_dongle =
                supports_feature_report_id_win32(handle, FEATURE_REPORT_DS5_DONGLE_VERSION_ID);

            Some(DeviceInfo {
                path: path.to_string(),
                vid: attrs.VendorID,
                pid: attrs.ProductID,
                product_name: name,
                connection_mode: infer_connection_mode(
                    path,
                    usize::from(caps.InputReportByteLength),
                ),
                serial,
                is_edge: attrs.ProductID == DUALSENSE_EDGE_PID,
                is_ds5_dongle,
                firmware_version: None,
                update_version: None,
                hardware_info: None,
                build_date: None,
            })
        })();

        // SAFETY: `handle` was opened by CreateFileW above and is closed exactly once. (WAIVER-002)
        let _ = unsafe { CloseHandle(handle) };
        result
    }

    pub(crate) fn enumerate_dualsense_win32() -> Result<Vec<DeviceInfo>, TransportError> {
        // SAFETY: Returns the static Windows HID interface class GUID. (WAIVER-002)
        let hid_guid = unsafe { HidD_GetHidGuid() };
        // SAFETY: Valid GUID pointer; destroyed via SetupDiDestroyDeviceInfoList below. (WAIVER-002)
        let Ok(dev_info) = (unsafe {
            SetupDiGetClassDevsW(
                Some(&hid_guid),
                None,
                None,
                DIGCF_PRESENT | DIGCF_DEVICEINTERFACE,
            )
        }) else {
            return Ok(Vec::new());
        };

        let mut found = Vec::new();
        let mut idx = 0u32;
        while idx < 512 {
            let mut iface = SP_DEVICE_INTERFACE_DATA {
                cbSize: std::mem::size_of::<SP_DEVICE_INTERFACE_DATA>() as u32,
                ..Default::default()
            };
            // SAFETY: `dev_info` is live and `iface.cbSize` is set. (WAIVER-002)
            let res =
                unsafe { SetupDiEnumDeviceInterfaces(dev_info, None, &hid_guid, idx, &mut iface) };
            if res.is_err() {
                break;
            }
            idx += 1;
            if let Some(path) = extract_interface_path(dev_info, &iface)
                && let Some(info) = probe_single_hid_path(&path)
            {
                found.push(info);
            }
        }
        // SAFETY: `dev_info` was created by SetupDiGetClassDevsW above. (WAIVER-002)
        let _ = unsafe { SetupDiDestroyDeviceInfoList(dev_info) };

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

    pub(crate) fn scan_usb_pico_markers() -> Vec<String> {
        // SAFETY: Read-only SetupAPI enumeration of present USB device interfaces. (WAIVER-002)
        let Ok(dev_info) = (unsafe {
            SetupDiGetClassDevsW(
                Some(&GUID_USB_DEVICE),
                None,
                None,
                DIGCF_PRESENT | DIGCF_DEVICEINTERFACE,
            )
        }) else {
            return Vec::new();
        };
        let mut markers = Vec::new();
        let mut idx = 0u32;
        while idx < 512 {
            let mut iface = SP_DEVICE_INTERFACE_DATA {
                cbSize: std::mem::size_of::<SP_DEVICE_INTERFACE_DATA>() as u32,
                ..Default::default()
            };
            // SAFETY: `dev_info` is live. (WAIVER-002)
            if unsafe {
                SetupDiEnumDeviceInterfaces(dev_info, None, &GUID_USB_DEVICE, idx, &mut iface)
            }
            .is_err()
            {
                break;
            }
            idx += 1;
            if let Some(path) = extract_interface_path(dev_info, &iface) {
                let low = path.to_ascii_lowercase();
                if low.contains(PICO_VID_MARKER)
                    || PICO_BOOTSEL_MARKERS.iter().any(|bm| low.contains(bm))
                {
                    markers.push(low);
                }
            }
        }
        // SAFETY: Matching cleanup for SetupDiGetClassDevsW. (WAIVER-002)
        let _ = unsafe { SetupDiDestroyDeviceInfoList(dev_info) };
        markers
    }

    pub(crate) fn detect_pico_bootsel_volume() -> bool {
        let mut prev_mode = THREAD_ERROR_MODE(0);
        // Suppress Windows "insert disk" popups while scanning removable volumes.
        // SAFETY: Thread-local error mode restored unconditionally before return. (WAIVER-002)
        let mode_set = unsafe {
            SetThreadErrorMode(
                SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX,
                Some(&mut prev_mode),
            )
            .is_ok()
        };

        let mut detected = false;
        // SAFETY: Read-only bitmask of mounted logical drives. (WAIVER-002)
        let mask = unsafe { GetLogicalDrives() };
        for idx in 0..26u32 {
            if (mask & (1u32 << idx)) == 0 {
                continue;
            }
            let letter = char::from(b'A' + idx as u8);
            let root = wide_nul(&format!("{letter}:\\"));
            // SAFETY: `root` is NUL-terminated UTF-16. (WAIVER-002)
            if unsafe { GetDriveTypeW(PCWSTR(root.as_ptr())) } != DRIVE_REMOVABLE {
                continue;
            }
            let mut vol_name = [0u16; 64];
            // SAFETY: `root` is NUL-terminated and `vol_name` is writable. (WAIVER-002)
            let ok = unsafe {
                GetVolumeInformationW(
                    PCWSTR(root.as_ptr()),
                    Some(&mut vol_name),
                    None,
                    None,
                    None,
                    None,
                )
            };
            if ok.is_ok() {
                let label = clean_utf16_buf(&vol_name).to_ascii_uppercase();
                if label == "RPI-RP2" || label == "RP2350" {
                    detected = true;
                    break;
                }
            }
        }

        if mode_set {
            // SAFETY: Restoring previous thread error mode saved above. (WAIVER-002)
            let _ = unsafe { SetThreadErrorMode(prev_mode, None) };
        }
        detected
    }
}
