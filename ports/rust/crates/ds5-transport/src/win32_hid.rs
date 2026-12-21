//! Overlapped Win32 HID transport for USB (0x01/0x02) & Bluetooth (0x31/0x32) DualSense.

use std::sync::Mutex;
use std::time::Instant;

use ds5_protocol::constants::DUALSENSE_EDGE_PID;
use ds5_protocol::hardware::Ds5DongleSnapshot;
use ds5_protocol::reports::{InputState, OutputCommand};

use crate::error::TransportError;
use crate::jitter::{JitterSnapshot, JitterTracker};
use crate::types::{ConnectionMode, ControllerTransport, DeviceInfo};

#[cfg(windows)]
use crate::win32_enum::{
    is_allowed_dongle_ro_feature_id, query_hid_caps, supports_feature_report_id,
};

#[cfg(windows)]
struct Win32Handles {
    device: windows::Win32::Foundation::HANDLE,
    read_event: windows::Win32::Foundation::HANDLE,
    write_event: windows::Win32::Foundation::HANDLE,
}

#[cfg(windows)]
// SAFETY: Win32 HANDLEs are kernel object handles safe to send across threads when access
// is serialized behind our internal Mutex. (WAIVER-002)
unsafe impl Send for Win32Handles {}

#[cfg(windows)]
impl Drop for Win32Handles {
    fn drop(&mut self) {
        use windows::Win32::Foundation::CloseHandle;
        use windows::Win32::System::IO::CancelIoEx;
        // SAFETY: Cancel any pending overlapped I/O before closing handles; each closed once. (WAIVER-002)
        unsafe {
            let _ = CancelIoEx(self.device, None);
            let _ = CloseHandle(self.read_event);
            let _ = CloseHandle(self.write_event);
            let _ = CloseHandle(self.device);
        }
    }
}

/// Default USB HID output report byte length by controller model (PROTO-005):
/// DualSense Edge (PID 0x0DF2) requires 64-byte USB output reports; standard DualSense uses 48 bytes.
pub fn default_usb_output_report_len(pid: u16, is_edge: bool) -> usize {
    if is_edge || pid == DUALSENSE_EDGE_PID {
        64
    } else {
        48
    }
}

struct HidInner {
    info: DeviceInfo,
    #[cfg(windows)]
    handles: Option<Win32Handles>,
    #[cfg(not(windows))]
    connected: bool,
    input_len: usize,
    output_len: usize,
    feature_len: usize,
    bt_seq: u8,
    bt_audio_pkt: u8,
    raw_imu_calibration: Option<Vec<u8>>,
    dongle_snapshot: Ds5DongleSnapshot,
    jitter: JitterTracker,
    epoch: Instant,
    last_dongle_poll: Option<Instant>,
    hid_open_blocked: bool,
}

pub struct Win32HidTransport {
    inner: Mutex<HidInner>,
}

impl Win32HidTransport {
    pub fn new(device_info: DeviceInfo) -> Result<Self, TransportError> {
        if device_info.connection_mode == ConnectionMode::Mock {
            return Err(TransportError::Unsupported(
                "Win32HidTransport requires Usb or Bluetooth connection mode".into(),
            ));
        }
        let is_bt = device_info.connection_mode == ConnectionMode::Bluetooth;
        let usb_out_len = default_usb_output_report_len(device_info.pid, device_info.is_edge);
        Ok(Self {
            inner: Mutex::new(HidInner {
                info: device_info,
                #[cfg(windows)]
                handles: None,
                #[cfg(not(windows))]
                connected: false,
                input_len: if is_bt { 78 } else { 64 },
                output_len: if is_bt { 547 } else { usb_out_len },
                feature_len: 64,
                bt_seq: 0,
                bt_audio_pkt: 0,
                raw_imu_calibration: None,
                dongle_snapshot: Ds5DongleSnapshot::default(),
                jitter: JitterTracker::new(512),
                epoch: Instant::now(),
                last_dongle_poll: None,
                hid_open_blocked: false,
            }),
        })
    }

    fn lock_inner(&self) -> std::sync::MutexGuard<'_, HidInner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }
}

#[cfg(windows)]
mod win32_io {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::time::{Duration, Instant};

    use ds5_protocol::constants::{
        BT_CRC_SEED_FEATURE_GET, BT_INPUT_REPORT_ID, BT_INPUT_REPORT_SIZE,
        FEATURE_REPORT_CALIBRATION_ID, FEATURE_REPORT_CALIBRATION_SIZE,
        FEATURE_REPORT_DS5_DONGLE_CONFIG_ID, FEATURE_REPORT_DS5_DONGLE_TELEMETRY_ID,
        FEATURE_REPORT_DS5_DONGLE_VERSION_ID, FEATURE_REPORT_FIRMWARE_ID,
        FEATURE_REPORT_FIRMWARE_SIZE, USB_INPUT_REPORT_ID, USB_INPUT_REPORT_SIZE,
    };
    use ds5_protocol::crc32::extract_bt_feature_report;
    use ds5_protocol::hardware::{
        Ds5DongleSnapshot, compute_ds5_dongle_warnings, parse_ds5_dongle_config,
        parse_ds5_dongle_telemetry, parse_ds5_dongle_version,
    };
    use ds5_protocol::reports::{
        BtInputPacket, BtOutputOptions, InputState, OutputCommand, build_bt_haptics_report,
        build_bt_output_report, build_usb_output_report, parse_bt_compat_input_report,
        parse_bt_input_report, parse_feature_firmware_info, parse_usb_input_report,
    };
    use windows::Win32::Devices::HumanInterfaceDevice::HidD_SetNumInputBuffers;
    use windows::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_IO_PENDING, ERROR_SHARING_VIOLATION, GetLastError, HANDLE,
        WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_OVERLAPPED, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, OPEN_EXISTING, ReadFile, WriteFile,
    };
    use windows::Win32::System::IO::{
        CancelIoEx, DeviceIoControl, GetOverlappedResult, OVERLAPPED,
    };
    use windows::Win32::System::Threading::{CreateEventW, ResetEvent, WaitForSingleObject};
    use windows::core::PCWSTR;

    use super::*;

    const IOCTL_HID_GET_FEATURE: u32 = 0x000B_0192;
    const WRITE_TIMEOUT_MS: u32 = 250;
    const FEATURE_TIMEOUT_MS: u32 = 250;

    fn wide_nul(s: &str) -> Vec<u16> {
        let mut v: Vec<u16> = std::ffi::OsStr::new(s).encode_wide().collect();
        v.push(0);
        v
    }

    fn complete_overlapped(
        dev: HANDLE,
        event: HANDLE,
        ov: &mut OVERLAPPED,
        timeout_ms: u32,
    ) -> Result<Option<usize>, TransportError> {
        // SAFETY: `event` is a valid manual-reset event handle associated with `ov`. (WAIVER-002)
        let wait = unsafe { WaitForSingleObject(event, timeout_ms) };
        if wait == WAIT_OBJECT_0 {
            let mut xfer = 0u32;
            // SAFETY: Overlapped operation completed; `ov` is still pinned on caller stack. (WAIVER-002)
            unsafe { GetOverlappedResult(dev, ov, &mut xfer, false) }
                .map_err(|e| TransportError::Io(e.to_string()))?;
            return Ok(Some(xfer as usize));
        }
        // SAFETY: On ANY non-WAIT_OBJECT_0 outcome (WAIT_TIMEOUT, WAIT_FAILED, etc.),
        // we MUST cancel AND synchronously reap (bWait=true) the pending IRP before
        // `ov` and the caller's I/O buffer can leave the stack/heap. (WAIVER-002)
        unsafe {
            let _ = CancelIoEx(dev, Some(ov));
            let mut xfer = 0u32;
            let _ = GetOverlappedResult(dev, ov, &mut xfer, true);
        }
        if wait == WAIT_TIMEOUT {
            return Ok(None);
        }
        Err(TransportError::Io(format!(
            "WaitForSingleObject failed: 0x{:08X}",
            wait.0
        )))
    }

    pub(crate) fn get_feature_report(
        handles: &Win32Handles,
        report_id: u8,
        buf_len: usize,
    ) -> Result<Option<Vec<u8>>, TransportError> {
        let mut buf = vec![0u8; buf_len.max(2)];
        buf[0] = report_id;
        // SAFETY: Reset manual-reset event before overlapped IOCTL. (WAIVER-002)
        let _ = unsafe { ResetEvent(handles.write_event) };
        let mut ov = OVERLAPPED {
            hEvent: handles.write_event,
            ..Default::default()
        };
        let mut bytes_ret = 0u32;
        // SAFETY: `buf` and `ov` live until `complete_overlapped` reaps any pending IRP. (WAIVER-002)
        let res = unsafe {
            DeviceIoControl(
                handles.device,
                IOCTL_HID_GET_FEATURE,
                None,
                0,
                Some(buf.as_mut_ptr().cast::<c_void>()),
                buf.len() as u32,
                Some(&mut bytes_ret),
                Some(&mut ov),
            )
        };
        match res {
            Ok(()) => {
                let n = if bytes_ret > 0 {
                    bytes_ret as usize
                } else {
                    buf.len()
                };
                buf.truncate(n.min(buf.len()));
                Ok(Some(buf))
            }
            Err(e) => {
                // SAFETY: Check immediate thread-local last error for ERROR_IO_PENDING. (WAIVER-002)
                if unsafe { GetLastError() } == ERROR_IO_PENDING {
                    if let Some(n) = complete_overlapped(
                        handles.device,
                        handles.write_event,
                        &mut ov,
                        FEATURE_TIMEOUT_MS,
                    )? {
                        buf.truncate(n.min(buf.len()));
                        return Ok(Some(buf));
                    }
                    return Ok(None);
                }
                Err(TransportError::Io(e.to_string()))
            }
        }
    }

    fn write_raw(handles: &Win32Handles, data: &[u8]) -> Result<(), TransportError> {
        // SAFETY: Reset manual-reset event before overlapped write. (WAIVER-002)
        let _ = unsafe { ResetEvent(handles.write_event) };
        let mut ov = OVERLAPPED {
            hEvent: handles.write_event,
            ..Default::default()
        };
        let mut written = 0u32;
        // SAFETY: `data` and `ov` live until `complete_overlapped` finishes reaping the IRP. (WAIVER-002)
        let res = unsafe {
            WriteFile(
                handles.device,
                Some(data),
                Some(&mut written),
                Some(&mut ov),
            )
        };
        match res {
            Ok(()) => Ok(()),
            Err(e) => {
                // SAFETY: Reading immediate Win32 last error after WriteFile. (WAIVER-002)
                if unsafe { GetLastError() } == ERROR_IO_PENDING {
                    let completed = complete_overlapped(
                        handles.device,
                        handles.write_event,
                        &mut ov,
                        WRITE_TIMEOUT_MS,
                    )?;
                    if completed.is_none() {
                        return Err(TransportError::Io("HID write timed out".into()));
                    }
                    return Ok(());
                }
                Err(TransportError::Io(e.to_string()))
            }
        }
    }

    struct OwnedHandleGuard(Option<HANDLE>);

    impl OwnedHandleGuard {
        fn new(h: HANDLE) -> Self {
            Self(Some(h))
        }

        fn into_raw(mut self) -> HANDLE {
            self.0.take().unwrap_or_default()
        }
    }

    impl Drop for OwnedHandleGuard {
        fn drop(&mut self) {
            if let Some(h) = self.0.take() {
                // SAFETY: Handle was created by CreateFileW/CreateEventW and not yet transferred. (WAIVER-002)
                let _ = unsafe { windows::Win32::Foundation::CloseHandle(h) };
            }
        }
    }

    pub(crate) fn open_hid(inner: &mut HidInner) -> Result<(), TransportError> {
        let wide = wide_nul(&inner.info.path);
        // SAFETY: `wide` is NUL-terminated UTF-16. (WAIVER-002)
        let open_res = unsafe {
            CreateFileW(
                PCWSTR(wide.as_ptr()),
                (FILE_GENERIC_READ | FILE_GENERIC_WRITE).0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                None,
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED,
                None,
            )
        };
        let raw_device = match open_res {
            Ok(h) => {
                inner.hid_open_blocked = false;
                h
            }
            Err(e) => {
                // SAFETY: Reading immediate Win32 last error after failed CreateFileW. (WAIVER-002)
                let last_err = unsafe { GetLastError() };
                inner.hid_open_blocked =
                    last_err == ERROR_ACCESS_DENIED || last_err == ERROR_SHARING_VIOLATION;
                return Err(TransportError::Io(format!("CreateFileW failed: {e}")));
            }
        };
        let device_guard = OwnedHandleGuard::new(raw_device);

        // SAFETY: Creating unnamed manual-reset Win32 event (RAII guard prevents handle leak). (WAIVER-002)
        let read_guard = OwnedHandleGuard::new(
            unsafe { CreateEventW(None, true, false, None) }
                .map_err(|e| TransportError::Io(e.to_string()))?,
        );
        // SAFETY: Creating unnamed manual-reset Win32 event (RAII guard prevents handle leak). (WAIVER-002)
        let write_guard = OwnedHandleGuard::new(
            unsafe { CreateEventW(None, true, false, None) }
                .map_err(|e| TransportError::Io(e.to_string()))?,
        );

        let device = device_guard.into_raw();
        let read_event = read_guard.into_raw();
        let write_event = write_guard.into_raw();

        // Keep HID input queue small (2 buffers) for lowest latency.
        // SAFETY: `device` is an open HID handle. (WAIVER-002)
        let _ = unsafe { HidD_SetNumInputBuffers(device, 2) };

        let is_bt = inner.info.connection_mode == ConnectionMode::Bluetooth;
        let default_usb_out = default_usb_output_report_len(inner.info.pid, inner.info.is_edge);
        if let Some((in_len, out_len, feat_len)) = query_hid_caps(device) {
            if in_len > 0 {
                inner.input_len = in_len;
            }
            if out_len > 0 {
                inner.output_len = if is_bt {
                    out_len
                } else {
                    out_len.max(default_usb_out)
                };
            } else if !is_bt {
                inner.output_len = default_usb_out;
            }
            if feat_len > 0 {
                inner.feature_len = feat_len;
            }
        } else if !is_bt {
            inner.output_len = default_usb_out;
        }

        let handles = Win32Handles {
            device,
            read_event,
            write_event,
        };
        let is_bt = inner.info.connection_mode == ConnectionMode::Bluetooth;
        let feat_len = inner.feature_len;

        // Feature 0x05 switches BT into full 0x31 enhanced reporting AND returns factory IMU calibration.
        if let Ok(Some(raw_05)) = get_feature_report(
            &handles,
            FEATURE_REPORT_CALIBRATION_ID,
            feat_len.max(FEATURE_REPORT_CALIBRATION_SIZE),
        ) && (!is_bt
            || extract_bt_feature_report(
                &raw_05,
                FEATURE_REPORT_CALIBRATION_SIZE,
                BT_CRC_SEED_FEATURE_GET,
            )
            .is_some())
        {
            inner.raw_imu_calibration = Some(raw_05);
        }

        // Feature 0x20: read-only firmware & board revision metadata.
        if let Ok(Some(raw_20)) = get_feature_report(
            &handles,
            FEATURE_REPORT_FIRMWARE_ID,
            feat_len.max(FEATURE_REPORT_FIRMWARE_SIZE),
        ) && let Ok(fw) = parse_feature_firmware_info(&raw_20, is_bt)
        {
            inner.info.firmware_version = Some(fw.firmware_version_hex());
            inner.info.update_version = Some(fw.update_version_str());
            inner.info.hardware_info = Some(fw.hardware_info_hex());
            inner.info.build_date = Some(fw.build_date);
        }

        // Read-only DS5Dongle probe STRICTLY gated by zero-transfer HidP_GetValueCaps.
        inner.dongle_snapshot = poll_ds5_dongle_ro(&handles, feat_len);
        inner.info.is_ds5_dongle = inner.dongle_snapshot.detected;
        inner.last_dongle_poll = Some(Instant::now());

        // On Bluetooth, send one-shot LIGHT_OUT (seq=0) to clear default Sony boot fade animation.
        inner.bt_seq = 0;
        inner.bt_audio_pkt = 0;
        if is_bt {
            let mut init_cmd = OutputCommand::new();
            init_cmd.lightbar_fade_out = true;
            if let Ok(pkt) = build_bt_output_report(
                &init_cmd,
                BtOutputOptions {
                    seq: 0,
                    ..Default::default()
                },
            ) {
                let _ = write_raw(&handles, &pkt);
                inner.bt_seq = 1;
            }
        }

        inner.jitter.reset();
        inner.epoch = Instant::now();
        inner.handles = Some(handles);
        Ok(())
    }

    fn poll_ds5_dongle_ro(handles: &Win32Handles, feat_len: usize) -> Ds5DongleSnapshot {
        let mut snap = Ds5DongleSnapshot::default();
        let ids = [
            FEATURE_REPORT_DS5_DONGLE_VERSION_ID,
            FEATURE_REPORT_DS5_DONGLE_CONFIG_ID,
            FEATURE_REPORT_DS5_DONGLE_TELEMETRY_ID,
        ];
        if !ids.iter().all(|&id| is_allowed_dongle_ro_feature_id(id)) {
            return snap;
        }
        snap.feature_0xf8_supported =
            supports_feature_report_id(handles.device, FEATURE_REPORT_DS5_DONGLE_VERSION_ID);
        snap.feature_0xf7_supported =
            supports_feature_report_id(handles.device, FEATURE_REPORT_DS5_DONGLE_CONFIG_ID);
        snap.feature_0xf9_supported =
            supports_feature_report_id(handles.device, FEATURE_REPORT_DS5_DONGLE_TELEMETRY_ID);

        if !(snap.feature_0xf8_supported
            || snap.feature_0xf7_supported
            || snap.feature_0xf9_supported)
        {
            return snap;
        }
        snap.detected = true;
        if snap.feature_0xf8_supported
            && let Ok(Some(raw)) =
                get_feature_report(handles, FEATURE_REPORT_DS5_DONGLE_VERSION_ID, feat_len)
            && let Ok(ver) = parse_ds5_dongle_version(&raw)
        {
            snap.firmware_version = ver;
        }
        if snap.feature_0xf7_supported
            && let Ok(Some(raw)) =
                get_feature_report(handles, FEATURE_REPORT_DS5_DONGLE_CONFIG_ID, feat_len)
            && let Ok(cfg) = parse_ds5_dongle_config(&raw)
        {
            snap.config_version = Some(cfg.config_version);
            snap.lock_volume = cfg.lock_volume;
            snap.trigger_reduce = cfg.trigger_reduce;
            snap.mic_select = cfg.mic_select;
            snap.speaker_select = cfg.speaker_select;
        }
        if snap.feature_0xf9_supported
            && let Ok(Some(raw)) =
                get_feature_report(handles, FEATURE_REPORT_DS5_DONGLE_TELEMETRY_ID, feat_len)
            && let Ok((rssi, mic, spk)) = parse_ds5_dongle_telemetry(&raw)
        {
            snap.rssi_dbm = Some(rssi);
            snap.mic_active = mic;
            snap.speaker_active = spk;
        }
        snap.warnings = compute_ds5_dongle_warnings(
            &snap.firmware_version,
            snap.rssi_dbm,
            snap.lock_volume,
            snap.trigger_reduce,
            snap.mic_select,
            snap.speaker_select,
        );
        snap
    }

    pub(crate) fn read_input_hid(
        inner: &mut HidInner,
        timeout_ms: u32,
    ) -> Result<Option<InputState>, TransportError> {
        let Some(ref handles) = inner.handles else {
            return Err(TransportError::NotConnected);
        };
        let mut buf = vec![0u8; inner.input_len.max(64)];
        // SAFETY: Reset manual-reset read event before overlapped ReadFile. (WAIVER-002)
        let _ = unsafe { ResetEvent(handles.read_event) };
        let mut ov = OVERLAPPED {
            hEvent: handles.read_event,
            ..Default::default()
        };
        let mut read_bytes = 0u32;
        // SAFETY: `buf` and `ov` live until `complete_overlapped` reaps any pending IRP. (WAIVER-002)
        let res = unsafe {
            ReadFile(
                handles.device,
                Some(&mut buf),
                Some(&mut read_bytes),
                Some(&mut ov),
            )
        };
        let n = match res {
            Ok(()) => read_bytes as usize,
            Err(e) => {
                // SAFETY: Reading immediate Win32 last error after ReadFile. (WAIVER-002)
                if unsafe { GetLastError() } == ERROR_IO_PENDING {
                    match complete_overlapped(
                        handles.device,
                        handles.read_event,
                        &mut ov,
                        timeout_ms,
                    )? {
                        Some(n) => n,
                        None => return Ok(None),
                    }
                } else {
                    return Err(TransportError::Io(e.to_string()));
                }
            }
        };
        if n == 0 {
            return Ok(None);
        }

        // Refresh read-only DS5Dongle RSSI telemetry at most 1 Hz when dongle is present.
        if inner.dongle_snapshot.detected
            && inner
                .last_dongle_poll
                .is_none_or(|t| t.elapsed() >= Duration::from_secs(1))
        {
            inner.dongle_snapshot = poll_ds5_dongle_ro(handles, inner.feature_len);
            inner.last_dongle_poll = Some(Instant::now());
        }

        let ts_us = inner.epoch.elapsed().as_micros() as u64;
        inner.jitter.record_timestamp_us(ts_us);

        let slice = &buf[..n];
        match slice[0] {
            USB_INPUT_REPORT_ID if n >= USB_INPUT_REPORT_SIZE => {
                Ok(Some(parse_usb_input_report(slice)?))
            }
            USB_INPUT_REPORT_ID if n >= 10 => Ok(Some(parse_bt_compat_input_report(slice)?)),
            BT_INPUT_REPORT_ID if n >= BT_INPUT_REPORT_SIZE => {
                match parse_bt_input_report(slice, true)? {
                    BtInputPacket::Gameplay(st) => Ok(Some(st)),
                    BtInputPacket::Mic(_) => Ok(None),
                }
            }
            _ => Ok(None),
        }
    }

    pub(crate) fn send_output_hid(
        inner: &mut HidInner,
        cmd: &OutputCommand,
    ) -> Result<Vec<u8>, TransportError> {
        let Some(ref handles) = inner.handles else {
            return Err(TransportError::NotConnected);
        };
        let raw = match inner.info.connection_mode {
            ConnectionMode::Bluetooth => {
                let seq = inner.bt_seq & 0x0F;
                inner.bt_seq = (inner.bt_seq + 1) & 0x0F;
                build_bt_output_report(
                    cmd,
                    BtOutputOptions {
                        seq,
                        ..Default::default()
                    },
                )?
            }
            ConnectionMode::Usb | ConnectionMode::Mock => build_usb_output_report(cmd)?.to_vec(),
        };
        let mut padded = raw.clone();
        if padded.len() < inner.output_len && inner.info.connection_mode == ConnectionMode::Usb {
            padded.resize(inner.output_len, 0);
        }
        write_raw(handles, &padded)?;
        Ok(raw)
    }

    pub(crate) fn send_bt_haptics_hid(
        inner: &mut HidInner,
        tlv_64b: &[u8; 64],
    ) -> Result<Vec<u8>, TransportError> {
        let Some(ref handles) = inner.handles else {
            return Err(TransportError::NotConnected);
        };
        let seq = inner.bt_seq & 0x0F;
        inner.bt_seq = (inner.bt_seq + 1) & 0x0F;
        let pkt = inner.bt_audio_pkt;
        inner.bt_audio_pkt = inner.bt_audio_pkt.wrapping_add(1);
        let raw = build_bt_haptics_report(seq, pkt, tlv_64b)?.to_vec();
        write_raw(handles, &raw)?;
        Ok(raw)
    }
}

impl ControllerTransport for Win32HidTransport {
    fn device_info(&self) -> DeviceInfo {
        self.lock_inner().info.clone()
    }

    fn wire_mode(&self) -> ConnectionMode {
        self.lock_inner().info.connection_mode
    }

    fn is_connected(&self) -> bool {
        let g = self.lock_inner();
        #[cfg(windows)]
        {
            g.handles.is_some()
        }
        #[cfg(not(windows))]
        {
            g.connected
        }
    }

    fn open(&self) -> Result<(), TransportError> {
        let mut g = self.lock_inner();
        #[cfg(windows)]
        {
            win32_io::open_hid(&mut g)
        }
        #[cfg(not(windows))]
        {
            g.connected = true;
            Ok(())
        }
    }

    fn close(&self) -> Result<(), TransportError> {
        let mut g = self.lock_inner();
        #[cfg(windows)]
        {
            g.handles = None;
        }
        #[cfg(not(windows))]
        {
            g.connected = false;
        }
        Ok(())
    }

    fn read_input(&self, timeout_ms: u32) -> Result<Option<InputState>, TransportError> {
        let mut g = self.lock_inner();
        #[cfg(windows)]
        {
            win32_io::read_input_hid(&mut g, timeout_ms)
        }
        #[cfg(not(windows))]
        {
            let _ = (&mut g, timeout_ms);
            Err(TransportError::Unsupported(
                "Win32 HID unavailable on non-Windows".into(),
            ))
        }
    }

    fn send_output(&self, cmd: &OutputCommand) -> Result<Vec<u8>, TransportError> {
        let mut g = self.lock_inner();
        #[cfg(windows)]
        {
            win32_io::send_output_hid(&mut g, cmd)
        }
        #[cfg(not(windows))]
        {
            let _ = (&mut g, cmd);
            Err(TransportError::Unsupported(
                "Win32 HID unavailable on non-Windows".into(),
            ))
        }
    }

    fn send_bt_haptics(&self, tlv_64b: &[u8; 64]) -> Result<Vec<u8>, TransportError> {
        let mut g = self.lock_inner();
        #[cfg(windows)]
        {
            win32_io::send_bt_haptics_hid(&mut g, tlv_64b)
        }
        #[cfg(not(windows))]
        {
            let _ = (&mut g, tlv_64b);
            Err(TransportError::Unsupported(
                "Win32 HID unavailable on non-Windows".into(),
            ))
        }
    }

    fn raw_imu_calibration(&self) -> Option<Vec<u8>> {
        self.lock_inner().raw_imu_calibration.clone()
    }

    fn ds5_dongle_snapshot(&self) -> Ds5DongleSnapshot {
        self.lock_inner().dongle_snapshot.clone()
    }

    fn jitter_snapshot(&self) -> JitterSnapshot {
        let g = self.lock_inner();
        g.jitter
            .snapshot(g.info.connection_mode == ConnectionMode::Bluetooth)
    }

    fn is_hid_open_blocked(&self) -> bool {
        self.lock_inner().hid_open_blocked
    }
}
