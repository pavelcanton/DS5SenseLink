//! Wave A (L2) TDD RED->GREEN regression tests for `ds5-transport`:
//! SEC-012, PROTO-004, MATH-016 (plus backend seam suites added once OS traits land).

use std::error::Error;
use std::fs::{self, File};
use std::path::PathBuf;

use serde::Serialize as _;

use ds5_transport::jitter::JitterTracker;
use ds5_transport::{
    ConnectionMode, ControllerTransport, DeviceInfo, MockTransport, Win32HidTransport,
};

type TestResult = Result<(), Box<dyn Error>>;

struct TempFileGuard(PathBuf);

impl TempFileGuard {
    fn create(tag: &str) -> Result<Self, std::io::Error> {
        let path = std::env::temp_dir().join(format!(
            "ds5_cc7_sec012_{tag}_{}.bin",
            std::process::id()
        ));
        let _ = File::create(&path)?;
        Ok(Self(path))
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Ok(meta) = fs::metadata(&self.0) {
            let mut perms = meta.permissions();
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            let _ = fs::set_permissions(&self.0, perms);
        }
        let _ = fs::remove_file(&self.0);
    }
}

#[test]
fn sec_012_device_info_debug_and_serialize_redact_raw_path_and_bt_mac_serial() -> TestResult {
    let raw_path = r"\\?\hid#{00001124-0000-1000-8000-00805f9b34fb}_vid&0002054c_pid&0ce6#8&1234abcd&0&0000#{4d1e55b2-f16f-11cf-88cb-001111000030}";
    let raw_serial = "e0:ab:12:34:56:78";
    let dev = DeviceInfo {
        path: raw_path.to_string(),
        vid: 0x054C,
        pid: 0x0CE6,
        product_name: "DualSense Wireless Controller".to_string(),
        connection_mode: ConnectionMode::Bluetooth,
        serial: raw_serial.to_string(),
        is_edge: false,
        is_ds5_dongle: false,
        firmware_version: Some("0x00010000".to_string()),
        update_version: Some("0x0458".to_string()),
        hardware_info: Some("0x00000313".to_string()),
        build_date: Some("Sep 12 2024".to_string()),
    };

    let dbg = format!("{dev:?}");
    assert!(
        !dbg.contains("1234abcd") && !dbg.contains(r"\\?\hid#"),
        "DeviceInfo Debug leaked raw Win32 HID path: {dbg}"
    );
    assert!(
        !dbg.contains("e0:ab:12:34:56:78") && !dbg.contains("34:56:78"),
        "DeviceInfo Debug leaked raw Bluetooth MAC serial: {dbg}"
    );

    let mut captured = String::new();
    dev.serialize(&mut CaptureSerializer(&mut captured))?;
    assert!(
        !captured.contains("1234abcd") && !captured.contains("hid#"),
        "DeviceInfo Serialize leaked raw Win32 HID path: {captured}"
    );
    assert!(
        !captured.contains("e0:ab:12:34:56:78") && !captured.contains("34:56:78"),
        "DeviceInfo Serialize leaked raw Bluetooth MAC serial: {captured}"
    );
    Ok(())
}

struct CaptureSerializer<'a>(&'a mut String);

#[derive(Debug)]
struct CapErr(String);
impl std::fmt::Display for CapErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for CapErr {}
impl serde::ser::Error for CapErr {
    fn custom<T: std::fmt::Display>(msg: T) -> Self {
        Self(msg.to_string())
    }
}

impl serde::Serializer for &mut CaptureSerializer<'_> {
    type Ok = ();
    type Error = CapErr;
    type SerializeSeq = Self;
    type SerializeTuple = Self;
    type SerializeTupleStruct = Self;
    type SerializeTupleVariant = Self;
    type SerializeMap = Self;
    type SerializeStruct = Self;
    type SerializeStructVariant = Self;

    fn serialize_bool(self, v: bool) -> Result<(), CapErr> {
        self.0.push_str(if v { "true," } else { "false," });
        Ok(())
    }
    fn serialize_i8(self, v: i8) -> Result<(), CapErr> {
        self.serialize_i64(i64::from(v))
    }
    fn serialize_i16(self, v: i16) -> Result<(), CapErr> {
        self.serialize_i64(i64::from(v))
    }
    fn serialize_i32(self, v: i32) -> Result<(), CapErr> {
        self.serialize_i64(i64::from(v))
    }
    fn serialize_i64(self, v: i64) -> Result<(), CapErr> {
        self.0.push_str(&format!("{v},"));
        Ok(())
    }
    fn serialize_u8(self, v: u8) -> Result<(), CapErr> {
        self.serialize_u64(u64::from(v))
    }
    fn serialize_u16(self, v: u16) -> Result<(), CapErr> {
        self.serialize_u64(u64::from(v))
    }
    fn serialize_u32(self, v: u32) -> Result<(), CapErr> {
        self.serialize_u64(u64::from(v))
    }
    fn serialize_u64(self, v: u64) -> Result<(), CapErr> {
        self.0.push_str(&format!("{v},"));
        Ok(())
    }
    fn serialize_f32(self, v: f32) -> Result<(), CapErr> {
        self.serialize_f64(f64::from(v))
    }
    fn serialize_f64(self, v: f64) -> Result<(), CapErr> {
        self.0.push_str(&format!("{v},"));
        Ok(())
    }
    fn serialize_char(self, v: char) -> Result<(), CapErr> {
        self.0.push(v);
        Ok(())
    }
    fn serialize_str(self, v: &str) -> Result<(), CapErr> {
        self.0.push_str(v);
        self.0.push(',');
        Ok(())
    }
    fn serialize_bytes(self, _v: &[u8]) -> Result<(), CapErr> {
        Ok(())
    }
    fn serialize_none(self) -> Result<(), CapErr> {
        self.0.push_str("null,");
        Ok(())
    }
    fn serialize_some<T: ?Sized + serde::Serialize>(self, value: &T) -> Result<(), CapErr> {
        value.serialize(self)
    }
    fn serialize_unit(self) -> Result<(), CapErr> {
        Ok(())
    }
    fn serialize_unit_struct(self, _name: &'static str) -> Result<(), CapErr> {
        Ok(())
    }
    fn serialize_unit_variant(
        self,
        _name: &'static str,
        _idx: u32,
        variant: &'static str,
    ) -> Result<(), CapErr> {
        self.serialize_str(variant)
    }
    fn serialize_newtype_struct<T: ?Sized + serde::Serialize>(
        self,
        _name: &'static str,
        value: &T,
    ) -> Result<(), CapErr> {
        value.serialize(self)
    }
    fn serialize_newtype_variant<T: ?Sized + serde::Serialize>(
        self,
        _name: &'static str,
        _idx: u32,
        variant: &'static str,
        value: &T,
    ) -> Result<(), CapErr> {
        self.serialize_str(variant)?;
        value.serialize(self)
    }
    fn serialize_seq(self, _len: Option<usize>) -> Result<Self, CapErr> {
        Ok(self)
    }
    fn serialize_tuple(self, _len: usize) -> Result<Self, CapErr> {
        Ok(self)
    }
    fn serialize_tuple_struct(self, _name: &'static str, _len: usize) -> Result<Self, CapErr> {
        Ok(self)
    }
    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        _idx: u32,
        _variant: &'static str,
        _len: usize,
    ) -> Result<Self, CapErr> {
        Ok(self)
    }
    fn serialize_map(self, _len: Option<usize>) -> Result<Self, CapErr> {
        Ok(self)
    }
    fn serialize_struct(self, _name: &'static str, _len: usize) -> Result<Self, CapErr> {
        Ok(self)
    }
    fn serialize_struct_variant(
        self,
        _name: &'static str,
        _idx: u32,
        _variant: &'static str,
        _len: usize,
    ) -> Result<Self, CapErr> {
        Ok(self)
    }
}

impl serde::ser::SerializeStruct for &mut CaptureSerializer<'_> {
    type Ok = ();
    type Error = CapErr;
    fn serialize_field<T: ?Sized + serde::Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), CapErr> {
        self.0.push_str(key);
        self.0.push(':');
        value.serialize(&mut **self)
    }
    fn end(self) -> Result<(), CapErr> {
        Ok(())
    }
}
impl serde::ser::SerializeSeq for &mut CaptureSerializer<'_> {
    type Ok = ();
    type Error = CapErr;
    fn serialize_element<T: ?Sized + serde::Serialize>(&mut self, value: &T) -> Result<(), CapErr> {
        value.serialize(&mut **self)
    }
    fn end(self) -> Result<(), CapErr> {
        Ok(())
    }
}
impl serde::ser::SerializeTuple for &mut CaptureSerializer<'_> {
    type Ok = ();
    type Error = CapErr;
    fn serialize_element<T: ?Sized + serde::Serialize>(&mut self, value: &T) -> Result<(), CapErr> {
        value.serialize(&mut **self)
    }
    fn end(self) -> Result<(), CapErr> {
        Ok(())
    }
}
impl serde::ser::SerializeTupleStruct for &mut CaptureSerializer<'_> {
    type Ok = ();
    type Error = CapErr;
    fn serialize_field<T: ?Sized + serde::Serialize>(&mut self, value: &T) -> Result<(), CapErr> {
        value.serialize(&mut **self)
    }
    fn end(self) -> Result<(), CapErr> {
        Ok(())
    }
}
impl serde::ser::SerializeTupleVariant for &mut CaptureSerializer<'_> {
    type Ok = ();
    type Error = CapErr;
    fn serialize_field<T: ?Sized + serde::Serialize>(&mut self, value: &T) -> Result<(), CapErr> {
        value.serialize(&mut **self)
    }
    fn end(self) -> Result<(), CapErr> {
        Ok(())
    }
}
impl serde::ser::SerializeMap for &mut CaptureSerializer<'_> {
    type Ok = ();
    type Error = CapErr;
    fn serialize_key<T: ?Sized + serde::Serialize>(&mut self, key: &T) -> Result<(), CapErr> {
        key.serialize(&mut **self)
    }
    fn serialize_value<T: ?Sized + serde::Serialize>(&mut self, value: &T) -> Result<(), CapErr> {
        value.serialize(&mut **self)
    }
    fn end(self) -> Result<(), CapErr> {
        Ok(())
    }
}
impl serde::ser::SerializeStructVariant for &mut CaptureSerializer<'_> {
    type Ok = ();
    type Error = CapErr;
    fn serialize_field<T: ?Sized + serde::Serialize>(
        &mut self,
        _key: &'static str,
        value: &T,
    ) -> Result<(), CapErr> {
        value.serialize(&mut **self)
    }
    fn end(self) -> Result<(), CapErr> {
        Ok(())
    }
}

#[test]
fn sec_012_win32_hid_open_rejects_arbitrary_filesystem_path_before_createfile() -> TestResult {
    let victim = TempFileGuard::create("regular_file")?;
    let dev = DeviceInfo {
        path: victim.0.to_string_lossy().into_owned(),
        vid: 0x054C,
        pid: 0x0CE6,
        product_name: "Spoofed Path".to_string(),
        connection_mode: ConnectionMode::Bluetooth,
        serial: String::new(),
        is_edge: false,
        is_ds5_dongle: false,
        firmware_version: None,
        update_version: None,
        hardware_info: None,
        build_date: None,
    };

    let tr = Win32HidTransport::new(dev)?;
    let res = tr.open();
    assert!(
        res.is_err(),
        "Win32HidTransport::open must reject non-HID filesystem path before CreateFileW"
    );
    assert!(!tr.is_connected());
    assert_eq!(
        fs::metadata(&victim.0)?.len(),
        0,
        "Win32HidTransport must NEVER write HID output bytes into a regular file!"
    );
    Ok(())
}

#[test]
fn proto_004_mock_transport_send_bt_haptics_rejects_usb_mode() -> TestResult {
    let mock = MockTransport::new(ConnectionMode::Usb);
    mock.open()?;
    let res = mock.send_bt_haptics(&[0x11; 64]);
    assert!(
        res.is_err(),
        "send_bt_haptics must fail with UnsupportedMode when wire_mode != Bluetooth"
    );
    assert_eq!(mock.bt_haptics_count(), 0);
    Ok(())
}

#[test]
fn math_016_jitter_tracker_ignores_regressed_timestamps_without_inflating_next_delta() {
    let mut jt = JitterTracker::new(64);
    jt.record_timestamp_us(10_000);
    jt.record_timestamp_us(11_000); // delta = 1000 us
    // Out-of-order / regressed timestamp MUST NOT move last_ts_us backwards to 5_000!
    jt.record_timestamp_us(5_000);
    jt.record_timestamp_us(12_000); // delta from 11_000 = 1000 us (NOT 12_000 - 5_000 = 7_000!)

    let snap = jt.snapshot(false);
    assert_eq!(snap.sample_count, 2);
    assert_eq!(snap.p50_us, 1_000);
    assert_eq!(
        snap.p99_us, 1_000,
        "regressed timestamp corrupted subsequent delta: p99={}",
        snap.p99_us
    );
    assert_eq!(snap.max_jitter_us, 0);
}
