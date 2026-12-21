//! Zero-HWND Windows cfgmgr32 HID and audio-render hot-plug notification watcher.

use std::sync::Arc;

use crate::error::TransportError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HotplugEvent {
    HidArrival,
    HidRemoval,
    AudioRenderArrival,
    AudioRenderRemoval,
}

type EventCallback = Arc<dyn Fn(HotplugEvent) + Send + Sync>;

pub struct HotplugWatcher {
    #[cfg(windows)]
    registrations: Vec<win32_cm::CmRegistration>,
    #[cfg(not(windows))]
    _marker: (),
}

impl HotplugWatcher {
    pub fn start(on_event: EventCallback) -> Result<Self, TransportError> {
        #[cfg(windows)]
        {
            let registrations = win32_cm::register_all(on_event)?;
            Ok(Self { registrations })
        }
        #[cfg(not(windows))]
        {
            let _ = on_event;
            Ok(Self { _marker: () })
        }
    }

    pub fn active_count(&self) -> usize {
        #[cfg(windows)]
        {
            self.registrations.len()
        }
        #[cfg(not(windows))]
        {
            0
        }
    }
}

#[cfg(windows)]
mod win32_cm {
    use std::ffi::c_void;

    use windows::Win32::Devices::DeviceAndDriverInstallation::{
        CM_NOTIFY_ACTION, CM_NOTIFY_ACTION_DEVICEINTERFACEARRIVAL,
        CM_NOTIFY_ACTION_DEVICEINTERFACEREMOVAL, CM_NOTIFY_EVENT_DATA, CM_NOTIFY_FILTER,
        CM_NOTIFY_FILTER_0, CM_NOTIFY_FILTER_0_0, CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE,
        CM_Register_Notification, CM_Unregister_Notification, CR_SUCCESS, HCMNOTIFICATION,
    };
    use windows::core::GUID;

    use super::*;

    const GUID_HID_INTERFACE: GUID = GUID::from_u128(0x4D1E55B2_F16F_11CF_88CB_001111000030);
    const GUID_AUDIO_RENDER: GUID = GUID::from_u128(0xE6327CAD_DCEC_4949_AE8A_991E976A79D2);

    struct CallbackContext {
        is_hid: bool,
        callback: EventCallback,
    }

    pub(crate) struct CmRegistration {
        handle: HCMNOTIFICATION,
        ctx_ptr: *mut CallbackContext,
    }

    // SAFETY: `HCMNOTIFICATION` is an opaque kernel notification registration handle and `ctx_ptr`
    // owns a `Send + Sync` heap allocation freed strictly after `CM_Unregister_Notification`. (WAIVER-002)
    unsafe impl Send for CmRegistration {}

    impl Drop for CmRegistration {
        fn drop(&mut self) {
            // SAFETY: `CM_Unregister_Notification` synchronously drains all in-flight callbacks
            // before returning, so reclaiming `ctx_ptr` immediately afterward cannot UAF. (WAIVER-002)
            unsafe {
                let _ = CM_Unregister_Notification(self.handle);
                drop(Box::from_raw(self.ctx_ptr));
            }
        }
    }

    // SAFETY: Win32 cfgmgr32 notification callback ABI; context pointer is pinned until Drop unregisters. (WAIVER-002)
    unsafe extern "system" fn cm_trampoline(
        _hnotify: HCMNOTIFICATION,
        context: *const c_void,
        action: CM_NOTIFY_ACTION,
        _event_data: *const CM_NOTIFY_EVENT_DATA,
        _event_data_size: u32,
    ) -> u32 {
        if context.is_null() {
            return 0;
        }
        // SAFETY: `context` points to a live `CallbackContext` pinned until after unregister. (WAIVER-002)
        let ctx = unsafe { &*context.cast::<CallbackContext>() };
        let ev = match (ctx.is_hid, action) {
            (true, CM_NOTIFY_ACTION_DEVICEINTERFACEARRIVAL) => Some(HotplugEvent::HidArrival),
            (true, CM_NOTIFY_ACTION_DEVICEINTERFACEREMOVAL) => Some(HotplugEvent::HidRemoval),
            (false, CM_NOTIFY_ACTION_DEVICEINTERFACEARRIVAL) => {
                Some(HotplugEvent::AudioRenderArrival)
            }
            (false, CM_NOTIFY_ACTION_DEVICEINTERFACEREMOVAL) => {
                Some(HotplugEvent::AudioRenderRemoval)
            }
            _ => None,
        };
        if let Some(event) = ev {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                (ctx.callback)(event);
            }));
        }
        0
    }

    fn register_one(
        guid: GUID,
        is_hid: bool,
        callback: EventCallback,
    ) -> Result<CmRegistration, TransportError> {
        let filter = CM_NOTIFY_FILTER {
            cbSize: std::mem::size_of::<CM_NOTIFY_FILTER>() as u32,
            Flags: 0,
            FilterType: CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE,
            Reserved: 0,
            u: CM_NOTIFY_FILTER_0 {
                DeviceInterface: CM_NOTIFY_FILTER_0_0 { ClassGuid: guid },
            },
        };
        let ctx_ptr = Box::into_raw(Box::new(CallbackContext { is_hid, callback }));
        let mut handle = HCMNOTIFICATION::default();
        // SAFETY: `filter` is initialized and `ctx_ptr` stays valid until `Drop` after unregister. (WAIVER-002)
        let cr = unsafe {
            CM_Register_Notification(
                &filter,
                Some(ctx_ptr.cast::<c_void>()),
                Some(cm_trampoline),
                &mut handle,
            )
        };
        if cr != CR_SUCCESS {
            // SAFETY: Registration failed so callback cannot fire; reclaim `ctx_ptr`. (WAIVER-002)
            unsafe { drop(Box::from_raw(ctx_ptr)) };
            return Err(TransportError::Io(format!(
                "CM_Register_Notification failed (CONFIGRET={})",
                cr.0
            )));
        }
        Ok(CmRegistration { handle, ctx_ptr })
    }

    pub(crate) fn register_all(
        callback: EventCallback,
    ) -> Result<Vec<CmRegistration>, TransportError> {
        let hid = register_one(GUID_HID_INTERFACE, true, Arc::clone(&callback))?;
        let audio = register_one(GUID_AUDIO_RENDER, false, callback)?;
        Ok(vec![hid, audio])
    }
}
