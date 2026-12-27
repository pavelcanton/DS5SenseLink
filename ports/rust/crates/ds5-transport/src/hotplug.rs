//! Zero-HWND Windows cfgmgr32 HID and audio-render hot-plug notification watcher.

use std::ffi::c_void;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;

use crate::error::TransportError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HotplugEvent {
    HidArrival,
    HidRemoval,
    AudioRenderArrival,
    AudioRenderRemoval,
}

pub type EventCallback = Arc<dyn Fn(HotplugEvent) + Send + Sync>;
pub type RawNotifyHandle = usize;

pub const CM_CR_SUCCESS: u32 = 0;
pub const CM_ACTION_ARRIVAL: u32 = 0;
pub const CM_ACTION_REMOVAL: u32 = 1;
pub const CM_ACTION_OTHER: u32 = 0xFFFF;

const ACTIVE_TID_SLOTS: usize = 4;

/// Narrow OS abstraction seam for `cfgmgr32` notification registration (`CONCURRENCY-002` / `TEST-008`).
pub trait CfgMgrBackend: Send + Sync + 'static {
    fn current_thread_id(&self) -> u32;
    fn register_interface_notify(
        &self,
        is_hid: bool,
        ctx_ptr: *mut c_void,
    ) -> Result<RawNotifyHandle, u32>;
    fn unregister_notify(&self, handle: RawNotifyHandle) -> u32;
}

struct CallbackContext {
    is_hid: bool,
    callback: EventCallback,
    active_tids: [AtomicU32; ACTIVE_TID_SLOTS],
}

impl CallbackContext {
    fn new(is_hid: bool, callback: EventCallback) -> Self {
        Self {
            is_hid,
            callback,
            active_tids: std::array::from_fn(|_| AtomicU32::new(0)),
        }
    }

    fn enter_tid(&self, tid: u32) -> Option<usize> {
        if tid == 0 {
            return None;
        }
        for (idx, slot) in self.active_tids.iter().enumerate() {
            if slot
                .compare_exchange(0, tid, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Some(idx);
            }
        }
        None
    }

    fn leave_tid(&self, slot_idx: Option<usize>) {
        if let Some(idx) = slot_idx {
            self.active_tids[idx].store(0, Ordering::Release);
        }
    }

    fn is_tid_active(&self, tid: u32) -> bool {
        tid != 0
            && self
                .active_tids
                .iter()
                .any(|slot| slot.load(Ordering::Acquire) == tid)
    }
}

struct ActiveTidGuard<'a> {
    ctx: &'a CallbackContext,
    slot_idx: Option<usize>,
}

impl Drop for ActiveTidGuard<'_> {
    fn drop(&mut self) {
        self.ctx.leave_tid(self.slot_idx);
    }
}

/// Invokes a pinned `CallbackContext` from either the real Win32 `cm_trampoline` or an offline test backend.
///
/// # Safety
/// `ctx_ptr` must be either null or a live `*const CallbackContext` created by `HotplugWatcher`
/// whose `CM_Unregister_Notification` has not yet completed with `CM_CR_SUCCESS`.
// SAFETY: [WAIVER-002] Win32/test trampoline contract requires caller to pass null or a pinned `CallbackContext` pointer.
pub unsafe fn dispatch_cm_notification(ctx_ptr: *const c_void, action_code: u32, tid: u32) {
    if ctx_ptr.is_null() {
        return;
    }
    // SAFETY: [WAIVER-002] Caller guarantees `ctx_ptr` points to a live `CallbackContext` pinned until unregister succeeds.
    let ctx = unsafe { &*ctx_ptr.cast::<CallbackContext>() };
    let _tid_guard = ActiveTidGuard {
        ctx,
        slot_idx: ctx.enter_tid(tid),
    };
    let ev = match (ctx.is_hid, action_code) {
        (true, CM_ACTION_ARRIVAL) => Some(HotplugEvent::HidArrival),
        (true, CM_ACTION_REMOVAL) => Some(HotplugEvent::HidRemoval),
        (false, CM_ACTION_ARRIVAL) => Some(HotplugEvent::AudioRenderArrival),
        (false, CM_ACTION_REMOVAL) => Some(HotplugEvent::AudioRenderRemoval),
        _ => None,
    };
    if let Some(event) = ev {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            (ctx.callback)(event);
        }));
    }
}

struct CmRegistration {
    backend: Arc<dyn CfgMgrBackend>,
    handle: RawNotifyHandle,
    ctx_ptr: *mut CallbackContext,
}

// SAFETY: [WAIVER-002] `handle` is an opaque OS notification registration handle and `ctx_ptr`
// owns a `Send + Sync` heap allocation freed strictly after `unregister_notify == CM_CR_SUCCESS`.
unsafe impl Send for CmRegistration {}

impl Drop for CmRegistration {
    fn drop(&mut self) {
        let cur_tid = self.backend.current_thread_id();
        // SAFETY: [WAIVER-002] `self.ctx_ptr` was allocated in `register_one` and has not yet been reclaimed.
        let is_reentrant = unsafe { (*self.ctx_ptr).is_tid_active(cur_tid) };
        if is_reentrant {
            // CONCURRENCY-002: Never call CM_Unregister_Notification or Box::from_raw on the active
            // cfgmgr32 callback thread (deadlocks Windows & causes UAF on the live callback frame).
            let backend = Arc::clone(&self.backend);
            let handle = self.handle;
            let raw_addr = self.ctx_ptr as usize;
            let _ = thread::Builder::new()
                .name("ds5-cm-unreg".to_string())
                .spawn(move || {
                    let ctx_ptr = raw_addr as *mut CallbackContext;
                    for _ in 0..200 {
                        // SAFETY: [WAIVER-002] `ctx_ptr` stays live until `unregister_notify` succeeds below.
                        if !unsafe { (*ctx_ptr).is_tid_active(cur_tid) } {
                            break;
                        }
                        thread::yield_now();
                    }
                    if backend.unregister_notify(handle) == CM_CR_SUCCESS {
                        // SAFETY: [WAIVER-002] Unregistration succeeded off the callback thread; safe to reclaim Box.
                        unsafe { drop(Box::from_raw(ctx_ptr)) };
                    }
                });
            // If thread spawn fails, leaking `ctx_ptr` prevents UAF while registered with the OS.
            return;
        }

        if self.backend.unregister_notify(self.handle) == CM_CR_SUCCESS {
            // SAFETY: [WAIVER-002] `unregister_notify` returned `CM_CR_SUCCESS`, draining all in-flight callbacks.
            unsafe { drop(Box::from_raw(self.ctx_ptr)) };
        }
        // If `unregister_notify` failed, intentionally leak `self.ctx_ptr` rather than risking callback UAF.
    }
}

fn register_one(
    backend: &Arc<dyn CfgMgrBackend>,
    is_hid: bool,
    callback: EventCallback,
) -> Result<CmRegistration, TransportError> {
    let ctx_ptr = Box::into_raw(Box::new(CallbackContext::new(is_hid, callback)));
    match backend.register_interface_notify(is_hid, ctx_ptr.cast::<c_void>()) {
        Ok(handle) if handle != 0 => Ok(CmRegistration {
            backend: Arc::clone(backend),
            handle,
            ctx_ptr,
        }),
        Ok(_) => {
            // Defensive: OS returned CR_SUCCESS with a null/invalid handle; leak `ctx_ptr` rather than UAF.
            Err(TransportError::Io(
                "CM_Register_Notification returned invalid null handle".into(),
            ))
        }
        Err(cr) => {
            // SAFETY: [WAIVER-002] Registration failed (`cr != CR_SUCCESS`), so no callback can ever fire.
            unsafe { drop(Box::from_raw(ctx_ptr)) };
            Err(TransportError::Io(format!(
                "CM_Register_Notification failed (CONFIGRET={cr})"
            )))
        }
    }
}

pub struct HotplugWatcher {
    registrations: Vec<CmRegistration>,
}

impl HotplugWatcher {
    pub fn start(on_event: EventCallback) -> Result<Self, TransportError> {
        #[cfg(windows)]
        {
            Self::start_with_backend(on_event, Arc::new(win32_cm::Win32CfgMgrBackend))
        }
        #[cfg(not(windows))]
        {
            let _ = on_event;
            Ok(Self {
                registrations: Vec::new(),
            })
        }
    }

    pub fn start_with_backend(
        on_event: EventCallback,
        backend: Arc<dyn CfgMgrBackend>,
    ) -> Result<Self, TransportError> {
        let hid = register_one(&backend, true, Arc::clone(&on_event))?;
        let audio = register_one(&backend, false, on_event)?;
        Ok(Self {
            registrations: vec![hid, audio],
        })
    }

    pub fn active_count(&self) -> usize {
        self.registrations.len()
    }
}

#[cfg(windows)]
pub mod win32_cm {
    use std::ffi::c_void;

    use windows::Win32::Devices::DeviceAndDriverInstallation::{
        CM_NOTIFY_ACTION, CM_NOTIFY_ACTION_DEVICEINTERFACEARRIVAL,
        CM_NOTIFY_ACTION_DEVICEINTERFACEREMOVAL, CM_NOTIFY_EVENT_DATA, CM_NOTIFY_FILTER,
        CM_NOTIFY_FILTER_0_0, CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE, CM_Register_Notification,
        CM_Unregister_Notification, CR_SUCCESS, HCMNOTIFICATION,
    };
    use windows::Win32::System::Threading::GetCurrentThreadId;
    use windows::core::GUID;

    use super::{
        CM_ACTION_ARRIVAL, CM_ACTION_OTHER, CM_ACTION_REMOVAL, CM_CR_SUCCESS, CfgMgrBackend,
        RawNotifyHandle, dispatch_cm_notification,
    };

    const GUID_HID_INTERFACE: GUID = GUID::from_u128(0x4D1E55B2_F16F_11CF_88CB_001111000030);
    const GUID_AUDIO_RENDER: GUID = GUID::from_u128(0xE6327CAD_DCEC_4949_AE8A_991E976A79D2);

    /// Zero-initializes all 416 bytes of `CM_NOTIFY_FILTER` (including the 384-byte union tail)
    /// before writing only the 16-byte `DeviceInterface.ClassGuid` field in-place (`CONCURRENCY-002`).
    #[allow(clippy::field_reassign_with_default)]
    pub fn build_zeroed_interface_filter(guid: GUID) -> CM_NOTIFY_FILTER {
        let mut filter = CM_NOTIFY_FILTER::default();
        filter.cbSize = std::mem::size_of::<CM_NOTIFY_FILTER>() as u32;
        filter.FilterType = CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE;
        filter.u.DeviceInterface = CM_NOTIFY_FILTER_0_0 { ClassGuid: guid };
        filter
    }

    // SAFETY: [WAIVER-002] Win32 cfgmgr32 notification callback ABI; `context` is validated & pinned until unregister.
    unsafe extern "system" fn cm_trampoline(
        _hnotify: HCMNOTIFICATION,
        context: *const c_void,
        action: CM_NOTIFY_ACTION,
        _event_data: *const CM_NOTIFY_EVENT_DATA,
        _event_data_size: u32,
    ) -> u32 {
        let code = match action {
            CM_NOTIFY_ACTION_DEVICEINTERFACEARRIVAL => CM_ACTION_ARRIVAL,
            CM_NOTIFY_ACTION_DEVICEINTERFACEREMOVAL => CM_ACTION_REMOVAL,
            _ => CM_ACTION_OTHER,
        };
        // SAFETY: [WAIVER-002] Querying current Win32 thread ID for re-entrant Drop detection.
        let tid = unsafe { GetCurrentThreadId() };
        // SAFETY: [WAIVER-002] `context` was passed to `CM_Register_Notification` and stays valid until unregister succeeds.
        unsafe { dispatch_cm_notification(context, code, tid) };
        0
    }

    #[derive(Debug, Clone, Copy, Default)]
    pub struct Win32CfgMgrBackend;

    impl CfgMgrBackend for Win32CfgMgrBackend {
        fn current_thread_id(&self) -> u32 {
            // SAFETY: [WAIVER-002] Thread-safe read-only query of current OS thread identifier.
            unsafe { GetCurrentThreadId() }
        }

        fn register_interface_notify(
            &self,
            is_hid: bool,
            ctx_ptr: *mut c_void,
        ) -> Result<RawNotifyHandle, u32> {
            let guid = if is_hid {
                GUID_HID_INTERFACE
            } else {
                GUID_AUDIO_RENDER
            };
            let filter = build_zeroed_interface_filter(guid);
            let mut handle = HCMNOTIFICATION::default();
            // SAFETY: [WAIVER-002] `filter` is fully zero-initialized and `ctx_ptr` stays live until `CM_Unregister_Notification` succeeds.
            let cr = unsafe {
                CM_Register_Notification(
                    &filter,
                    Some(ctx_ptr.cast_const()),
                    Some(cm_trampoline),
                    &mut handle,
                )
            };
            if cr != CR_SUCCESS {
                return Err(cr.0);
            }
            if handle.is_invalid() || handle.0.is_null() {
                return Ok(0);
            }
            Ok(handle.0 as RawNotifyHandle)
        }

        fn unregister_notify(&self, handle: RawNotifyHandle) -> u32 {
            let hcm = HCMNOTIFICATION(handle as *mut c_void);
            // SAFETY: [WAIVER-002] `hcm` was returned by `CM_Register_Notification` and is unregistered off the callback thread.
            let cr = unsafe { CM_Unregister_Notification(hcm) };
            if cr == CR_SUCCESS {
                CM_CR_SUCCESS
            } else {
                cr.0.max(1)
            }
        }
    }
}
