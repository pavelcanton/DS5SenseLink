//! Single-instance Win32 Mutex guard scoped to the current user session (`CONCURRENCY-014`,
//! `SEC-024`, `TEST-012`: strict mutex key validation, owner-only user-SID + Medium-IL DACL,
//! `ERROR_ACCESS_DENIED` elevated-primary handoff without handle leaks, injectable backend).

pub const MAX_MUTEX_KEY_LEN: usize = 64;

/// Strictly validates a session mutex key or custom pipe suffix (`CONCURRENCY-014`, `SEC-024`):
/// rejects empty strings, >64 chars, NUL bytes, path separators (`\`, `/`), whitespace, and non-ASCII.
pub fn validate_session_key(raw: &str) -> Result<&str, String> {
    if raw.is_empty() || raw.len() > MAX_MUTEX_KEY_LEN {
        return Err("invalid session mutex key length (expected 1..=64 ASCII chars)".into());
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(
            "invalid session mutex key characters (only ASCII alphanumeric, '_', and '-' allowed)"
                .into(),
        );
    }
    Ok(raw)
}

/// Injectable single-instance mutex backend seam for deterministic unit testing (`TEST-012`).
pub trait MutexBackend {
    type Token;
    fn acquire_named_mutex(
        &self,
        full_name: &str,
        user_sid: Option<&str>,
    ) -> Result<(Option<Self::Token>, bool), String>;
}

/// Production Win32 `CreateMutexW` backend with current-user SID DACL and `ERROR_ACCESS_DENIED` handling.
#[derive(Debug, Default, Clone, Copy)]
pub struct Win32MutexBackend;

#[cfg(windows)]
pub struct OwnedMutexHandle(windows::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl Drop for OwnedMutexHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0.0.is_null() {
            // SAFETY: Closing owned Win32 mutex handle acquired in `acquire_named_mutex` once (WAIVER-006).
            let _ = unsafe { windows::Win32::Foundation::CloseHandle(self.0) };
        }
    }
}

#[cfg(not(windows))]
pub struct OwnedMutexHandle;

impl MutexBackend for Win32MutexBackend {
    type Token = OwnedMutexHandle;

    fn acquire_named_mutex(
        &self,
        full_name: &str,
        user_sid: Option<&str>,
    ) -> Result<(Option<Self::Token>, bool), String> {
        #[cfg(windows)]
        {
            win32_mutex::acquire_win32_mutex(full_name, user_sid)
        }
        #[cfg(not(windows))]
        {
            let _ = (full_name, user_sid);
            Ok((Some(OwnedMutexHandle), false))
        }
    }
}

pub struct SingleInstanceGuard<T = OwnedMutexHandle> {
    _token: Option<T>,
    already_running: bool,
}

impl SingleInstanceGuard<OwnedMutexHandle> {
    pub fn acquire(sid_hash: &str) -> Result<Self, String> {
        let user_sid = ds5_safety::reparse::query_current_user_sid().ok();
        Self::acquire_with_backend(&Win32MutexBackend, sid_hash, user_sid.as_deref())
    }

    pub fn acquire_with_sid(sid_hash: &str, user_sid: Option<&str>) -> Result<Self, String> {
        Self::acquire_with_backend(&Win32MutexBackend, sid_hash, user_sid)
    }
}

impl<T> SingleInstanceGuard<T> {
    pub fn acquire_with_backend<B>(
        backend: &B,
        sid_hash: &str,
        user_sid: Option<&str>,
    ) -> Result<Self, String>
    where
        B: MutexBackend<Token = T>,
    {
        let clean_key = validate_session_key(sid_hash)?;
        let full_name = format!(r"Local\DS5SenseLink_SingleInstance_{clean_key}");
        let (token, already_running) = backend.acquire_named_mutex(&full_name, user_sid)?;
        Ok(Self {
            _token: token,
            already_running,
        })
    }

    pub fn already_running(&self) -> bool {
        self.already_running
    }
}

#[cfg(windows)]
mod win32_mutex {
    use std::mem::size_of;

    use windows::Win32::Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, GetLastError, HLOCAL, LocalFree,
    };
    use windows::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows::Win32::System::Threading::CreateMutexW;
    use windows::core::HSTRING;

    use super::OwnedMutexHandle;

    struct LocalSdGuard(PSECURITY_DESCRIPTOR);

    impl Drop for LocalSdGuard {
        fn drop(&mut self) {
            if !self.0.0.is_null() {
                // SAFETY: Freeing SDDL security descriptor allocated via LocalAlloc once (WAIVER-006).
                let _ = unsafe { LocalFree(Some(HLOCAL(self.0.0))) };
            }
        }
    }

    pub(crate) fn acquire_win32_mutex(
        full_name: &str,
        user_sid: Option<&str>,
    ) -> Result<(Option<OwnedMutexHandle>, bool), String> {
        let wide_name = HSTRING::from(full_name);

        let mut sd_guard: Option<LocalSdGuard> = None;
        let mut sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: std::ptr::null_mut(),
            bInheritHandle: false.into(),
        };

        if let Some(sid) = user_sid.map(str::trim).filter(|s| !s.is_empty()) {
            let sddl = HSTRING::from(format!(
                "O:{sid}D:P(A;;GA;;;{sid})S:(ML;;NW;;;ME)"
            ));
            let mut sd = PSECURITY_DESCRIPTOR::default();
            // SAFETY: Converting validated current-user SID SDDL string; freed by LocalSdGuard (WAIVER-006).
            unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    &sddl,
                    SDDL_REVISION_1,
                    &mut sd,
                    None,
                )
            }
            .map_err(|e| format!("SingleInstance SDDL build failed: {e}"))?;
            sa.lpSecurityDescriptor = sd.0;
            sd_guard = Some(LocalSdGuard(sd));
        }

        let sa_ptr = sd_guard.as_ref().map(|_| &raw const sa);

        // SAFETY: Creating named per-user session mutex; `GetLastError()` read before `sd_guard` drops (WAIVER-006).
        let create_res = unsafe { CreateMutexW(sa_ptr, false, &wide_name) };
        // SAFETY: Capturing thread-local `GetLastError()` immediately before any `LocalFree` drop runs (WAIVER-006).
        let last_err = unsafe { GetLastError() };
        drop(sd_guard);

        match create_res {
            Ok(handle) => {
                if last_err == ERROR_ALREADY_EXISTS {
                    // CONCURRENCY-014: close duplicate handle immediately when another primary owns the mutex.
                    // SAFETY: Closing duplicate mutex handle returned on ERROR_ALREADY_EXISTS (WAIVER-006).
                    let _ = unsafe { CloseHandle(handle) };
                    Ok((None, true))
                } else {
                    Ok((Some(OwnedMutexHandle(handle)), false))
                }
            }
            Err(e) => {
                // CONCURRENCY-014: if an elevated primary instance already created the mutex in our session,
                // `CreateMutexW` returns `ERROR_ACCESS_DENIED` — treat cleanly as `already_running = true`.
                if last_err == ERROR_ACCESS_DENIED
                    || e.code() == ERROR_ACCESS_DENIED.to_hresult()
                {
                    Ok((None, true))
                } else {
                    Err(format!("CreateMutexW failed: {e}"))
                }
            }
        }
    }
}
