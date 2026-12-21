//! Single-instance Win32 Mutex guard scoped to the current user session.

pub struct SingleInstanceGuard {
    #[cfg(windows)]
    handle: windows::Win32::Foundation::HANDLE,
    already_running: bool,
}

impl SingleInstanceGuard {
    pub fn acquire(sid_hash: &str) -> Result<Self, String> {
        #[cfg(windows)]
        {
            use windows::Win32::Foundation::{ERROR_ALREADY_EXISTS, GetLastError};
            use windows::Win32::System::Threading::CreateMutexW;
            use windows::core::HSTRING;

            let name = HSTRING::from(format!("Local\\DS5SenseLink_SingleInstance_{sid_hash}"));
            // SAFETY: Creating per-user session mutex (WAIVER-006).
            let handle = unsafe { CreateMutexW(None, false, &name) }
                .map_err(|e| format!("CreateMutexW failed: {e}"))?;
            // SAFETY: Checking ERROR_ALREADY_EXISTS immediately after CreateMutexW (WAIVER-006).
            let already_running = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
            Ok(Self {
                handle,
                already_running,
            })
        }
        #[cfg(not(windows))]
        {
            let _ = sid_hash;
            Ok(Self {
                already_running: false,
            })
        }
    }

    pub fn already_running(&self) -> bool {
        self.already_running
    }
}

#[cfg(windows)]
impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        // SAFETY: Closing mutex handle acquired in `acquire` (WAIVER-006).
        let _ = unsafe { windows::Win32::Foundation::CloseHandle(self.handle) };
    }
}
