//! Read-only Windows Named Shared Memory reader for Assetto Corsa (`Local\acpmf_physics`),
//! AC EVO (`Local\acevo_pmf_physics`), and ETS2/ATS (`Local\SCSTelemetry`).

pub const AC_SHM_NAME: &str = "Local\\acpmf_physics";
pub const AC_EVO_SHM_NAME: &str = "Local\\acevo_pmf_physics";
pub const SCS_SHM_NAME: &str = "Local\\SCSTelemetry";

/// Opens an existing Windows named file mapping strictly read-only (`FILE_MAP_READ`) and copies
/// up to `byte_len` bytes. Returns `None` if the game is not currently exposing the mapping.
pub fn read_named_shm(name: &str, byte_len: usize) -> Option<Vec<u8>> {
    #[cfg(windows)]
    {
        win32_shm::read_named_shm_win32(name, byte_len)
    }
    #[cfg(not(windows))]
    {
        let _ = (name, byte_len);
        None
    }
}

#[cfg(windows)]
mod win32_shm {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Memory::{
        FILE_MAP_READ, MapViewOfFile, OpenFileMappingW, UnmapViewOfFile,
    };
    use windows::core::HSTRING;

    pub(crate) fn read_named_shm_win32(name: &str, byte_len: usize) -> Option<Vec<u8>> {
        if name.is_empty() || byte_len == 0 || byte_len > 64 * 1024 {
            return None;
        }
        let wide = HSTRING::from(name);
        // SAFETY: Opening existing shared memory section strictly read-only. (WAIVER-004)
        let handle = unsafe { OpenFileMappingW(FILE_MAP_READ.0, false, &wide) }.ok()?;
        // SAFETY: Mapping read-only view of `byte_len` bytes; unmapped immediately below. (WAIVER-004)
        let view = unsafe { MapViewOfFile(handle, FILE_MAP_READ, 0, 0, byte_len) };
        let out = if view.Value.is_null() {
            None
        } else {
            let base = view.Value.cast::<u8>();
            let mut copied = Vec::with_capacity(byte_len);
            for offset in 0..byte_len {
                // SAFETY: View points to at least `byte_len` readable bytes; volatile byte reads
                // avoid forming a Rust `&[u8]` over memory mutated concurrently by another process. (WAIVER-004)
                copied.push(unsafe { std::ptr::read_volatile(base.add(offset)) });
            }
            // SAFETY: Matching UnmapViewOfFile for MapViewOfFile. (WAIVER-004)
            let _ = unsafe { UnmapViewOfFile(view) };
            Some(copied)
        };
        // SAFETY: Closing handle opened by OpenFileMappingW. (WAIVER-004)
        let _ = unsafe { CloseHandle(handle) };
        out
    }
}
