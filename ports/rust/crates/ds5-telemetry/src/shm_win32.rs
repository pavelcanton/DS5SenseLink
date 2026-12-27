//! Read-only Windows Named Shared Memory reader for Assetto Corsa (`Local\acpmf_physics`,
//! `Local\acpmf_graphics`), AC EVO (`Local\acevo_pmf_physics`), and ETS2/ATS (`Local\SCSTelemetry`).

use std::sync::atomic::{Ordering, fence};

pub const AC_SHM_NAME: &str = "Local\\acpmf_physics";
pub const AC_GRAPHICS_SHM_NAME: &str = "Local\\acpmf_graphics";
pub const AC_EVO_SHM_NAME: &str = "Local\\acevo_pmf_physics";
pub const SCS_SHM_NAME: &str = "Local\\SCSTelemetry";
pub const MAX_SHM_READ_BYTES: usize = 64 * 1024;
pub const MAX_SEQLOCK_RETRIES: usize = 4;

/// Injectable read-only shared-memory provider seam for deterministic offline testing (`SEC-015` / `TEST-005`).
pub trait ShmReader: Send + Sync {
    fn read_shm(&self, name: &str, byte_len: usize) -> Option<Vec<u8>>;
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Win32ShmReader;

impl ShmReader for Win32ShmReader {
    fn read_shm(&self, name: &str, byte_len: usize) -> Option<Vec<u8>> {
        read_named_shm(name, byte_len)
    }
}

/// Lock-free double-read consistency snapshot protecting readers from torn frames while an
/// external game process mutates shared memory concurrently (`SEC-015`).
pub fn read_consistent_seqlock_with<F>(
    byte_len: usize,
    max_retries: usize,
    mut read_pass: F,
) -> Option<Vec<u8>>
where
    F: FnMut(&mut [u8]),
{
    if byte_len == 0 || byte_len > MAX_SHM_READ_BYTES {
        return None;
    }
    let mut buf_a = vec![0u8; byte_len];
    let mut buf_b = vec![0u8; byte_len];
    read_pass(&mut buf_a);
    fence(Ordering::Acquire);
    for _ in 0..max_retries.max(1) {
        read_pass(&mut buf_b);
        if buf_a == buf_b {
            return Some(buf_a);
        }
        buf_a.copy_from_slice(&buf_b);
        fence(Ordering::Acquire);
    }
    None
}

/// Returns `true` iff a Windows virtual memory `Protect` mask permits user-mode reads without
/// `PAGE_NOACCESS` or `PAGE_GUARD` faults (`SEC-015`).
pub fn is_readable_page_protection(protect_bits: u32) -> bool {
    const NOACCESS: u32 = 0x01;
    const READONLY: u32 = 0x02;
    const READWRITE: u32 = 0x04;
    const WRITECOPY: u32 = 0x08;
    const EXEC_READ: u32 = 0x20;
    const EXEC_READWRITE: u32 = 0x40;
    const EXEC_WRITECOPY: u32 = 0x80;
    const GUARD: u32 = 0x100;

    if (protect_bits & (NOACCESS | GUARD)) != 0 {
        return false;
    }
    matches!(
        protect_bits & 0xFF,
        READONLY | READWRITE | WRITECOPY | EXEC_READ | EXEC_READWRITE | EXEC_WRITECOPY
    )
}

/// Opens an existing Windows named file mapping strictly read-only (`FILE_MAP_READ`), validates
/// committed readable pages via `VirtualQuery`, and returns a tear-free double-read snapshot of
/// `byte_len` bytes (`SEC-015`). Returns `None` if absent, invalid, uncommitted, or persistently torn.
pub fn read_named_shm(name: &str, byte_len: usize) -> Option<Vec<u8>> {
    if name.is_empty() || name.contains('\0') || byte_len == 0 || byte_len > MAX_SHM_READ_BYTES {
        return None;
    }
    #[cfg(windows)]
    {
        win32_shm::read_named_shm_win32(name, byte_len)
    }
    #[cfg(not(windows))]
    {
        None
    }
}

#[cfg(windows)]
mod win32_shm {
    use std::ffi::c_void;

    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::System::Memory::{
        FILE_MAP_READ, MEM_COMMIT, MEMORY_BASIC_INFORMATION, MEMORY_MAPPED_VIEW_ADDRESS,
        MapViewOfFile, OpenFileMappingW, UnmapViewOfFile, VirtualQuery,
    };
    use windows::core::HSTRING;

    use super::{MAX_SEQLOCK_RETRIES, is_readable_page_protection, read_consistent_seqlock_with};

    struct OwnedMappingHandle(HANDLE);

    impl Drop for OwnedMappingHandle {
        fn drop(&mut self) {
            // SAFETY: [WAIVER-004] Closing valid owned file-mapping handle returned by `OpenFileMappingW`.
            let _ = unsafe { CloseHandle(self.0) };
        }
    }

    struct MappedViewGuard(MEMORY_MAPPED_VIEW_ADDRESS);

    impl Drop for MappedViewGuard {
        fn drop(&mut self) {
            // SAFETY: [WAIVER-004] Unmapping non-null read-only view returned by `MapViewOfFile` before closing handle.
            let _ = unsafe { UnmapViewOfFile(self.0) };
        }
    }

    /// Verifies that every byte in `[base, base + byte_len)` resides in `MEM_COMMIT` memory with
    /// readable protection (`SEC-015`: prevents `STATUS_ACCESS_VIOLATION` on `SEC_RESERVE` squatters).
    fn verify_committed_readable_range(base: *const u8, byte_len: usize) -> bool {
        let mbi_size = std::mem::size_of::<MEMORY_BASIC_INFORMATION>();
        let mut offset = 0usize;
        while offset < byte_len {
            let query_ptr = base.wrapping_add(offset);
            let mut mbi = MEMORY_BASIC_INFORMATION::default();
            // SAFETY: [WAIVER-004] `VirtualQuery` safely inspects virtual page metadata without dereferencing `query_ptr`.
            let ret = unsafe { VirtualQuery(Some(query_ptr.cast::<c_void>()), &mut mbi, mbi_size) };
            if ret != mbi_size
                || mbi.State != MEM_COMMIT
                || !is_readable_page_protection(mbi.Protect.0)
            {
                return false;
            }
            let region_off = (query_ptr as usize).saturating_sub(mbi.BaseAddress as usize);
            let avail = mbi.RegionSize.saturating_sub(region_off);
            if avail == 0 {
                return false;
            }
            offset = offset.saturating_add(avail);
        }
        true
    }

    pub(crate) fn read_named_shm_win32(name: &str, byte_len: usize) -> Option<Vec<u8>> {
        let wide = HSTRING::from(name);
        // SAFETY: [WAIVER-004] `name` was verified free of interior NULs; opening section strictly `FILE_MAP_READ`.
        let raw_handle = unsafe { OpenFileMappingW(FILE_MAP_READ.0, false, &wide) }.ok()?;
        let mapping = OwnedMappingHandle(raw_handle);

        // SAFETY: [WAIVER-004] Mapping read-only view; unmapped deterministically by `MappedViewGuard` before `mapping` drops.
        let raw_view = unsafe { MapViewOfFile(mapping.0, FILE_MAP_READ, 0, 0, byte_len) };
        if raw_view.Value.is_null() {
            return None;
        }
        let view = MappedViewGuard(raw_view);
        let base = view.0.Value.cast::<u8>().cast_const();

        if !verify_committed_readable_range(base, byte_len) {
            return None;
        }

        read_consistent_seqlock_with(byte_len, MAX_SEQLOCK_RETRIES, |dst| {
            for (idx, slot) in dst.iter_mut().enumerate() {
                // SAFETY: [WAIVER-004] `verify_committed_readable_range` proved `[base, base + byte_len)` is `MEM_COMMIT`
                // and readable while `view` stays mapped; volatile byte reads avoid Rust `&[u8]` aliasing UB on shared memory.
                *slot = unsafe { std::ptr::read_volatile(base.add(idx)) };
            }
        })
    }
}
