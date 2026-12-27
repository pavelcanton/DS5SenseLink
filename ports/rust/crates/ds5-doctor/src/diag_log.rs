#![forbid(unsafe_code)]

//! Size-bounded rotating Zero-PII diagnostic logger (`BUG-025`, `SEC-011`, `QW-FEAT-04`).

use std::collections::HashMap;
use std::fmt::Display;
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use ds5_safety::paths::rename_with_retry;
use ds5_safety::pii::scrub_pii;
use ds5_safety::reparse::{
    ensure_safe_dir_all, open_regular_file_no_reparse, refuse_symlink_or_reparse,
};

const MAX_LOG_BYTES: u64 = 512 * 1024;
const MAX_ROTATIONS: usize = 3;
const MAX_SINGLE_MESSAGE_CHARS: usize = 8 * 1024;
const MAX_TAIL_READ_CAP: usize = 1024 * 1024;
const TAIL_LINE_ALIGNMENT_LOOKBACK: usize = 4096;
const MAX_RATE_LIMIT_KEYS: usize = 64;

fn scrub_err<E: Display>(err: E) -> String {
    scrub_pii(&err.to_string())
}

pub struct RotatingDiagLog {
    path: PathBuf,
    write_lock: Mutex<()>,
    rate_limit: Mutex<HashMap<String, Instant>>,
}

fn sanitize_log_level(raw_level: &str) -> String {
    let stripped: String = raw_level
        .chars()
        .filter(|c| !c.is_control() && *c != '[' && *c != ']')
        .take(24)
        .collect();
    let scrubbed = scrub_pii(stripped.trim())
        .chars()
        .filter(|c| !c.is_control() && *c != '[' && *c != ']')
        .take(24)
        .collect::<String>();
    let trimmed = scrubbed.trim();
    if trimmed.is_empty() {
        "INFO".to_string()
    } else {
        trimmed.to_string()
    }
}

fn sanitize_log_message(message: &str) -> String {
    let bounded: String = message.chars().take(MAX_SINGLE_MESSAGE_CHARS).collect();
    scrub_pii(&bounded).replace(['\r', '\n'], " ")
}

impl RotatingDiagLog {
    pub fn open(log_path: impl AsRef<Path>) -> Result<Self, String> {
        let path = log_path.as_ref().to_path_buf();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            ensure_safe_dir_all(parent).map_err(scrub_err)?;
        }
        refuse_symlink_or_reparse(&path).map_err(scrub_err)?;
        Ok(Self {
            path,
            write_lock: Mutex::new(()),
            rate_limit: Mutex::new(HashMap::new()),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn append_line(&self, level: &str, message: &str) -> Result<(), String> {
        let _guard = self.write_lock.lock().unwrap_or_else(|p| p.into_inner());
        refuse_symlink_or_reparse(&self.path).map_err(scrub_err)?;

        let clean_level = sanitize_log_level(level);
        let clean_msg = sanitize_log_message(message);
        let entry = format!("[{clean_level}] {clean_msg}\n");

        if let Ok(meta) = fs::symlink_metadata(&self.path) {
            if !meta.is_file() {
                return Err("diagnostic log target is not a regular file".into());
            }
            if meta.len() >= MAX_LOG_BYTES
                || (meta.len() > 0
                    && meta.len().saturating_add(entry.len() as u64) > MAX_LOG_BYTES)
            {
                self.rotate_locked()?;
            }
        }

        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(scrub_err)?;
        f.write_all(entry.as_bytes()).map_err(scrub_err)?;
        Ok(())
    }

    /// Rate-limited Zero-PII lifecycle logger (`QW-FEAT-04` / `BUG-025`) preventing high-frequency
    /// HID/WASAPI/yield error loops from churning disk while populating `diag_tail.log`.
    pub fn append_rate_limited(
        &self,
        level: &str,
        event_key: &str,
        min_interval: Duration,
        message: &str,
    ) -> Result<bool, String> {
        let key: String = event_key.chars().take(64).collect();
        let now = Instant::now();
        {
            let mut map = self.rate_limit.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(&last) = map.get(&key)
                && now.duration_since(last) < min_interval
            {
                return Ok(false);
            }
            if map.len() >= MAX_RATE_LIMIT_KEYS && !map.contains_key(&key) {
                map.clear();
            }
            map.insert(key, now);
        }
        self.append_line(level, message)?;
        Ok(true)
    }

    /// Bounded, symlink-refusing, lossy-UTF-8 tail reader that aligns to full line boundaries
    /// BEFORE `scrub_pii` so mid-token slicing can never leak partial PII tokens (`BUG-025`, `SEC-011`).
    pub fn read_tail(&self, max_bytes: usize) -> String {
        if max_bytes == 0 || refuse_symlink_or_reparse(&self.path).is_err() {
            return String::new();
        }
        let Ok(mut fh) = open_regular_file_no_reparse(&self.path, 6) else {
            return String::new();
        };
        let file_len = fh.metadata().map(|m| m.len()).unwrap_or(0);
        if file_len == 0 {
            return String::new();
        }

        let capped_max = max_bytes.min(MAX_TAIL_READ_CAP);
        let window_bytes = capped_max.saturating_add(TAIL_LINE_ALIGNMENT_LOOKBACK) as u64;
        let offset = file_len.saturating_sub(window_bytes);
        if fh.seek(SeekFrom::Start(offset)).is_err() {
            return String::new();
        }

        let to_read = (file_len - offset) as usize;
        let mut raw_buf = Vec::with_capacity(to_read);
        if fh.take(to_read as u64).read_to_end(&mut raw_buf).is_err() {
            return String::new();
        }

        let decoded = String::from_utf8_lossy(&raw_buf);
        let line_aligned: &str = if offset > 0 {
            match decoded.find('\n') {
                Some(nl) if nl + 1 < decoded.len() => &decoded[nl + 1..],
                _ => &decoded,
            }
        } else {
            &decoded
        };

        let scrubbed = scrub_pii(line_aligned);
        if scrubbed.len() <= capped_max {
            return scrubbed;
        }

        let min_start = scrubbed.len() - capped_max;
        let char_start = scrubbed.ceil_char_boundary(min_start);
        if let Some(rel_nl) = scrubbed[char_start..].find('\n')
            && char_start + rel_nl + 1 < scrubbed.len()
        {
            return scrubbed[char_start + rel_nl + 1..].to_string();
        }
        scrubbed[char_start..].to_string()
    }

    fn rotate_locked(&self) -> Result<(), String> {
        refuse_symlink_or_reparse(&self.path).map_err(scrub_err)?;
        for idx in (1..MAX_ROTATIONS).rev() {
            let src = self.rotated_path(idx);
            let dst = self.rotated_path(idx + 1);
            refuse_symlink_or_reparse(&src).map_err(scrub_err)?;
            refuse_symlink_or_reparse(&dst).map_err(scrub_err)?;
            if fs::symlink_metadata(&dst).is_ok_and(|m| !m.is_file()) {
                return Err("log rotation destination is not a regular file".into());
            }
            if let Ok(src_meta) = fs::symlink_metadata(&src) {
                if !src_meta.is_file() {
                    return Err("log rotation source is not a regular file".into());
                }
                if let Err(e) = rename_with_retry(&src, &dst, 8)
                    && e.kind() != std::io::ErrorKind::NotFound
                {
                    return Err(scrub_err(e));
                }
            }
        }
        let dst1 = self.rotated_path(1);
        refuse_symlink_or_reparse(&dst1).map_err(scrub_err)?;
        if fs::symlink_metadata(&dst1).is_ok_and(|m| !m.is_file()) {
            return Err("log rotation destination is not a regular file".into());
        }
        rename_with_retry(&self.path, &dst1, 8).map_err(scrub_err)?;
        Ok(())
    }

    fn rotated_path(&self, idx: usize) -> PathBuf {
        let name = self
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("ds5.log");
        self.path.with_file_name(format!("{name}.{idx}"))
    }
}
