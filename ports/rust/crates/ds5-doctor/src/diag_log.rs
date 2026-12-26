//! Size-bounded rotating Zero-PII diagnostic logger (refuses symlinks/NTFS junctions).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use ds5_safety::paths::{read_file_with_retry, rename_with_retry};
use ds5_safety::pii::scrub_pii;
use ds5_safety::reparse::{ensure_safe_dir_all, refuse_symlink_or_reparse};

const MAX_LOG_BYTES: u64 = 512 * 1024;
const MAX_ROTATIONS: usize = 3;

pub struct RotatingDiagLog {
    path: PathBuf,
}

impl RotatingDiagLog {
    pub fn open(log_path: impl AsRef<Path>) -> Result<Self, String> {
        let path = log_path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            ensure_safe_dir_all(parent).map_err(|e| e.to_string())?;
        }
        refuse_symlink_or_reparse(&path).map_err(|e| e.to_string())?;
        Ok(Self { path })
    }

    pub fn append_line(&self, level: &str, message: &str) -> Result<(), String> {
        refuse_symlink_or_reparse(&self.path).map_err(|e| e.to_string())?;
        if let Ok(meta) = fs::symlink_metadata(&self.path)
            && meta.len() >= MAX_LOG_BYTES
        {
            self.rotate()?;
        }
        let clean = scrub_pii(message).replace(['\r', '\n'], " ");
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|e| e.to_string())?;
        writeln!(f, "[{level}] {clean}").map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn read_tail(&self, max_bytes: usize) -> String {
        if refuse_symlink_or_reparse(&self.path).is_err()
            || !fs::symlink_metadata(&self.path).is_ok_and(|m| m.is_file())
        {
            return String::new();
        }
        let raw = read_file_with_retry(&self.path, 6)
            .ok()
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .unwrap_or_default();
        let tail = if raw.len() > max_bytes {
            let start = raw.len() - max_bytes;
            let safe_start = raw.ceil_char_boundary(start);
            &raw[safe_start..]
        } else {
            &raw
        };
        scrub_pii(tail)
    }

    fn rotate(&self) -> Result<(), String> {
        refuse_symlink_or_reparse(&self.path).map_err(|e| e.to_string())?;
        for idx in (1..MAX_ROTATIONS).rev() {
            let src = self.rotated_path(idx);
            let dst = self.rotated_path(idx + 1);
            if refuse_symlink_or_reparse(&src).is_err() || refuse_symlink_or_reparse(&dst).is_err()
            {
                return Err("refused symlink/reparse point during log rotation".to_string());
            }
            if fs::symlink_metadata(&src).is_ok() {
                let _ = rename_with_retry(&src, &dst, 8);
            }
        }
        let dst1 = self.rotated_path(1);
        refuse_symlink_or_reparse(&dst1).map_err(|e| e.to_string())?;
        let _ = rename_with_retry(&self.path, &dst1, 8);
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
