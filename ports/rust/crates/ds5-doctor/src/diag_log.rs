//! Size-bounded rotating Zero-PII diagnostic logger (refuses symlinks/NTFS junctions).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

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
        if !self.path.is_file() || refuse_symlink_or_reparse(&self.path).is_err() {
            return String::new();
        }
        let raw = fs::read_to_string(&self.path).unwrap_or_default();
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
        for idx in (1..MAX_ROTATIONS).rev() {
            let src = self.rotated_path(idx);
            let dst = self.rotated_path(idx + 1);
            if src.exists() {
                let _ = fs::rename(src, dst);
            }
        }
        let dst1 = self.rotated_path(1);
        let _ = fs::rename(&self.path, dst1);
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
