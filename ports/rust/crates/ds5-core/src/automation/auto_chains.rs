//! Per-game Auto-Chain automation rules (`auto_chains.json` v0.8.3-compatible persistence).

use std::path::PathBuf;

use crate::config::{
    AutoChainRule, MAX_CONFIG_BYTES, atomic_write_json_file, quarantine_corrupt_file,
    read_bounded_json_file,
};
use crate::error::CoreError;

pub struct AutoChainStore {
    path: Option<PathBuf>,
    rules: Vec<AutoChainRule>,
}

impl AutoChainStore {
    pub fn load_or_empty(path: Option<PathBuf>) -> Self {
        let rules = match path.as_ref() {
            Some(p)
                if ds5_safety::reparse::refuse_symlink_or_reparse(p).is_ok()
                    && std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file()) =>
            {
                match read_bounded_json_file(p, MAX_CONFIG_BYTES) {
                    Ok(txt) => match serde_json::from_str::<Vec<AutoChainRule>>(&txt) {
                        Ok(parsed) => parsed,
                        Err(_) => {
                            quarantine_corrupt_file(p);
                            Vec::new()
                        }
                    },
                    Err(CoreError::InvalidInput(_)) => {
                        quarantine_corrupt_file(p);
                        Vec::new()
                    }
                    Err(_) => Vec::new(),
                }
            }
            _ => Vec::new(),
        };
        Self { path, rules }
    }

    /// Export an owned snapshot of configured rules for Zero-PII backup serialization.
    pub fn export_rules(&self) -> Vec<AutoChainRule> {
        self.rules.iter().take(256).cloned().collect()
    }

    pub fn replace_all(&mut self, rules: Vec<AutoChainRule>) -> Result<(), CoreError> {
        if rules.len() > 256 {
            return Err(CoreError::InvalidInput(
                "auto_chains exceeds 256 rule limit".into(),
            ));
        }
        self.rules = rules;
        if let Some(ref path) = self.path {
            let json = serde_json::to_string_pretty(&self.rules)
                .map_err(|e| CoreError::Storage(format!("serialize auto_chains: {e}")))?;
            atomic_write_json_file(path, &json)?;
        }
        Ok(())
    }

    pub fn match_exe(&self, exe_name: &str) -> Option<&AutoChainRule> {
        let low = exe_name.trim().to_ascii_lowercase();
        self.rules
            .iter()
            .find(|r| r.enabled && r.match_exe.trim().eq_ignore_ascii_case(&low))
    }
}
