//! Per-game Auto-Chain automation rules (`auto_chains.json` v0.8.3-compatible persistence)
//! with write-before-commit safety, 256-rule/depth-16/non-empty `match_exe` validation (`BUG-019`),
//! and O(1) `SharedList` caching (`PERF-003`).

use std::cell::RefCell;
use std::path::PathBuf;

use serde_json::Value;

use crate::config::{
    AutoChainRule, BoundedReadOutcome, MAX_AUTO_CHAIN_RULES, MAX_CONFIG_BYTES,
    MAX_CONFIG_JSON_DEPTH, atomic_write_json_file, check_json_depth_iterative,
    check_raw_json_depth, read_bounded_json_classified, try_quarantine_corrupt_file,
};
use crate::error::{CoreError, SharedList};

pub struct AutoChainStore {
    path: Option<PathBuf>,
    rules: Vec<AutoChainRule>,
    cached_shared: RefCell<Option<SharedList<AutoChainRule>>>,
}

fn parse_and_validate_chains(txt: &str) -> Result<Vec<AutoChainRule>, CoreError> {
    check_raw_json_depth(txt, MAX_CONFIG_JSON_DEPTH)?;
    let val: Value = serde_json::from_str(txt)
        .map_err(|e| CoreError::InvalidInput(format!("invalid auto_chains JSON: {e}")))?;
    check_json_depth_iterative(&val, MAX_CONFIG_JSON_DEPTH)?;
    let parsed: Vec<AutoChainRule> = serde_json::from_value(val)
        .map_err(|e| CoreError::InvalidInput(format!("invalid auto_chains schema: {e}")))?;
    if parsed.len() > MAX_AUTO_CHAIN_RULES {
        return Err(CoreError::InvalidInput(
            "auto_chains exceeds 256 rule limit".into(),
        ));
    }
    for rule in &parsed {
        rule.validate()?;
    }
    Ok(parsed)
}

impl AutoChainStore {
    pub fn load_or_empty(path: Option<PathBuf>) -> Self {
        let rules = match path.as_ref() {
            Some(p) => match read_bounded_json_classified(p, MAX_CONFIG_BYTES) {
                BoundedReadOutcome::Text(txt) => match parse_and_validate_chains(&txt) {
                    Ok(valid) => valid,
                    Err(_) => {
                        let _ = try_quarantine_corrupt_file(p);
                        Vec::new()
                    }
                },
                BoundedReadOutcome::Corrupt(_) => {
                    let _ = try_quarantine_corrupt_file(p);
                    Vec::new()
                }
                BoundedReadOutcome::NotFound
                | BoundedReadOutcome::LockedOrIo(_)
                | BoundedReadOutcome::RefusedSafety => Vec::new(),
            },
            None => Vec::new(),
        };
        Self {
            path,
            rules,
            cached_shared: RefCell::new(None),
        }
    }

    /// Export an owned snapshot of configured rules for Zero-PII backup serialization.
    pub fn export_rules(&self) -> Vec<AutoChainRule> {
        self.rules
            .iter()
            .take(MAX_AUTO_CHAIN_RULES)
            .cloned()
            .collect()
    }

    /// O(1) `Arc`-backed rule list for 125 Hz snapshots (`PERF-003`).
    pub(crate) fn shared_rules(&self) -> SharedList<AutoChainRule> {
        let mut cache = self.cached_shared.borrow_mut();
        if let Some(ref list) = *cache {
            return list.clone();
        }
        let built = SharedList::new(self.export_rules());
        *cache = Some(built.clone());
        built
    }

    /// Validates and persists `rules` to disk BEFORE committing `self.rules` (`BUG-019`).
    pub fn replace_all(&mut self, rules: Vec<AutoChainRule>) -> Result<(), CoreError> {
        if rules.len() > MAX_AUTO_CHAIN_RULES {
            return Err(CoreError::InvalidInput(
                "auto_chains exceeds 256 rule limit".into(),
            ));
        }
        for rule in &rules {
            rule.validate()?;
        }
        let val = serde_json::to_value(&rules)
            .map_err(|e| CoreError::Storage(format!("serialize auto_chains value: {e}")))?;
        check_json_depth_iterative(&val, MAX_CONFIG_JSON_DEPTH)?;
        if let Some(ref path) = self.path {
            let json = serde_json::to_string_pretty(&val)
                .map_err(|e| CoreError::Storage(format!("serialize auto_chains: {e}")))?;
            atomic_write_json_file(path, &json)?;
        }
        self.rules = rules;
        *self.cached_shared.borrow_mut() = None;
        Ok(())
    }

    pub fn match_exe(&self, exe_name: &str) -> Option<&AutoChainRule> {
        let low = exe_name.trim().to_ascii_lowercase();
        if low.is_empty() {
            return None;
        }
        self.rules
            .iter()
            .find(|r| r.enabled && r.match_exe.trim().eq_ignore_ascii_case(&low))
    }
}
