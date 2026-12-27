//! Domain errors and leaf primitives (`SharedList`, `sanitize_profile_id`, `is_disallowed_text_char`)
//! for the DS5SenseLink core application engine.

use std::ops::Deref;
use std::sync::Arc;

use ds5_safety::paths::is_windows_reserved_filename;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("invalid identifier or parameter: {0}")]
    InvalidInput(String),

    #[error("profile not found: {0}")]
    ProfileNotFound(String),

    #[error("protocol violation: {0}")]
    Protocol(#[from] ds5_protocol::ProtocolError),

    #[error("safety guard rejected operation: {0}")]
    Safety(#[from] ds5_safety::SafetyError),

    #[error("transport error: {0}")]
    Transport(#[from] ds5_transport::TransportError),

    #[error("audio error: {0}")]
    Audio(#[from] ds5_audio::AudioError),

    #[error("telemetry error: {0}")]
    Telemetry(#[from] ds5_telemetry::TelemetryError),

    #[error("mod bridge error: {0}")]
    Mods(#[from] ds5_mods::ModsError),

    #[error("persistence error: {0}")]
    Storage(String),

    #[error("engine channel closed")]
    EngineClosed,
}

/// True when `ch` is a control character, invisible zero-width/BOM character, or Unicode BiDi
/// override/isolate/mark (`BUG-017`).
pub(crate) fn is_disallowed_text_char(ch: char) -> bool {
    let cp = ch as u32;
    ch.is_control()
        || (0x2028..=0x202E).contains(&cp)
        || (0x2066..=0x2069).contains(&cp)
        || matches!(cp, 0x061C | 0x200B | 0x200E | 0x200F | 0xFEFF)
}

/// Validates and trims an ASCII profile identifier (`^[a-zA-Z0-9_-]{1,48}$`, non-reserved on Windows).
pub fn sanitize_profile_id(id: &str) -> Result<String, CoreError> {
    if id.chars().any(is_disallowed_text_char) {
        return Err(CoreError::InvalidInput(
            "profile_id must not contain control or BiDi characters".into(),
        ));
    }
    let clean = id.trim();
    if clean.is_empty()
        || clean.len() > 48
        || !clean
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        || is_windows_reserved_filename(clean)
    {
        return Err(CoreError::InvalidInput(format!(
            "invalid profile_id '{clean}': expected ^[a-zA-Z0-9_-]{{1,48}}$"
        )));
    }
    Ok(clean.to_string())
}

/// Immutable `Arc<[T]>` collection wrapper (`PERF-003`) providing O(1) cloning and O(1) pointer
/// equality on unchanged 125 Hz engine ticks while remaining 100% drop-in compatible with `&[T]`,
/// `for item in &list`, and transparent JSON array serialization.
#[derive(Debug)]
pub struct SharedList<T>(Arc<[T]>);

impl<T> SharedList<T> {
    pub fn new(items: Vec<T>) -> Self {
        Self(Arc::from(items))
    }

    pub fn as_slice(&self) -> &[T] {
        &self.0
    }

    pub fn ptr_eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl<T> Clone for SharedList<T> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<T> Default for SharedList<T> {
    fn default() -> Self {
        Self(Arc::from(Vec::new()))
    }
}

impl<T> Deref for SharedList<T> {
    type Target = [T];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<T> AsRef<[T]> for SharedList<T> {
    fn as_ref(&self) -> &[T] {
        &self.0
    }
}

impl<T> From<Vec<T>> for SharedList<T> {
    fn from(items: Vec<T>) -> Self {
        Self::new(items)
    }
}

impl<T> From<Arc<[T]>> for SharedList<T> {
    fn from(arc: Arc<[T]>) -> Self {
        Self(arc)
    }
}

impl<T: PartialEq> PartialEq for SharedList<T> {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0) || *self.0 == *other.0
    }
}

impl<T: Eq> Eq for SharedList<T> {}

impl<T: PartialEq> PartialEq<Vec<T>> for SharedList<T> {
    fn eq(&self, other: &Vec<T>) -> bool {
        *self.0 == *other.as_slice()
    }
}

impl<T: PartialEq> PartialEq<[T]> for SharedList<T> {
    fn eq(&self, other: &[T]) -> bool {
        *self.0 == *other
    }
}

impl<T: PartialEq> PartialEq<&[T]> for SharedList<T> {
    fn eq(&self, other: &&[T]) -> bool {
        *self.0 == **other
    }
}

impl<'a, T> IntoIterator for &'a SharedList<T> {
    type Item = &'a T;
    type IntoIter = std::slice::Iter<'a, T>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

impl<T: Clone> IntoIterator for SharedList<T> {
    type Item = T;
    type IntoIter = std::vec::IntoIter<T>;

    fn into_iter(self) -> Self::IntoIter {
        Vec::from(&*self.0).into_iter()
    }
}

impl<T: Serialize> Serialize for SharedList<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for SharedList<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let vec = Vec::<T>::deserialize(deserializer)?;
        Ok(Self::new(vec))
    }
}
