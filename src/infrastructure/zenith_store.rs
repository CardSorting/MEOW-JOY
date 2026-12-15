// [LAYER: INFRASTRUCTURE]
//! Atomic JSON persistence for Zenith convergence sessions stored outside target repositories.

use crate::domain::interfaces::{IZenithStore, ZenithSession};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone)]
pub struct FsZenithStore {
    state_root: PathBuf,
}

impl FsZenithStore {
    pub fn new(state_root: Option<PathBuf>) -> Self {
        let resolved = state_root.unwrap_or_else(default_external_state_dir);
        Self {
            state_root: resolved,
        }
    }

    fn session_file(&self, session_id: &str) -> Result<PathBuf, String> {
        let safe = sanitize_session_id(session_id)?;
        Ok(self.state_root.join(format!("{safe}.json")))
    }
}

impl IZenithStore for FsZenithStore {
    fn load_session(&self, session_id: &str) -> Result<Option<ZenithSession>, String> {
        let path = self.session_file(session_id)?;
        if !path.exists() {
            return Ok(None);
        }
        let raw = fs::read_to_string(&path)
            .map_err(|e| format!("Failed to read zenith session `{session_id}`: {e}"))?;
        let parsed = serde_json::from_str::<ZenithSession>(&raw)
            .map_err(|e| format!("Corrupted zenith session `{session_id}`: {e}"))?;
        Ok(Some(parsed))
    }

    fn save_session(&self, session: &ZenithSession) -> Result<(), String> {
        fs::create_dir_all(&self.state_root)
            .map_err(|e| format!("Failed to create state dir {:?}: {e}", self.state_root))?;
        let path = self.session_file(&session.id)?;
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = path.with_extension(format!("json.tmp.{}.{seq}", std::process::id()));
        let json = serde_json::to_string_pretty(session)
            .map_err(|e| format!("Failed to serialize zenith session: {e}"))?;
        fs::write(&tmp, json).map_err(|e| format!("Failed to write temp zenith session: {e}"))?;
        fs::rename(&tmp, &path)
            .map_err(|e| format!("Failed to persist zenith session atomically: {e}"))?;
        Ok(())
    }

    fn list_sessions(&self) -> Result<Vec<ZenithSession>, String> {
        if !self.state_root.exists() {
            return Ok(Vec::new());
        }
        let mut sessions = Vec::new();
        let entries = fs::read_dir(&self.state_root)
            .map_err(|e| format!("Failed to read state dir: {e}"))?;
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) == Some("json") {
                if let Ok(raw) = fs::read_to_string(&path) {
                    if let Ok(session) = serde_json::from_str::<ZenithSession>(&raw) {
                        sessions.push(session);
                    }
                }
            }
        }
        sessions.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(sessions)
    }
}

fn sanitize_session_id(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(format!(
            "Invalid zenith session id `{raw}`: use 1-64 alphanumeric, `-`, or `_` characters."
        ));
    }
    Ok(trimmed.to_string())
}

pub fn default_external_state_dir() -> PathBuf {
    if let Ok(env_dir) = std::env::var("MEOW_JOY_STATE_DIR") {
        if !env_dir.trim().is_empty() {
            return PathBuf::from(env_dir).join("zenith");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home)
            .join(".local")
            .join("state")
            .join("meow-joy")
            .join("zenith");
    }
    std::env::temp_dir().join("meow-joy-zenith")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::models::ZenithPolicy;
    use std::collections::HashMap;
    use tempfile::TempDir;

    #[test]
    fn rejects_path_traversal_and_corrupt_json_and_handles_concurrent_saves() {
        let dir = TempDir::new().unwrap();
        let store = FsZenithStore::new(Some(dir.path().to_path_buf()));

        assert!(store.load_session("../evil").is_err());
        assert!(store.load_session("").is_err());
        assert!(store.load_session("valid_id-1").unwrap().is_none());

        fs::write(dir.path().join("broken.json"), "{not-json").unwrap();
        assert!(store.load_session("broken").is_err());

        let sample = ZenithSession {
            id: "s1".into(),
            root_dir: ".".into(),
            status: "active".into(),
            policy: ZenithPolicy::default(),
            current_tier_index: 0,
            regression_streak: 0,
            plateau_streak: 0,
            passes: Vec::new(),
            next_directive: None,
            metadata: HashMap::new(),
        };
        std::thread::scope(|s| {
            for _ in 0..4 {
                let st = &store;
                let sess = &sample;
                s.spawn(move || {
                    st.save_session(sess).unwrap();
                });
            }
        });
        assert_eq!(store.list_sessions().unwrap().len(), 1);
    }
}
