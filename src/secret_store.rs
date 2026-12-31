//! Optional OS credential store for profile secrets.
//!
//! OFF by default: nothing here is written unless the user enables
//! the "OSの資格情報ストアに保存" toggle for a profile and saves that
//! profile. With the toggle off, behavior is identical to before —
//! secrets are kept in memory only and never reach disk or any store.
//!
//! [`KeyringStore`] uses the `keyring` crate (service `splunk-gpui`,
//! user `profile:<name>`, one entry holding a JSON blob of
//! [`ProfileSecrets`]): Windows Credential Manager on Windows, macOS
//! Keychain on Apple platforms, and the Linux Secret Service (D-Bus)
//! via the `sync-secret-service` + `vendored` features (pure-Rust D-Bus
//! client plumbing via `dbus-secret-service`; no system libdbus dev
//! package / `dbus-1.pc` needed at build time) with `crypto-rust`.
//! All features are declared in Cargo.toml as requested; if that
//! combination ever stops building, fall back to target-specific
//! dependencies (`windows-native` on Windows, `apple-native` on Apple,
//! `sync-secret-service`/`vendored`/`crypto-rust` elsewhere).
//!
//! Tests MUST NOT touch the real OS keyring: they use [`MemoryStore`]
//! (injected into the front-end as a `dyn SecretStore`) or
//! [`FailingStore`]. Error strings returned here never contain secret
//! values (keyring errors do not embed the stored password, and JSON
//! parse failures are reported generically).

use std::collections::BTreeMap;
#[cfg(test)]
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

const SERVICE: &str = "splunk-gpui";

/// Secrets belonging to one profile. Serialized as a single JSON blob
/// in the OS credential store when the user opts in.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileSecrets {
    pub mcp_authorization: Option<String>,
    pub cf_access_client_id: Option<String>,
    pub cf_access_client_secret: Option<String>,
    pub api_key: Option<String>,
    /// Extra header values by name (`name -> value`).
    pub extra_header_values: BTreeMap<String, String>,
}

impl std::fmt::Debug for ProfileSecrets {
    /// Manual Debug with values redacted: only presence and header
    /// NAMES are shown, never secret values.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        fn present(v: &Option<String>) -> Option<&'static str> {
            v.as_ref().map(|_| "***")
        }
        let header_names: Vec<&str> = self.extra_header_values.keys().map(String::as_str).collect();
        f.debug_struct("ProfileSecrets")
            .field("mcp_authorization", &present(&self.mcp_authorization))
            .field("cf_access_client_id", &present(&self.cf_access_client_id))
            .field("cf_access_client_secret", &present(&self.cf_access_client_secret))
            .field("api_key", &present(&self.api_key))
            .field("extra_header_values", &header_names)
            .finish()
    }
}

/// Storage backend for profile secrets. Implementations must never
/// include secret values in error strings.
pub trait SecretStore: Send + Sync {
    /// Load secrets for `profile`. A missing entry is `Ok(None)`, not
    /// an error.
    fn load(&self, profile: &str) -> Result<Option<ProfileSecrets>, String>;
    fn save(&self, profile: &str, secrets: &ProfileSecrets) -> Result<(), String>;
    /// Delete secrets for `profile`. A missing entry is `Ok(())`.
    fn delete(&self, profile: &str) -> Result<(), String>;
}

fn entry_for(profile: &str) -> Result<keyring::Entry, String> {
    keyring::Entry::new(SERVICE, &format!("profile:{profile}"))
        .map_err(|e| e.to_string())
}

/// OS credential store via the `keyring` crate. Constructing it does
/// not touch the OS store; only load/save/delete do.
#[derive(Debug, Default)]
pub struct KeyringStore;

impl KeyringStore {
    pub fn new() -> Self {
        Self
    }
}

impl SecretStore for KeyringStore {
    fn load(&self, profile: &str) -> Result<Option<ProfileSecrets>, String> {
        let entry = entry_for(profile)?;
        match entry.get_password() {
            Ok(blob) => {
                // Never echo the blob (or a parse error derived from
                // it) into the message: it contains secrets.
                let secrets: ProfileSecrets = serde_json::from_str(&blob)
                    .map_err(|_| "資格情報ストアのデータが不正です".to_string())?;
                Ok(Some(secrets))
            }
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }

    fn save(&self, profile: &str, secrets: &ProfileSecrets) -> Result<(), String> {
        let entry = entry_for(profile)?;
        let blob = serde_json::to_string(secrets)
            .map_err(|_| "資格情報ストアへの保存データの作成に失敗しました".to_string())?;
        entry.set_password(&blob).map_err(|e| e.to_string())
    }

    fn delete(&self, profile: &str) -> Result<(), String> {
        let entry = entry_for(profile)?;
        match entry.delete_credential() {
            Ok(()) => Ok(()),
            Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }
}

/// In-memory store for tests. Clones share the same underlying map, so
/// a test can keep a handle to inspect what the front-end saved.
#[cfg(test)]
#[derive(Clone, Default)]
pub struct MemoryStore {
    entries: Arc<Mutex<BTreeMap<String, ProfileSecrets>>>,
}

#[cfg(test)]
impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.lock().map(|g| g.is_empty()).unwrap_or(true)
    }
}

#[cfg(test)]
impl SecretStore for MemoryStore {
    fn load(&self, profile: &str) -> Result<Option<ProfileSecrets>, String> {
        let g = self.entries.lock().map_err(|_| "memory store poisoned".to_string())?;
        Ok(g.get(profile).cloned())
    }

    fn save(&self, profile: &str, secrets: &ProfileSecrets) -> Result<(), String> {
        let mut g = self.entries.lock().map_err(|_| "memory store poisoned".to_string())?;
        g.insert(profile.to_string(), secrets.clone());
        Ok(())
    }

    fn delete(&self, profile: &str) -> Result<(), String> {
        let mut g = self.entries.lock().map_err(|_| "memory store poisoned".to_string())?;
        g.remove(profile);
        Ok(())
    }
}

/// Test double whose every operation fails with a fixed, secret-free
/// message. Used to verify graceful degradation (no panic, profile
/// non-secret part still saves, Japanese status message shown).
#[cfg(test)]
pub struct FailingStore;

#[cfg(test)]
impl SecretStore for FailingStore {
    fn load(&self, _profile: &str) -> Result<Option<ProfileSecrets>, String> {
        Err("failing-store: load unavailable".to_string())
    }
    fn save(&self, _profile: &str, _secrets: &ProfileSecrets) -> Result<(), String> {
        Err("failing-store: save unavailable".to_string())
    }
    fn delete(&self, _profile: &str) -> Result<(), String> {
        Err("failing-store: delete unavailable".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> ProfileSecrets {
        ProfileSecrets {
            mcp_authorization: Some("Bearer mcp-token-marker".into()),
            cf_access_client_id: Some("cf-id-marker".into()),
            cf_access_client_secret: Some("cf-secret-marker".into()),
            api_key: Some("sk-api-key-marker".into()),
            extra_header_values: BTreeMap::from([
                ("X-Api-Key".to_string(), "header-value-marker".to_string()),
            ]),
        }
    }

    #[test]
    fn memory_store_roundtrip_and_delete() {
        let store = MemoryStore::new();
        // No entry: load is Ok(None), delete is Ok(()).
        assert_eq!(store.load("work").unwrap(), None);
        store.delete("work").unwrap();
        store.save("work", &sample()).unwrap();
        assert_eq!(store.load("work").unwrap(), Some(sample()));
        // Clones share state (tests keep a handle while injecting).
        let clone = store.clone();
        assert_eq!(clone.load("work").unwrap(), Some(sample()));
        clone.delete("work").unwrap();
        assert_eq!(store.load("work").unwrap(), None);
        assert!(store.is_empty());
    }

    #[test]
    fn profile_secrets_debug_is_redacted() {
        let dbg = format!("{:?}", sample());
        for secret in [
            "mcp-token-marker",
            "cf-id-marker",
            "cf-secret-marker",
            "sk-api-key-marker",
            "header-value-marker",
        ] {
            assert!(!dbg.contains(secret), "Debug leaked {secret}: {dbg}");
        }
        assert!(dbg.contains("***"), "dbg: {dbg}");
        // Header names (not values) may be shown.
        assert!(dbg.contains("X-Api-Key"), "dbg: {dbg}");
    }

    #[test]
    fn failing_store_errors_are_secret_free() {
        let store = FailingStore;
        let s = sample();
        for result in [
            format!("{:?}", store.load("work").map_err(|e| e)),
            format!("{:?}", store.save("work", &s).map_err(|e| e)),
            format!("{:?}", store.delete("work").map_err(|e| e)),
        ] {
            assert!(result.contains("failing-store"), "result: {result}");
            assert!(!result.contains("marker"), "result leaked secret: {result}");
        }
    }

    #[test]
    fn keyring_store_construction_is_inert() {
        // Building the store must not touch the OS credential store;
        // only load/save/delete do (tests never call those on it).
        let _store = KeyringStore::new();
    }
}
