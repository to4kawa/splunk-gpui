//! Named connection profiles and the on-disk settings file (pure, no gpui).
//!
//! `settings.json` format: the legacy top-level keys `mcp_url`,
//! `api_base`, `model`, `tz_offset_hours` are kept exactly as before
//! (so older builds still read the file), plus the new optional keys
//! `active_profile` (string) and `profiles` (array of non-secret
//! profile objects). Loading an old file with only the four legacy
//! keys works identically to before; malformed `profiles` entries are
//! skipped rather than being fatal; unknown keys are ignored.
//!
//! Saving NEVER writes any secret: the types here simply have no
//! secret fields (no token, API key, CF-Access values, or extra header
//! VALUES — profiles store extra header NAMES only). Secrets for a
//! profile live only in the optional OS credential store
//! (see `crate::secret_store`), gated by [`Profile::use_keyring`].

use serde_json::{json, Value};

/// Non-secret settings persisted between restarts (MCP URL, LLM base/model,
/// time zone). Credentials are NEVER persisted here.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PersistedSettings {
    pub mcp_url: Option<String>,
    pub api_base: Option<String>,
    pub model: Option<String>,
    pub tz_offset_hours: Option<i32>,
}

/// One named connection profile. NON-SECRET only: extra headers are
/// stored by NAME; their values (like every other credential) are
/// never written to settings.json.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Profile {
    pub name: String,
    pub mcp_url: Option<String>,
    pub api_base: Option<String>,
    pub model: Option<String>,
    pub tz_offset_hours: Option<i32>,
    /// Extra header names (values are secrets and are not stored here).
    pub extra_header_names: Vec<String>,
    /// Whether this profile's secrets live in the OS credential store.
    pub use_keyring: bool,
}

/// The whole settings file: legacy top-level settings plus profiles.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SettingsFile {
    pub current: PersistedSettings,
    pub active_profile: Option<String>,
    pub profiles: Vec<Profile>,
}

/// Maximum profile-name length, in chars.
pub const MAX_PROFILE_NAME_CHARS: usize = 64;

/// Validate (and trim) a profile name: non-empty after trimming and at
/// most [`MAX_PROFILE_NAME_CHARS`] chars. Returns the trimmed name.
/// Error messages are Japanese and contain no values.
pub fn validate_profile_name(name: &str) -> Result<String, String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err("プロファイル名が空です".to_string());
    }
    if trimmed.chars().count() > MAX_PROFILE_NAME_CHARS {
        return Err(format!(
            "プロファイル名は{MAX_PROFILE_NAME_CHARS}文字以内で指定してください"
        ));
    }
    Ok(trimmed.to_string())
}

impl SettingsFile {
    pub fn profile(&self, name: &str) -> Option<&Profile> {
        self.profiles.iter().find(|p| p.name == name)
    }

    /// Insert or overwrite (case-sensitive) the profile with the same
    /// name. The name is trimmed/validated first.
    pub fn upsert_profile(&mut self, profile: Profile) -> Result<(), String> {
        let name = validate_profile_name(&profile.name)?;
        let mut profile = profile;
        profile.name = name;
        match self.profiles.iter_mut().find(|p| p.name == profile.name) {
            Some(existing) => *existing = profile,
            None => self.profiles.push(profile),
        }
        Ok(())
    }

    /// Delete a profile by (case-sensitive) name. Returns true when a
    /// profile was removed. Deleting the active profile clears it.
    pub fn delete_profile(&mut self, name: &str) -> bool {
        let before = self.profiles.len();
        self.profiles.retain(|p| p.name != name);
        let removed = self.profiles.len() != before;
        if removed && self.active_profile.as_deref() == Some(name) {
            self.active_profile = None;
        }
        removed
    }
}

fn opt_string(v: &serde_json::Value, key: &str) -> Option<Option<String>> {
    // None => malformed (present but wrong type); outer None only on "absent" handled by caller.
    match v.get(key) {
        None | Some(Value::Null) => Some(None),
        Some(Value::String(s)) => {
            let t = s.trim();
            Some(if t.is_empty() { None } else { Some(t.to_string()) })
        }
        Some(_) => None,
    }
}

fn parse_persisted(v: &Value) -> PersistedSettings {
    let get = |k: &str| {
        v.get(k)
            .and_then(|x| x.as_str())
            .map(|s| s.to_string())
            .filter(|s| !s.trim().is_empty())
    };
    PersistedSettings {
        mcp_url: get("mcp_url"),
        api_base: get("api_base"),
        model: get("model"),
        tz_offset_hours: v
            .get("tz_offset_hours")
            .and_then(|x| x.as_i64())
            .map(|n| n.clamp(-12, 14) as i32),
    }
}

/// Parse one profile object; malformed entries return None (skipped).
fn parse_profile(v: &Value) -> Option<Profile> {
    let obj = v.as_object()?;
    let name = validate_profile_name(obj.get("name")?.as_str()?).ok()?;
    let mcp_url = opt_string(v, "mcp_url")?;
    let api_base = opt_string(v, "api_base")?;
    let model = opt_string(v, "model")?;
    let tz_offset_hours = match v.get("tz_offset_hours") {
        None | Some(Value::Null) => None,
        Some(x) => Some(x.as_i64()?.clamp(-12, 14) as i32),
    };
    let use_keyring = match v.get("use_keyring") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return None,
    };
    let extra_header_names = match v.get("extra_header_names") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) => {
            let mut names: Vec<String> = Vec::new();
            for item in items {
                let s = item.as_str()?;
                let s = s.trim();
                if !s.is_empty() && !names.iter().any(|n| n.eq_ignore_ascii_case(s)) {
                    names.push(s.to_string());
                }
            }
            names
        }
        Some(_) => return None,
    };
    Some(Profile {
        name,
        mcp_url,
        api_base,
        model,
        tz_offset_hours,
        extra_header_names,
        use_keyring,
    })
}

/// Parse a settings-file JSON value into a [`SettingsFile`]. Unknown
/// keys are ignored; malformed profile entries (and later duplicates
/// of a case-sensitive name) are skipped.
pub fn settings_from_value(v: &Value) -> SettingsFile {
    let mut file = SettingsFile {
        current: parse_persisted(v),
        active_profile: opt_string(v, "active_profile").unwrap_or(None),
        profiles: Vec::new(),
    };
    if let Some(Value::Array(items)) = v.get("profiles") {
        for item in items {
            if let Some(p) = parse_profile(item) {
                if file.profile(&p.name).is_none() {
                    file.profiles.push(p);
                }
            }
        }
    }
    file
}

/// Serialize a [`SettingsFile`] to its JSON value. Only non-secret
/// fields exist in the type, and only those fields are written — no
/// token, API key, CF-Access value, or extra header value can appear.
pub fn settings_to_value(file: &SettingsFile) -> Value {
    let profiles: Vec<Value> = file
        .profiles
        .iter()
        .map(|p| {
            json!({
                "name": p.name,
                "mcp_url": p.mcp_url,
                "api_base": p.api_base,
                "model": p.model,
                "tz_offset_hours": p.tz_offset_hours,
                "extra_header_names": p.extra_header_names,
                "use_keyring": p.use_keyring,
            })
        })
        .collect();
    json!({
        "mcp_url": file.current.mcp_url,
        "api_base": file.current.api_base,
        "model": file.current.model,
        "tz_offset_hours": file.current.tz_offset_hours,
        "active_profile": file.active_profile,
        "profiles": profiles,
    })
}

pub fn serialize_settings(file: &SettingsFile) -> String {
    serde_json::to_string_pretty(&settings_to_value(file)).unwrap_or_default()
}

/// Load the full settings file. A missing file or invalid JSON yields
/// defaults (never an error, never a panic).
pub fn load_settings_from(path: Option<&std::path::Path>) -> SettingsFile {
    let Some(path) = path else { return SettingsFile::default() };
    let Ok(text) = std::fs::read_to_string(path) else { return SettingsFile::default() };
    let Ok(v) = serde_json::from_str::<Value>(&text) else { return SettingsFile::default() };
    if !v.is_object() {
        return SettingsFile::default();
    }
    settings_from_value(&v)
}

/// Save the full settings file (non-secret fields only — see
/// [`settings_to_value`]).
pub fn save_settings_to(path: Option<&std::path::Path>, file: &SettingsFile) {
    let Some(path) = path else { return };
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(path, serialize_settings(file));
}

/// Legacy loader: just the top-level [`PersistedSettings`], exactly as
/// older builds behaved. Kept for compatibility with existing callers.
#[allow(dead_code)]
pub fn load_persisted_from(path: Option<&std::path::Path>) -> PersistedSettings {
    load_settings_from(path).current
}

/// Legacy saver: update only the top-level settings, preserving any
/// profiles/active-profile already in the file.
#[allow(dead_code)]
pub fn save_persisted_to(path: Option<&std::path::Path>, s: &PersistedSettings) {
    let Some(path) = path else { return };
    let mut file = load_settings_from(Some(path));
    file.current = s.clone();
    save_settings_to(Some(path), &file);
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn profile(name: &str) -> Profile {
        Profile {
            name: name.to_string(),
            mcp_url: Some("https://mcp.example.invalid/mcp".into()),
            api_base: Some("https://api.example.invalid/v1".into()),
            model: Some("m1".into()),
            tz_offset_hours: Some(9),
            extra_header_names: vec!["X-Foo".into()],
            use_keyring: false,
        }
    }

    fn temp_path(tag: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("splunk-gpui-profiles-{tag}-{}.json", std::process::id()))
    }

    #[test]
    fn old_format_migration_legacy_keys_only() {
        let v = json!({
            "mcp_url": "https://mcp.example.invalid/mcp",
            "api_base": "https://api.example.invalid/v1",
            "model": "m1",
            "tz_offset_hours": -5,
        });
        let file = settings_from_value(&v);
        assert_eq!(file.current.mcp_url.as_deref(), Some("https://mcp.example.invalid/mcp"));
        assert_eq!(file.current.api_base.as_deref(), Some("https://api.example.invalid/v1"));
        assert_eq!(file.current.model.as_deref(), Some("m1"));
        assert_eq!(file.current.tz_offset_hours, Some(-5));
        assert_eq!(file.active_profile, None);
        assert!(file.profiles.is_empty());

        // And via a real file written the way an older build would.
        let path = temp_path("legacy");
        std::fs::write(&path, serde_json::to_string_pretty(&v).unwrap()).unwrap();
        let loaded = load_settings_from(Some(&path));
        assert_eq!(loaded, file);
        assert_eq!(load_persisted_from(Some(&path)).model.as_deref(), Some("m1"));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn round_trip_with_profiles() {
        let path = temp_path("roundtrip");
        let mut file = SettingsFile {
            current: PersistedSettings {
                mcp_url: Some("https://cur.example.invalid/mcp".into()),
                api_base: None,
                model: Some("cur-model".into()),
                tz_offset_hours: Some(3),
            },
            active_profile: Some("work".into()),
            profiles: vec![
                profile("work"),
                Profile {
                    use_keyring: true,
                    extra_header_names: vec!["X-A".into(), "X-B".into()],
                    ..profile("home")
                },
            ],
        };
        save_settings_to(Some(&path), &file);
        let loaded = load_settings_from(Some(&path));
        assert_eq!(loaded, file);
        // Mutating the in-memory copy does not affect the saved file.
        file.profiles.clear();
        assert_eq!(load_settings_from(Some(&path)).profiles.len(), 2);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn malformed_profiles_skipped_not_fatal() {
        let v = json!({
            "mcp_url": "https://mcp.example.invalid/mcp",
            "profiles": [
                {"name": "good", "mcp_url": "https://good.example.invalid/mcp"},
                {"mcp_url": "https://noname.example.invalid/mcp"},
                {"name": ""},
                {"name": "   "},
                "not-an-object",
                42,
                {"name": "bad-tz", "tz_offset_hours": "nine"},
                {"name": "bad-flag", "use_keyring": "yes"},
                {"name": "bad-headers", "extra_header_names": "X-Foo"},
                {"name": "good"},
                {"name": "good", "mcp_url": "https://dupe.example.invalid/mcp"},
                {"name": "  padded  "},
            ],
            "active_profile": "good",
            "unknown_top_level_key": {"anything": true},
        });
        let file = settings_from_value(&v);
        let names: Vec<&str> = file.profiles.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, vec!["good", "padded"], "profiles: {:?}", file.profiles);
        // First occurrence of a duplicate name wins.
        assert_eq!(file.profile("good").unwrap().mcp_url.as_deref(), Some("https://good.example.invalid/mcp"));
        assert_eq!(file.active_profile.as_deref(), Some("good"));
        assert_eq!(file.current.mcp_url.as_deref(), Some("https://mcp.example.invalid/mcp"));
    }

    #[test]
    fn unknown_profile_keys_ignored_and_header_names_deduped() {
        let v = json!({
            "profiles": [{
                "name": "p1",
                "some_future_secret_key": "should-be-ignored-12345",
                "extra_header_names": ["X-Foo", "x-foo", " ", "X-Bar"],
            }],
        });
        let file = settings_from_value(&v);
        let p = file.profile("p1").unwrap();
        assert_eq!(p.extra_header_names, vec!["X-Foo".to_string(), "X-Bar".to_string()]);
        let saved = serialize_settings(&file);
        assert!(!saved.contains("should-be-ignored-12345"), "saved: {saved}");
    }

    #[test]
    fn invalid_json_and_missing_file_yield_default() {
        let path = temp_path("invalid");
        std::fs::write(&path, "{not json").unwrap();
        assert_eq!(load_settings_from(Some(&path)), SettingsFile::default());
        assert_eq!(load_persisted_from(Some(&path)), PersistedSettings::default());
        let _ = std::fs::remove_file(&path);
        let missing = temp_path("does-not-exist");
        assert_eq!(load_settings_from(Some(&missing)), SettingsFile::default());
        assert_eq!(load_settings_from(None), SettingsFile::default());
        // Non-object JSON is also just defaults.
        let path = temp_path("array");
        std::fs::write(&path, "[1,2,3]").unwrap();
        assert_eq!(load_settings_from(Some(&path)), SettingsFile::default());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn saved_json_contains_no_secret_values() {
        // Secrets exist in-memory alongside the settings (they would
        // live in ProfileSecrets / the credential store); the
        // serialized settings file must contain none of them.
        let secret_values = [
            "Bearer mcp-token-marker",
            "mcp-token-marker",
            "sk-api-key-marker",
            "cf-id-marker",
            "cf-secret-marker",
            "extra-header-value-marker",
        ];
        let _secrets_in_memory = format!("{:?}", secret_values);
        let mut file = SettingsFile {
            current: PersistedSettings {
                mcp_url: Some("https://mcp.example.invalid/mcp".into()),
                api_base: Some("https://api.example.invalid/v1".into()),
                model: Some("m1".into()),
                tz_offset_hours: Some(9),
            },
            active_profile: Some("work".into()),
            profiles: vec![Profile {
                extra_header_names: vec!["X-Api-Key".into()],
                use_keyring: true,
                ..profile("work")
            }],
        };
        file.upsert_profile(profile("other")).unwrap();
        let saved = serialize_settings(&file);
        for s in secret_values {
            assert!(!saved.contains(s), "saved JSON leaked secret {s:?}: {saved}");
        }
        // Header NAMES are stored; values are not.
        assert!(saved.contains("X-Api-Key"), "saved: {saved}");
        // Also through an actual file write.
        let path = temp_path("nosecrets");
        save_settings_to(Some(&path), &file);
        let on_disk = std::fs::read_to_string(&path).unwrap();
        assert_eq!(on_disk, saved);
        for s in secret_values {
            assert!(!on_disk.contains(s), "file leaked secret {s:?}");
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn profile_name_validation_cases() {
        assert_eq!(validate_profile_name("work").unwrap(), "work");
        assert_eq!(validate_profile_name("  work  ").unwrap(), "work");
        assert!(validate_profile_name("").is_err());
        assert!(validate_profile_name("   ").is_err());
        let exactly_64 = "a".repeat(64);
        assert!(validate_profile_name(&exactly_64).is_ok());
        let sixty_five = "a".repeat(65);
        assert!(validate_profile_name(&sixty_five).is_err());
        // Length is counted in chars, not bytes.
        let jp_64: String = "あ".repeat(64);
        assert!(validate_profile_name(&jp_64).is_ok());
        let jp_65: String = "あ".repeat(65);
        assert!(validate_profile_name(&jp_65).is_err());
    }

    #[test]
    fn upsert_overwrites_and_delete_clears_active() {
        let mut file = SettingsFile::default();
        file.upsert_profile(profile("work")).unwrap();
        file.upsert_profile(profile("home")).unwrap();
        assert_eq!(file.profiles.len(), 2);
        // Same name overwrites in place (no duplicate).
        let mut updated = profile("work");
        updated.model = Some("m2".into());
        file.upsert_profile(updated).unwrap();
        assert_eq!(file.profiles.len(), 2);
        assert_eq!(file.profile("work").unwrap().model.as_deref(), Some("m2"));
        // Case-sensitive: "Work" is a different profile.
        file.upsert_profile(profile("Work")).unwrap();
        assert_eq!(file.profiles.len(), 3);
        // Invalid names are rejected and change nothing.
        assert!(file.upsert_profile(profile("")).is_err());
        assert!(file.upsert_profile(profile("  ")).is_err());
        assert_eq!(file.profiles.len(), 3);
        // Delete: removes, clears active, reports missing names.
        file.active_profile = Some("work".into());
        assert!(file.delete_profile("work"));
        assert_eq!(file.active_profile, None);
        assert!(file.profile("work").is_none());
        assert!(!file.delete_profile("work"));
        assert!(!file.delete_profile("never-existed"));
        assert_eq!(file.profiles.len(), 2);
    }

    #[test]
    fn legacy_save_persisted_preserves_profiles() {
        let path = temp_path("legacy-preserve");
        let mut file = SettingsFile {
            active_profile: Some("work".into()),
            profiles: vec![profile("work")],
            ..SettingsFile::default()
        };
        save_settings_to(Some(&path), &file);
        let s = PersistedSettings {
            mcp_url: Some("https://new.example.invalid/mcp".into()),
            api_base: None,
            model: None,
            tz_offset_hours: Some(1),
        };
        save_persisted_to(Some(&path), &s);
        let loaded = load_settings_from(Some(&path));
        assert_eq!(loaded.current, s);
        assert_eq!(loaded.profiles.len(), 1);
        assert_eq!(loaded.active_profile.as_deref(), Some("work"));
        file.current = s;
        assert_eq!(loaded, file);
        let _ = std::fs::remove_file(&path);
    }
}
