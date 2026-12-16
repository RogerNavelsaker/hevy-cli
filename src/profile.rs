//! Non-secret profile metadata (origin, default profile). API keys are never stored here.

use crate::transport;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const DEFAULT_BASE_URL: &str = "https://api.hevyapp.com";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    /// Bare origin, e.g. `https://api.hevyapp.com`.
    pub base_url: String,
    /// Present for OAuth profiles; absent = API-key profile. A profile is never both.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth: Option<OauthMeta>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OauthMeta {
    pub client_id: String,
    /// Fixed loopback callback port; must match the registered redirect URI.
    pub redirect_port: u16,
    /// Scopes the user declared the app has (informational; Hevy does not report them).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Explicitly chosen default profile (`hevy auth use NAME`); never inferred.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_profile: Option<String>,
    #[serde(default)]
    pub profiles: BTreeMap<String, Profile>,
}

pub fn validate_name(name: &str) -> Result<(), String> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    if ok {
        Ok(())
    } else {
        Err(format!(
            "invalid profile name `{name}`: use 1-64 of A-Z a-z 0-9 . _ -"
        ))
    }
}

/// Validate a profile origin: bare origin, https or loopback http. Returns normalized form.
pub fn normalize_origin(s: &str) -> Result<String, String> {
    let u = transport::parse_origin(s).map_err(|e| e.to_string())?;
    if u.scheme() != "https" && !transport::is_loopback(&u) {
        return Err("base URL must be https (plain http only for loopback)".into());
    }
    Ok(u.origin().ascii_serialization())
}

/// Directory holding `profiles.json` (and the refresh lock files).
pub fn config_dir(get: impl Fn(&str) -> Option<String>) -> Result<PathBuf, String> {
    let p = config_path(get)?;
    Ok(p.parent().map(Path::to_path_buf).unwrap_or_default())
}

/// `$HEVY_CONFIG_DIR`, else `$XDG_CONFIG_HOME/hevy-cli`, else `$HOME/.config/hevy-cli`.
pub fn config_path(get: impl Fn(&str) -> Option<String>) -> Result<PathBuf, String> {
    let dir = if let Some(d) = get("HEVY_CONFIG_DIR") {
        PathBuf::from(d)
    } else if let Some(x) = get("XDG_CONFIG_HOME").filter(|s| !s.is_empty()) {
        PathBuf::from(x).join("hevy-cli")
    } else if let Some(h) = get("HOME").filter(|s| !s.is_empty()) {
        PathBuf::from(h).join(".config").join("hevy-cli")
    } else {
        return Err("cannot locate config dir; set HEVY_CONFIG_DIR".into());
    };
    Ok(dir.join("profiles.json"))
}

impl Config {
    pub fn load(path: &Path) -> Result<Config, String> {
        match std::fs::read(path) {
            Ok(b) => serde_json::from_slice(&b)
                .map_err(|e| format!("corrupt profile file {}: {e}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
            Err(e) => Err(format!("cannot read {}: {e}", path.display())),
        }
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        let err = |e: std::io::Error| format!("cannot write {}: {e}", path.display());
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(err)?;
        }
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(self).unwrap()).map_err(err)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600)).map_err(err)?;
        }
        std::fs::rename(&tmp, path).map_err(err)
    }
}
