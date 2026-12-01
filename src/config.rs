use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::SigningKey;
use serde::Deserialize;
use url::Url;

use crate::util::is_loopback;

pub struct Config {
    /// An origin without a trailing slash: clients and apps compare `iss` to it as an exact string.
    pub issuer: String,
    pub port: u16,
    pub db_path: String,
    pub signing_key: SigningKey,
    pub resources: Vec<Resource>,
    /// Unlocks /setup while set. Remove it once your passkey is added.
    pub setup_code: Option<String>,
}

/// An app that accepts warden's tokens. `url` is its MCP endpoint: the `resource` clients ask for, and the `aud`.
#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Resource {
    pub name: String,
    pub url: String,
    pub scopes: Vec<String>,
}

impl Resource {
    /// The app's own web sign-in: it's a built-in client whose client_id is its origin.
    pub fn origin(&self) -> String {
        Url::parse(&self.url)
            .expect("validated at boot")
            .origin()
            .ascii_serialization()
    }

    pub fn callback(&self) -> String {
        format!("{}/auth/callback", self.origin())
    }
}

impl Config {
    pub fn from_env() -> Result<Self, String> {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        let require = |k: &str| {
            get(k)
                .filter(|v| !v.is_empty())
                .ok_or(format!("{k} is required"))
        };

        let url = Url::parse(&require("PUBLIC_URL")?).map_err(|e| format!("PUBLIC_URL: {e}"))?;
        let bare = url.path() == "/"
            && url.query().is_none()
            && url.fragment().is_none()
            && url.username().is_empty();
        if !(url.scheme() == "https" || is_loopback(&url)) || !bare {
            return Err("PUBLIC_URL must be a bare https origin (http only on localhost)".into());
        }
        let seed = STANDARD
            .decode(require("SIGNING_KEY")?.trim())
            .ok()
            .and_then(|b| <[u8; 32]>::try_from(b).ok())
            .ok_or("SIGNING_KEY must be 32 bytes of base64: openssl rand -base64 32")?;

        let setup_code = get("SETUP_CODE").filter(|c| !c.is_empty());
        if setup_code.as_ref().is_some_and(|c| c.len() < 32) {
            return Err("SETUP_CODE must be at least 32 characters: openssl rand -hex 24".into());
        }

        Ok(Config {
            issuer: url.as_str().trim_end_matches('/').into(),
            port: get("PORT")
                .map_or(Ok(3000), |p| p.parse())
                .map_err(|_| "PORT must be a port number")?,
            db_path: require("DB_PATH")?,
            signing_key: SigningKey::from_bytes(&seed),
            resources: parse_resources(&require("RESOURCES")?)?,
            setup_code,
        })
    }
}

/// `[{"name":"mailbox","url":"https://mailbox.waqasali.dev/mcp","scopes":["mailbox:read"]}]`
fn parse_resources(json: &str) -> Result<Vec<Resource>, String> {
    let resources: Vec<Resource> =
        serde_json::from_str(json).map_err(|e| format!("RESOURCES: {e}"))?;
    if resources.is_empty() {
        return Err("RESOURCES: list at least one app".into());
    }
    for (i, r) in resources.iter().enumerate() {
        let url_ok = Url::parse(&r.url)
            .is_ok_and(|u| (u.scheme() == "https" || is_loopback(&u)) && u.as_str() == r.url);
        let prefix = format!("{}:", r.name);
        let scopes_ok = !r.scopes.is_empty()
            && r.scopes
                .iter()
                .all(|s| s.starts_with(&prefix) && !s.contains(' '));
        let unique = resources[..i]
            .iter()
            .all(|o| o.name != r.name && o.url != r.url);
        if r.name.is_empty() || !url_ok || !scopes_ok || !unique {
            return Err(format!("RESOURCES: invalid entry {:?}", r.name));
        }
    }
    Ok(resources)
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::collections::HashMap;

    pub fn config(overrides: &[(&str, &str)]) -> Result<Config, String> {
        let mut env = HashMap::from([
            ("PUBLIC_URL", "https://warden.example"),
            ("DB_PATH", ":memory:"),
            ("SETUP_CODE", "0123456789abcdef0123456789abcdef"),
            (
                "SIGNING_KEY",
                "nWGxne/9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A=",
            ),
            (
                "RESOURCES",
                r#"[{"name":"mailbox","url":"https://mailbox.example/mcp","scopes":["mailbox:read","mailbox:write"]},{"name":"life","url":"https://life.example/mcp","scopes":["life:all"]}]"#,
            ),
        ]);
        env.extend(overrides.iter().copied());
        Config::from_lookup(|k| env.get(k).map(|v| v.to_string()))
    }

    #[test]
    fn issuer_is_a_bare_https_origin() {
        assert_eq!(
            config(&[("PUBLIC_URL", "https://warden.example/")])
                .unwrap()
                .issuer,
            "https://warden.example"
        );
        assert!(config(&[("PUBLIC_URL", "http://localhost:3000")]).is_ok());
        for bad in [
            "http://warden.example",
            "https://warden.example/auth",
            "https://warden.example/?x=1",
            "https://u@warden.example",
        ] {
            assert!(config(&[("PUBLIC_URL", bad)]).is_err(), "{bad}");
        }
    }

    #[test]
    fn resources_are_validated() {
        for bad in [
            "[]",
            r#"[{"name":"m","url":"http://m.example/mcp","scopes":["m:read"]}]"#,
            r#"[{"name":"m","url":"https://m.example/mcp","scopes":["other:read"]}]"#,
            r#"[{"name":"m","url":"https://m.example/mcp","scopes":["m:read"]},{"name":"m","url":"https://n.example/mcp","scopes":["m:x"]}]"#,
        ] {
            assert!(config(&[("RESOURCES", bad)]).is_err(), "{bad}");
        }
    }
}
