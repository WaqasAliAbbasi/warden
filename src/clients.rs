//! OAuth clients, all public (PKCE, no secret). A client_id is an app's own origin (its web sign-in, built in), an
//! HTTPS URL serving a Client ID Metadata Document (what Claude uses), or one minted here by Dynamic Client
//! Registration.

use std::time::Duration;

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use url::Url;

use crate::util::{is_loopback, now, random_token};
use crate::web::{AppState, oauth_error};

/// Claude's hosts: the only ones warden fetches metadata documents from.
const TRUSTED_HOSTS: [&str; 2] = ["claude.ai", "claude.com"];
/// With loopback (for Claude Code), the only places warden sends an approval. Not any page on Claude's hosts: anyone
/// can register a redirect, so one page there that leaked its URL would hand a phishing link the code.
const CLAUDE_CALLBACKS: [&str; 2] = [
    "https://claude.ai/api/mcp/auth_callback",
    "https://claude.com/api/mcp/auth_callback",
];
const CIMD_TTL_SECS: i64 = 24 * 3600;
const CIMD_MAX_BYTES: usize = 16 * 1024;
const DCR_PER_HOUR: i64 = 30;

#[derive(Serialize, Deserialize)]
pub struct Client {
    #[serde(skip)]
    pub client_id: String,
    pub client_name: Option<String>,
    pub redirect_uris: Vec<String>,
    /// Set for an app's own sign-in: the one resource it may get tokens for.
    #[serde(skip)]
    pub resource: Option<String>,
}

impl Client {
    pub fn allows_redirect(&self, requested: &str) -> bool {
        match self.resource {
            Some(_) => self.redirect_uris.iter().any(|r| r == requested),
            None => redirect_allowed(&self.redirect_uris, requested),
        }
    }
}

fn valid_redirect_uris(uris: &[String]) -> bool {
    let loopback = |u: &str| {
        Url::parse(u)
            .is_ok_and(|u| is_loopback(&u) && u.fragment().is_none() && u.username().is_empty())
    };
    (1..=10).contains(&uris.len())
        && uris
            .iter()
            .all(|u| CLAUDE_CALLBACKS.contains(&u.as_str()) || loopback(u))
}

/// Exact match, except a loopback redirect may use any port (RFC 8252): Claude Code picks a free one.
/// The requested URI is checked again too, so a client stored under an older, looser rule can't use it.
pub fn redirect_allowed(registered: &[String], requested: &str) -> bool {
    let loopback = |u: &str| Url::parse(u).ok().filter(is_loopback);
    valid_redirect_uris(&[requested.to_string()])
        && registered.iter().any(|r| {
            r == requested
                || matches!((loopback(r), loopback(requested)), (Some(a), Some(b))
                if a.host() == b.host() && a.path() == b.path() && a.query() == b.query())
        })
}

pub async fn resolve(state: &AppState, client_id: &str) -> Result<Client, String> {
    let cached = |kind: &str| -> Option<(Client, Option<i64>)> {
        let (metadata, fetched_at): (String, Option<i64>) = state
            .db()
            .query_row(
                "SELECT metadata, fetched_at FROM clients WHERE client_id = ? AND kind = ?",
                [client_id, kind],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .expect("clients query")?;
        let client = Client {
            client_id: client_id.into(),
            ..serde_json::from_str(&metadata).ok()?
        };
        Some((client, fetched_at))
    };

    if let Some(app) = state.resources.iter().find(|r| r.origin() == client_id) {
        return Ok(Client {
            client_id: client_id.into(),
            client_name: Some(app.name.clone()),
            redirect_uris: vec![app.callback()],
            resource: Some(app.url.clone()),
        });
    }
    if !client_id.starts_with("https://") {
        return cached("dcr")
            .map(|(c, _)| c)
            .ok_or("Unknown client.".into());
    }
    let url = cimd_url(client_id)?;
    if let Some((client, Some(fetched_at))) = cached("cimd")
        && now() - fetched_at < CIMD_TTL_SECS
    {
        return Ok(client);
    }
    let body = fetch(&state.http, url)
        .await
        .map_err(|why| format!("Couldn't load the client's metadata: {why}."))?;
    let client = parse_cimd(&body, client_id)
        .map_err(|why| format!("The client's metadata is invalid: {why}."))?;
    state
        .db()
        .execute(
            "INSERT INTO clients (client_id, kind, metadata, created_at, fetched_at) VALUES (?1, 'cimd', ?2, ?3, ?3)
             ON CONFLICT (client_id) DO UPDATE SET metadata = excluded.metadata, fetched_at = excluded.fetched_at",
            params![client_id, serde_json::to_string(&client).expect("client serializes"), now()],
        )
        .expect("clients upsert");
    Ok(client)
}

fn cimd_url(client_id: &str) -> Result<Url, String> {
    let url = Url::parse(client_id).map_err(|_| "Invalid client_id.".to_string())?;
    let host = url.host_str().unwrap_or_default();
    let shape_ok = url.path() != "/"
        && url.port().is_none()
        && url.fragment().is_none()
        && url.username().is_empty();
    if !shape_ok || !TRUSTED_HOSTS.contains(&host) {
        return Err(format!("Clients from {host} aren't allowed here."));
    }
    Ok(url)
}

async fn fetch(http: &reqwest::Client, url: Url) -> Result<Vec<u8>, String> {
    let mut res = http.get(url).send().await.map_err(|_| "request failed")?;
    if !res.status().is_success() {
        return Err(format!("HTTP {}", res.status()));
    }
    let mut body = Vec::new();
    while let Some(chunk) = res.chunk().await.map_err(|_| "read failed")? {
        body.extend_from_slice(&chunk);
        if body.len() > CIMD_MAX_BYTES {
            return Err("too large".into());
        }
    }
    Ok(body)
}

fn parse_cimd(body: &[u8], client_id: &str) -> Result<Client, String> {
    let doc: Value = serde_json::from_slice(body).map_err(|_| "not JSON")?;
    if doc["client_id"] != client_id {
        return Err("its client_id isn't its own URL".into());
    }
    let client: Client = serde_json::from_value(doc).map_err(|_| "missing redirect_uris")?;
    if !valid_redirect_uris(&client.redirect_uris) {
        return Err("invalid redirect_uris".into());
    }
    Ok(Client {
        client_id: client_id.into(),
        client_name: client.client_name.map(truncate),
        ..client
    })
}

fn truncate(name: String) -> String {
    name.chars().take(60).collect()
}

pub fn http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("http client")
}

/// POST /register (RFC 7591).
pub async fn register(
    State(state): State<AppState>,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    let Ok(mut client) = serde_json::from_value::<Client>(body) else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
            "redirect_uris is required",
        );
    };
    if !valid_redirect_uris(&client.redirect_uris) {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            "only Claude's callback URLs, or loopback",
        );
    }
    client.client_id = random_token();
    client.client_name = client.client_name.map(truncate);
    let issued_at = now();
    let db = state.db();
    let recent: i64 = db
        .query_row(
            "SELECT count(*) FROM clients WHERE kind = 'dcr' AND created_at > ?",
            [issued_at - 3600],
            |r| r.get(0),
        )
        .expect("clients count");
    if recent >= DCR_PER_HOUR {
        return oauth_error(
            StatusCode::TOO_MANY_REQUESTS,
            "temporarily_unavailable",
            "too many registrations",
        );
    }
    db.execute(
        "INSERT INTO clients (client_id, kind, metadata, created_at) VALUES (?, 'dcr', ?, ?)",
        params![
            client.client_id,
            serde_json::to_string(&client).expect("client serializes"),
            issued_at
        ],
    )
    .expect("clients insert");
    (
        StatusCode::CREATED,
        Json(json!({
            "client_id": client.client_id,
            "client_id_issued_at": issued_at,
            "client_name": client.client_name,
            "redirect_uris": client.redirect_uris,
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
        })),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirects_match_exactly_except_loopback_ports() {
        let cb = CLAUDE_CALLBACKS[0];
        let reg = [cb.to_string(), "http://localhost/cb".to_string()];
        assert!(valid_redirect_uris(&reg));
        for bad in [
            "https://evil.example/cb",
            "https://claude.ai/cb",
            "https://claude.ai/api/mcp/auth_callback/",
            "https://claude.ai:443/api/mcp/auth_callback",
            "http://localhost/cb#x",
        ] {
            assert!(!valid_redirect_uris(&[bad.to_string()]), "{bad}");
        }
        assert!(redirect_allowed(&reg, cb));
        assert!(redirect_allowed(&reg, "http://localhost:51234/cb"));
        // Stored before callbacks were pinned: no longer honoured.
        assert!(!redirect_allowed(
            &["https://claude.ai/cb".to_string()],
            "https://claude.ai/cb"
        ));
        for bad in [
            &format!("{cb}/"),
            &format!("{cb}?x=1"),
            "https://claude.ai:8443/api/mcp/auth_callback",
            "http://localhost:5/other",
            "http://127.0.0.1:5/cb",
        ] {
            assert!(!redirect_allowed(&reg, bad), "{bad}");
        }
    }

    #[test]
    fn cimd_only_from_allowed_hosts() {
        assert!(cimd_url("https://claude.ai/oauth/client.json").is_ok());
        for bad in [
            "https://evil.example/c.json",
            "https://claude.ai.evil.example/c.json",
            "https://claude.ai:444/c.json",
            "https://u@claude.ai/c.json",
        ] {
            assert!(cimd_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn cimd_document_must_name_itself() {
        let id = "https://claude.ai/c.json";
        let doc = |client_id: &str| {
            json!({ "client_id": client_id, "redirect_uris": [CLAUDE_CALLBACKS[0]] }).to_string()
        };
        assert!(parse_cimd(doc(id).as_bytes(), id).is_ok());
        assert!(parse_cimd(doc("https://claude.ai/other.json").as_bytes(), id).is_err());
    }
}
