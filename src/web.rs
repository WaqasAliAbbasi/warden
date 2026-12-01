use std::collections::HashMap;
use std::ops::Deref;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use rusqlite::Connection;
use serde_json::{Value, json};
use webauthn_rs::Webauthn;

use crate::config::Config;
use crate::keys::Keys;
use crate::passkeys::Ceremonies;
use crate::{clients, oauth, pages, passkeys};

#[derive(Clone)]
pub struct AppState(Arc<Inner>);

pub struct Inner {
    pub issuer: String,
    pub keys: Keys,
    pub resources: Vec<crate::config::Resource>,
    pub setup_code: Option<String>,
    pub webauthn: Webauthn,
    pub ceremonies: Ceremonies,
    pub http: reqwest::Client,
    db: Mutex<Connection>,
    limits: Mutex<HashMap<String, (Instant, u32)>>,
}

impl Deref for AppState {
    type Target = Inner;
    fn deref(&self) -> &Inner {
        &self.0
    }
}

impl Inner {
    /// The guard isn't `Send`, so the compiler stops it being held across an `.await`.
    pub fn db(&self) -> MutexGuard<'_, Connection> {
        self.db
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl AppState {
    pub fn new(config: Config, db: Connection) -> Self {
        AppState(Arc::new(Inner {
            webauthn: passkeys::webauthn(&config.issuer),
            issuer: config.issuer,
            keys: Keys::new(config.signing_key),
            resources: config.resources,
            setup_code: config.setup_code,
            ceremonies: Ceremonies::default(),
            http: clients::http_client(),
            db: Mutex::new(db),
            limits: Mutex::default(),
        }))
    }
}

/// Per address, across the routes that store something or start a ceremony for anyone who asks. The global caps
/// behind them (pending requests, registrations, ceremonies) are what one address could otherwise use up.
const LIMIT_PER_WINDOW: u32 = 60;
const LIMIT_WINDOW: Duration = Duration::from_secs(10 * 60);
const MAX_TRACKED: usize = 10_000;

pub fn router(state: AppState) -> Router {
    let limited = Router::new()
        .route("/register", post(clients::register))
        .route("/authorize", get(oauth::authorize))
        .route("/consent/start", post(oauth::consent_start))
        .route("/setup/start", post(passkeys::setup_start))
        .route_layer(middleware::from_fn_with_state(state.clone(), per_address));
    Router::new()
        .merge(limited)
        .route("/health", get(health))
        .route("/.well-known/oauth-authorization-server", get(metadata))
        .route("/jwks.json", get(jwks))
        .route("/consent", get(oauth::consent_page))
        .route("/consent/finish", post(oauth::consent_finish))
        .route("/consent/deny", post(oauth::consent_deny))
        .route("/token", post(oauth::token))
        .route("/revoke", post(oauth::revoke))
        .route("/setup", get(passkeys::setup_page))
        .route("/setup/finish", post(passkeys::setup_finish))
        .route("/static/app.js", get(pages::script))
        .route("/static/app.css", get(pages::stylesheet))
        .layer(DefaultBodyLimit::max(64 * 1024))
        .layer(middleware::from_fn(security_headers))
        .with_state(state)
}

pub fn oauth_error(
    status: StatusCode,
    error: &str,
    description: &str,
) -> (StatusCode, Json<Value>) {
    (
        status,
        Json(json!({ "error": error, "error_description": description })),
    )
}

async fn health() -> Json<Value> {
    Json(json!({ "ok": true, "sha": option_env!("GIT_SHA").unwrap_or("unknown") }))
}

/// RFC 8414. Claude uses CIMD only if it's advertised and `none` is an allowed token endpoint auth method.
async fn metadata(State(state): State<AppState>) -> Json<Value> {
    let iss = &state.issuer;
    let scopes: Vec<&String> = state.resources.iter().flat_map(|r| &r.scopes).collect();
    Json(json!({
        "issuer": iss,
        "authorization_endpoint": format!("{iss}/authorize"),
        "token_endpoint": format!("{iss}/token"),
        "registration_endpoint": format!("{iss}/register"),
        "revocation_endpoint": format!("{iss}/revoke"),
        "jwks_uri": format!("{iss}/jwks.json"),
        "scopes_supported": scopes,
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
        "revocation_endpoint_auth_methods_supported": ["none"],
        "client_id_metadata_document_supported": true,
        "authorization_response_iss_parameter_supported": true,
    }))
}

async fn jwks(State(state): State<AppState>) -> Response {
    (
        [(header::CACHE_CONTROL, "public, max-age=300")],
        Json(state.keys.jwks()),
    )
        .into_response()
}

/// Traefik sets X-Forwarded-For; its last entry is the address Traefik saw, whatever the client sent before it.
fn client_address(headers: &HeaderMap) -> String {
    headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(str::trim)
        .filter(|a| !a.is_empty())
        .next_back()
        .unwrap_or("direct")
        .to_string()
}

async fn per_address(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let address = client_address(req.headers());
    let allowed = {
        let mut limits = state.limits.lock().unwrap_or_else(|p| p.into_inner());
        if limits.len() >= MAX_TRACKED {
            limits.retain(|_, (start, _)| start.elapsed() < LIMIT_WINDOW);
        }
        let full = limits.len() >= MAX_TRACKED;
        match limits.get_mut(&address) {
            Some((start, count)) if start.elapsed() < LIMIT_WINDOW => {
                *count += 1;
                *count <= LIMIT_PER_WINDOW
            }
            // Full of live entries: past here only the global caps apply.
            None if full => true,
            _ => {
                limits.insert(address, (Instant::now(), 1));
                true
            }
        }
    };
    if allowed {
        return next.run(req).await;
    }
    const BUSY: &str = "Too many requests from your network. Wait a few minutes and try again.";
    if req.method() == Method::GET {
        pages::error(StatusCode::TOO_MANY_REQUESTS, BUSY)
    } else {
        (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({ "error": BUSY })),
        )
            .into_response()
    }
}

/// Locked down by default; pages set their own, slightly looser, CSP.
async fn security_headers(req: Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    for (name, value) in [
        (
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
        ),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::X_FRAME_OPTIONS, "DENY"),
        (header::REFERRER_POLICY, "no-referrer"),
        (header::STRICT_TRANSPORT_SECURITY, "max-age=31536000"),
    ] {
        h.entry(name).or_insert(HeaderValue::from_static(value));
    }
    res
}
