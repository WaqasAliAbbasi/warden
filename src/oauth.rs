//! /authorize parks a request and shows the consent page; approving it with a passkey issues a single-use code;
//! /token exchanges the code (with the PKCE verifier) and rotates refresh tokens; /revoke ends a grant.

use std::collections::HashMap;

use axum::Json;
use axum::extract::{Form, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use rusqlite::{Connection, OptionalExtension, Row, params};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::Url;
use webauthn_rs::prelude::PublicKeyCredential;

use crate::clients;
use crate::keys::{ACCESS_TOKEN_TTL_SECS, AccessClaims};
use crate::util::{b64url, escape_html, hash, now, random_token};
use crate::web::{AppState, oauth_error};
use crate::{pages, passkeys};

pub const REQUEST_TTL_SECS: i64 = 10 * 60;
const MAX_PENDING_REQUESTS: i64 = 1000;
const CODE_TTL_SECS: i64 = 2 * 60;
/// Sliding: each refresh extends it, so an unused connection lapses after this long.
const REFRESH_TTL_SECS: i64 = 90 * 24 * 3600;
const EXPIRED: &str = "This request has expired, or was started in another browser. Go back to the app and connect again.";

/// A pending request answers only to the browser that started it. Otherwise anyone could start connecting their own
/// client, stop at the consent page and send its link to the owner, whose approval would then reach that client.
fn browser_cookie(state: &AppState) -> &'static str {
    if state.issuer.starts_with("https://") {
        "__Host-warden-browser"
    } else {
        "warden-browser" // __Host- needs Secure, which http://localhost can't set
    }
}

/// The browser's cookie, if it has one of the shape warden sets.
fn browser_token<'a>(state: &AppState, headers: &'a HeaderMap) -> Option<&'a str> {
    let name = browser_cookie(state);
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v)
        .filter(|v| {
            v.len() == 43
                && v.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
        })
}

/// What a request stores and is looked up by: the cookie's hash.
fn browser(state: &AppState, headers: &HeaderMap) -> Option<String> {
    browser_token(state, headers).map(hash)
}

fn pkce_ok(verifier: &str, challenge: &str) -> bool {
    (43..=128).contains(&verifier.len())
        && verifier
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
        && b64url(&Sha256::digest(verifier.as_bytes())) == challenge
}

fn with_query(redirect_uri: &str, pairs: &[(&str, &str)]) -> String {
    let mut url = Url::parse(redirect_uri).expect("redirect_uri was validated");
    url.query_pairs_mut()
        .extend_pairs(pairs.iter().filter(|(_, v)| !v.is_empty()));
    url.into()
}

/// GET /authorize. Until the client and redirect_uri check out, errors are shown here, never redirected.
pub async fn authorize(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let get = |k: &str| q.get(k).map(String::as_str).unwrap_or_default();
    let client = match clients::resolve(&state, get("client_id")).await {
        Ok(client) => client,
        Err(e) => return pages::error(StatusCode::BAD_REQUEST, &e),
    };
    let redirect_uri = get("redirect_uri");
    if !client.allows_redirect(redirect_uri) {
        return pages::error(
            StatusCode::BAD_REQUEST,
            "This redirect address isn't registered for the app that sent you here.",
        );
    }
    let back = |error: &str| {
        Redirect::to(&with_query(
            redirect_uri,
            &[
                ("error", error),
                ("state", get("state")),
                ("iss", &state.issuer),
            ],
        ))
        .into_response()
    };

    if get("response_type") != "code" {
        return back("unsupported_response_type");
    }
    let challenge = get("code_challenge");
    if get("code_challenge_method") != "S256"
        || challenge.len() != 43
        || !challenge
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
    {
        return back("invalid_request");
    }
    let Some(app) = state.resources.iter().find(|r| r.url == get("resource")) else {
        return back("invalid_target");
    };
    if client.resource.as_ref().is_some_and(|own| *own != app.url) {
        return back("invalid_target");
    }
    // The app's scopes that were asked for, or all of them if none were.
    let requested: Vec<&str> = get("scope").split(' ').filter(|s| !s.is_empty()).collect();
    let scope: Vec<&str> = app
        .scopes
        .iter()
        .map(String::as_str)
        .filter(|s| requested.is_empty() || requested.contains(s))
        .collect();
    if scope.is_empty() {
        return back("invalid_scope");
    }

    let db = state.db();
    let pending: i64 = db
        .query_row(
            "SELECT count(*) FROM authorization_requests WHERE created_at > ?",
            [now() - REQUEST_TTL_SECS],
            |r| r.get(0),
        )
        .expect("authorization_requests count");
    if pending >= MAX_PENDING_REQUESTS {
        return back("temporarily_unavailable");
    }
    let id = random_token();
    let token = browser_token(&state, &headers).map_or_else(random_token, str::to_owned);
    db.execute(
            "INSERT INTO authorization_requests (id, client_id, client_name, redirect_uri, code_challenge, scope, resource, state, created_at, browser)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            params![id, client.client_id, client.client_name, redirect_uri, challenge, scope.join(" "), app.url, q.get("state"), now(), hash(&token)],
        )
        .expect("authorization_requests insert");
    let secure = if state.issuer.starts_with("https://") {
        "; Secure"
    } else {
        ""
    };
    let cookie = format!(
        "{}={token}; Path=/; Max-Age={REQUEST_TTL_SECS}; HttpOnly; SameSite=Lax{secure}",
        browser_cookie(&state)
    );
    (
        [(header::SET_COOKIE, cookie)],
        Redirect::to(&format!("/consent?request={id}")),
    )
        .into_response()
}

struct AuthRequest {
    client_id: String,
    client_name: Option<String>,
    redirect_uri: String,
    code_challenge: String,
    scope: String,
    resource: String,
    state: Option<String>,
}

const REQUEST_COLUMNS: &str =
    "client_id, client_name, redirect_uri, code_challenge, scope, resource, state";

impl AuthRequest {
    fn from_row(r: &Row) -> rusqlite::Result<Self> {
        Ok(AuthRequest {
            client_id: r.get(0)?,
            client_name: r.get(1)?,
            redirect_uri: r.get(2)?,
            code_challenge: r.get(3)?,
            scope: r.get(4)?,
            resource: r.get(5)?,
            state: r.get(6)?,
        })
    }

    fn find(db: &Connection, id: &str, browser: Option<&str>) -> Option<Self> {
        let sql = format!(
            "SELECT {REQUEST_COLUMNS} FROM authorization_requests WHERE id = ? AND created_at > ? AND browser = ?"
        );
        db.query_row(
            &sql,
            params![id, now() - REQUEST_TTL_SECS, browser?],
            Self::from_row,
        )
        .optional()
        .expect("authorization_requests query")
    }

    /// Deleting is what makes a request single-use: only one caller gets the row.
    fn take(db: &Connection, id: &str, browser: Option<&str>) -> Option<Self> {
        let sql = format!(
            "DELETE FROM authorization_requests WHERE id = ? AND created_at > ? AND browser = ? RETURNING {REQUEST_COLUMNS}"
        );
        db.query_row(
            &sql,
            params![id, now() - REQUEST_TTL_SECS, browser?],
            Self::from_row,
        )
        .optional()
        .expect("authorization_requests delete")
    }

    fn back(&self, issuer: &str, pairs: &[(&str, &str)]) -> Json<Value> {
        let mut pairs = pairs.to_vec();
        pairs.extend([
            ("state", self.state.as_deref().unwrap_or_default()),
            ("iss", issuer),
        ]);
        Json(json!({ "redirect": with_query(&self.redirect_uri, &pairs) }))
    }
}

#[derive(Deserialize)]
pub struct RequestId {
    request: String,
}

fn expired() -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({ "error": EXPIRED }))).into_response()
}

pub async fn consent_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<RequestId>,
) -> Response {
    let browser = browser(&state, &headers);
    let Some(req) = AuthRequest::find(&state.db(), &q.request, browser.as_deref()) else {
        return pages::error(StatusCode::BAD_REQUEST, EXPIRED);
    };
    let name = escape_html(
        req.client_name
            .as_deref()
            .filter(|n| !n.trim().is_empty())
            .unwrap_or("An app"),
    );
    let app = escape_html(
        state
            .resources
            .iter()
            .find(|r| r.url == req.resource)
            .map_or(&req.resource, |r| &r.name),
    );
    let dest = escape_html(
        Url::parse(&req.redirect_uri)
            .ok()
            .as_ref()
            .and_then(Url::host_str)
            .unwrap_or_default(),
    );
    let scope = escape_html(&req.scope);
    let sign_in = state.resources.iter().any(|r| r.origin() == req.client_id);
    let (title, body) = if sign_in {
        (
            "Sign in",
            format!(
                r#"<h1>Sign in to {app}</h1>
                <p>You'll go back to <strong>{dest}</strong>.</p>
                <div class="actions"><button id="deny">Cancel</button><button id="approve" class="primary">Sign in with passkey</button></div>"#
            ),
        )
    } else {
        (
            "Approve access",
            format!(
                r#"<h1>Allow {name} to use {app}?</h1>
                <p>It's asking for <code>{scope}</code>.</p>
                <p>Approving sends you back to <strong>{dest}</strong>. Only approve if you just started connecting from there.</p>
                <div class="actions"><button id="deny">Deny</button><button id="approve" class="primary">Approve with passkey</button></div>"#
            ),
        )
    };
    pages::page(
        title,
        &[("page", "consent"), ("request", &q.request)],
        &format!(r#"{body}<p id="status" role="status"></p>"#),
    )
}

pub async fn consent_start(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<RequestId>,
) -> Response {
    let browser = browser(&state, &headers);
    if AuthRequest::find(&state.db(), &body.request, browser.as_deref()).is_none() {
        return expired();
    }
    passkeys::start_login(&state, &body.request)
}

#[derive(Deserialize)]
pub struct ConsentFinish {
    request: String,
    credential: PublicKeyCredential,
}

pub async fn consent_finish(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<ConsentFinish>,
) -> Response {
    let user_id = match passkeys::finish_login(&state, &body.request, &body.credential) {
        Ok(user_id) => user_id,
        Err(res) => return res,
    };
    let db = state.db();
    let Some(req) = AuthRequest::take(&db, &body.request, browser(&state, &headers).as_deref())
    else {
        return expired();
    };
    let code = random_token();
    db.execute(
        "INSERT INTO authorization_codes (code_hash, user_id, client_id, redirect_uri, code_challenge, scope, resource, expires_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        params![hash(&code), user_id, req.client_id, req.redirect_uri, req.code_challenge, req.scope, req.resource, now() + CODE_TTL_SECS],
    )
    .expect("authorization_codes insert");
    tracing::info!(client_id = %req.client_id, resource = %req.resource, "approved");
    req.back(&state.issuer, &[("code", &code)]).into_response()
}

pub async fn consent_deny(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<RequestId>,
) -> Response {
    let browser = browser(&state, &headers);
    match AuthRequest::take(&state.db(), &body.request, browser.as_deref()) {
        Some(req) => req
            .back(&state.issuer, &[("error", "access_denied")])
            .into_response(),
        None => expired(),
    }
}

type TokenResponse = (StatusCode, Json<Value>);

fn invalid_grant() -> TokenResponse {
    oauth_error(
        StatusCode::BAD_REQUEST,
        "invalid_grant",
        "the code or refresh token is invalid, expired or already used",
    )
}

/// POST /token
pub async fn token(
    State(state): State<AppState>,
    Form(f): Form<HashMap<String, String>>,
) -> Response {
    let get = |k: &str| f.get(k).map(String::as_str).unwrap_or_default();
    let db = state.db();
    let (status, body) = match get("grant_type") {
        "authorization_code" => exchange_code(&state, &db, &get),
        "refresh_token" => refresh(&state, &db, &get),
        _ => oauth_error(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "use authorization_code or refresh_token",
        ),
    };
    let mut res = (status, body).into_response();
    res.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}

struct Grant {
    user_id: String,
    client_id: String,
    scope: String,
    resource: String,
}

fn exchange_code<'a>(
    state: &AppState,
    db: &Connection,
    get: &impl Fn(&str) -> &'a str,
) -> TokenResponse {
    // Deleted on first presentation, whatever happens next: a code never works twice.
    let row = db
        .query_row(
            "DELETE FROM authorization_codes WHERE code_hash = ?
             RETURNING user_id, client_id, scope, resource, redirect_uri, code_challenge, expires_at",
            [hash(get("code"))],
            |r| {
                let grant = Grant { user_id: r.get(0)?, client_id: r.get(1)?, scope: r.get(2)?, resource: r.get(3)? };
                Ok((grant, r.get::<_, String>(4)?, r.get::<_, String>(5)?, r.get::<_, i64>(6)?))
            },
        )
        .optional()
        .expect("authorization_codes delete");
    let Some((grant, redirect_uri, challenge, expires_at)) = row else {
        return invalid_grant();
    };
    let resource_ok = get("resource").is_empty() || get("resource") == grant.resource;
    if expires_at < now()
        || get("client_id") != grant.client_id
        || get("redirect_uri") != redirect_uri
        || !pkce_ok(get("code_verifier"), &challenge)
        || !resource_ok
    {
        return invalid_grant();
    }
    issue(state, db, &grant, &random_token())
}

fn refresh<'a>(state: &AppState, db: &Connection, get: &impl Fn(&str) -> &'a str) -> TokenResponse {
    let token_hash = hash(get("refresh_token"));
    let row = db
        .query_row(
            "SELECT user_id, client_id, scope, resource, family_id, expires_at, used_at IS NOT NULL, revoked
             FROM refresh_tokens WHERE token_hash = ?",
            [&token_hash],
            |r| {
                let grant = Grant { user_id: r.get(0)?, client_id: r.get(1)?, scope: r.get(2)?, resource: r.get(3)? };
                Ok((grant, r.get::<_, String>(4)?, r.get::<_, i64>(5)?, r.get::<_, bool>(6)?, r.get::<_, bool>(7)?))
            },
        )
        .optional()
        .expect("refresh_tokens query");
    let Some((grant, family, expires_at, used, revoked)) = row else {
        return invalid_grant();
    };
    if used && !revoked {
        // Each refresh token is presented once. A second time means someone else has a copy: end the grant.
        db.execute(
            "UPDATE refresh_tokens SET revoked = 1 WHERE family_id = ?",
            [&family],
        )
        .expect("refresh_tokens revoke");
        tracing::warn!(client_id = %grant.client_id, "refresh token reused; grant revoked");
    }
    let resource_ok = get("resource").is_empty() || get("resource") == grant.resource;
    if used || revoked || expires_at < now() || get("client_id") != grant.client_id || !resource_ok
    {
        return invalid_grant();
    }
    // Never more than the app defines now: it may have been removed or lost scopes since.
    let app_scopes = state
        .resources
        .iter()
        .find(|r| r.url == grant.resource)
        .map(|r| &r.scopes);
    let scope: Vec<&str> = grant
        .scope
        .split(' ')
        .filter(|s| app_scopes.is_some_and(|a| a.iter().any(|x| x == s)))
        .collect();
    if scope.is_empty() {
        return invalid_grant();
    }
    db.execute(
        "UPDATE refresh_tokens SET used_at = ? WHERE token_hash = ?",
        params![now(), token_hash],
    )
    .expect("refresh_tokens update");
    issue(
        state,
        db,
        &Grant {
            scope: scope.join(" "),
            ..grant
        },
        &family,
    )
}

fn issue(state: &AppState, db: &Connection, grant: &Grant, family: &str) -> TokenResponse {
    let iat = now() as u64;
    let access_token = state.keys.sign_access_token(&AccessClaims {
        iss: &state.issuer,
        sub: &grant.user_id,
        aud: &grant.resource,
        client_id: &grant.client_id,
        scope: &grant.scope,
        iat,
        exp: iat + ACCESS_TOKEN_TTL_SECS,
        jti: &random_token(),
    });
    let refresh_token = random_token();
    db.execute(
        "INSERT INTO refresh_tokens (token_hash, family_id, user_id, client_id, scope, resource, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        params![hash(&refresh_token), family, grant.user_id, grant.client_id, grant.scope, grant.resource, now() + REFRESH_TTL_SECS],
    )
    .expect("refresh_tokens insert");
    (
        StatusCode::OK,
        Json(json!({
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": ACCESS_TOKEN_TTL_SECS,
            "refresh_token": refresh_token,
            "scope": grant.scope,
        })),
    )
}

/// POST /revoke (RFC 7009): revoking a refresh token ends its whole grant. Always 200.
pub async fn revoke(
    State(state): State<AppState>,
    Form(f): Form<HashMap<String, String>>,
) -> StatusCode {
    if let Some(token) = f.get("token") {
        state
            .db()
            .execute("UPDATE refresh_tokens SET revoked = 1 WHERE family_id = (SELECT family_id FROM refresh_tokens WHERE token_hash = ?)", [hash(token)])
            .expect("refresh_tokens revoke");
    }
    StatusCode::OK
}

#[cfg(test)]
mod tests {
    /// RFC 7636 appendix B.
    #[test]
    fn pkce_s256() {
        let (verifier, challenge) = (
            "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
        );
        assert!(super::pkce_ok(verifier, challenge));
        assert!(!super::pkce_ok(&verifier.replace('k', "l"), challenge));
        assert!(!super::pkce_ok("short", challenge));
    }
}
