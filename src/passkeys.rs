//! Passkeys. Approving on the consent page is a passkey check bound to that request, so there are no sessions.
//! Passkeys are added on /setup, open only while SETUP_CODE is set. iCloud Keychain syncs them across devices, so
//! that's normally once: set the code, add the passkey, remove the code. Setting it again is how to recover.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use serde_json::json;
use url::Url;
use webauthn_rs::prelude::*;

use crate::pages;
use crate::util::{b64url, hash, now, random_token};
use crate::web::AppState;

/// warden has one user for now; every passkey belongs to them.
const OWNER: &str = "owner";
const CEREMONY_TTL: Duration = Duration::from_secs(5 * 60);
const MAX_CEREMONIES: usize = 1000;

pub fn webauthn(issuer: &str) -> Webauthn {
    let origin = Url::parse(issuer).expect("issuer is a URL");
    let rp_id = origin.host_str().expect("issuer has a host").to_string();
    WebauthnBuilder::new(&rp_id, &origin)
        .and_then(|b| b.rp_name("warden").build())
        .expect("webauthn config")
}

enum Ceremony {
    Login(DiscoverableAuthentication),
    Register(PasskeyRegistration, Uuid),
}

/// In flight for a minute or two; a restart only means pressing the button again.
#[derive(Default)]
pub struct Ceremonies(Mutex<HashMap<String, (Instant, Ceremony)>>);

impl Ceremonies {
    fn put(&self, key: String, ceremony: Ceremony) -> bool {
        let mut map = self.0.lock().expect("ceremonies lock");
        map.retain(|_, (started, _)| started.elapsed() < CEREMONY_TTL);
        if map.len() >= MAX_CEREMONIES {
            return false;
        }
        map.insert(key, (Instant::now(), ceremony));
        true
    }

    fn take(&self, key: &str) -> Option<Ceremony> {
        let (started, ceremony) = self.0.lock().expect("ceremonies lock").remove(key)?;
        (started.elapsed() < CEREMONY_TTL).then_some(ceremony)
    }
}

fn fail(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

const BUSY: &str = "Too many requests in progress, try again shortly.";

pub fn start_login(state: &AppState, request: &str) -> Response {
    let Ok((mut options, auth)) = state.webauthn.start_discoverable_authentication() else {
        return fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Couldn't start the passkey check.",
        );
    };
    // webauthn-rs asks for autofill UI; the page uses a button instead.
    options.mediation = None;
    if !state
        .ceremonies
        .put(format!("login:{request}"), Ceremony::Login(auth))
    {
        return fail(StatusCode::SERVICE_UNAVAILABLE, BUSY);
    }
    Json(options).into_response()
}

/// The user id behind the passkey, or the response to send instead.
#[allow(clippy::result_large_err)]
pub fn finish_login(
    state: &AppState,
    request: &str,
    credential: &PublicKeyCredential,
) -> Result<String, Response> {
    let Some(Ceremony::Login(auth)) = state.ceremonies.take(&format!("login:{request}")) else {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            "That took too long. Press Approve again.",
        ));
    };
    let unknown = || {
        fail(
            StatusCode::UNAUTHORIZED,
            "This passkey isn't registered with warden.",
        )
    };
    let (user_id, cred_id) = state
        .webauthn
        .identify_discoverable_authentication(credential)
        .map_err(|_| unknown())?;
    let (user_id, cred_id) = (user_id.to_string(), b64url(cred_id));

    let db = state.db();
    let stored: Option<String> = db
        .query_row(
            "SELECT passkey FROM passkeys WHERE credential_id = ? AND user_id = ?",
            params![cred_id, user_id],
            |r| r.get(0),
        )
        .optional()
        .expect("passkeys query");
    let mut passkey: Passkey = stored
        .and_then(|p| serde_json::from_str(&p).ok())
        .ok_or_else(unknown)?;
    let result = state
        .webauthn
        .finish_discoverable_authentication_v2(credential, auth, &passkey)
        .map_err(|_| fail(StatusCode::UNAUTHORIZED, "The passkey check failed."))?;
    passkey.update_credential(&result);
    db.execute(
        "UPDATE passkeys SET passkey = ?, last_used_at = ? WHERE credential_id = ?",
        params![
            serde_json::to_string(&passkey).expect("passkey serializes"),
            now(),
            cred_id
        ],
    )
    .expect("passkeys update");
    Ok(user_id)
}

pub async fn setup_page() -> Response {
    pages::page(
        "Add a passkey",
        &[("page", "setup")],
        r#"<h1>Add a passkey</h1>
        <p>You'll use it to approve every app that connects through warden.</p>
        <input id="code" type="password" placeholder="Setup code" autocomplete="off">
        <div class="actions"><button id="create" class="primary">Create passkey</button></div>
        <p id="status" role="status"></p>"#,
    )
}

#[derive(Deserialize)]
pub struct SetupStart {
    code: String,
}

pub async fn setup_start(State(state): State<AppState>, Json(body): Json<SetupStart>) -> Response {
    let Some(setup_code) = &state.setup_code else {
        return fail(
            StatusCode::FORBIDDEN,
            "Setup is closed. Set SETUP_CODE to add a passkey.",
        );
    };
    // Comparing hashes keeps the timing independent of how much of the code matches.
    if hash(&body.code) != hash(setup_code) {
        return fail(StatusCode::UNAUTHORIZED, "Wrong setup code.");
    }
    let (user_id, existing) = {
        let db = state.db();
        let id: Option<String> = db
            .query_row("SELECT id FROM users WHERE name = ?", [OWNER], |r| r.get(0))
            .optional()
            .expect("users query");
        let mut stmt = db
            .prepare("SELECT passkey FROM passkeys")
            .expect("passkeys query");
        let existing: Vec<CredentialID> = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .expect("passkeys query")
            .filter_map(|p| serde_json::from_str::<Passkey>(&p.ok()?).ok())
            .map(|p| p.cred_id().clone())
            .collect();
        (
            id.and_then(|id| Uuid::parse_str(&id).ok())
                .unwrap_or_else(Uuid::new_v4),
            existing,
        )
    };
    let exclude = (!existing.is_empty()).then_some(existing);
    let Ok((options, reg)) = state
        .webauthn
        .start_passkey_registration(user_id, OWNER, "warden", exclude)
    else {
        return fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Couldn't start creating a passkey.",
        );
    };
    let ceremony = random_token();
    if !state.ceremonies.put(
        format!("register:{ceremony}"),
        Ceremony::Register(reg, user_id),
    ) {
        return fail(StatusCode::SERVICE_UNAVAILABLE, BUSY);
    }
    // Sign-in has no username, so the passkey must be discoverable.
    let mut options = serde_json::to_value(options).expect("options serialize");
    options["publicKey"]["authenticatorSelection"]["residentKey"] = json!("required");
    options["publicKey"]["authenticatorSelection"]["requireResidentKey"] = json!(true);
    Json(json!({ "ceremony": ceremony, "options": options })).into_response()
}

#[derive(Deserialize)]
pub struct SetupFinish {
    ceremony: String,
    credential: RegisterPublicKeyCredential,
}

pub async fn setup_finish(
    State(state): State<AppState>,
    Json(body): Json<SetupFinish>,
) -> Response {
    let Some(Ceremony::Register(reg, user_id)) = state
        .ceremonies
        .take(&format!("register:{}", body.ceremony))
    else {
        return fail(
            StatusCode::BAD_REQUEST,
            "That took too long. Press Create passkey again.",
        );
    };
    let Ok(passkey) = state
        .webauthn
        .finish_passkey_registration(&body.credential, &reg)
    else {
        return fail(
            StatusCode::BAD_REQUEST,
            "The new passkey couldn't be verified.",
        );
    };
    let mut db = state.db();
    let tx = db.transaction().expect("transaction");
    tx.execute(
        "INSERT OR IGNORE INTO users (id, name, created_at) VALUES (?, ?, ?)",
        params![user_id.to_string(), OWNER, now()],
    )
    .expect("users insert");
    let added = tx
        .execute(
            "INSERT OR IGNORE INTO passkeys (credential_id, user_id, passkey, created_at) VALUES (?, ?, ?, ?)",
            params![b64url(passkey.cred_id()), user_id.to_string(), serde_json::to_string(&passkey).expect("passkey serializes"), now()],
        )
        .expect("passkeys insert");
    tx.commit().expect("commit");
    if added == 0 {
        return fail(StatusCode::CONFLICT, "This passkey is already registered.");
    }
    tracing::info!("passkey added");
    Json(json!({ "ok": true })).into_response()
}
