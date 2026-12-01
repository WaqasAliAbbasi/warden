//! The flows through the router. A passkey approval needs a real authenticator, so tests seed the code it would
//! have produced.

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{HeaderMap, Request, StatusCode, header};
use rusqlite::params;
use serde_json::{Value, json};
use tower::ServiceExt;
use url::Url;

use crate::util::{hash, now};
use crate::web::{AppState, router};

const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const MAILBOX: &str = "https://mailbox.example/mcp";
const CALLBACK: &str = "https://claude.ai/api/mcp/auth_callback";

struct App {
    router: Router,
    state: AppState,
}

struct Res {
    status: StatusCode,
    headers: HeaderMap,
    body: Vec<u8>,
}

impl Res {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap()
    }
    fn location(&self) -> Url {
        Url::parse("https://warden.example")
            .unwrap()
            .join(self.headers[header::LOCATION].to_str().unwrap())
            .unwrap()
    }
}

fn param(url: &Url, key: &str) -> Option<String> {
    url.query_pairs()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.into_owned())
}

fn form(pairs: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish()
}

/// `pairs` with `overrides` applied; an empty value removes the key.
fn with(pairs: &[(&str, &str)], overrides: &[(&str, &str)]) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = pairs
        .iter()
        .filter(|(k, _)| !overrides.iter().any(|(o, _)| o == k))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    out.extend(
        overrides
            .iter()
            .filter(|(_, v)| !v.is_empty())
            .map(|(k, v)| (k.to_string(), v.to_string())),
    );
    out
}

impl App {
    fn new() -> Self {
        let state = AppState::new(
            crate::config::tests::config(&[]).unwrap(),
            crate::db::open(":memory:").unwrap(),
        );
        App {
            router: router(state.clone()),
            state,
        }
    }

    async fn send(&self, req: Request<Body>) -> Res {
        let res = self.router.clone().oneshot(req).await.unwrap();
        let (status, headers) = (res.status(), res.headers().clone());
        Res {
            status,
            headers,
            body: to_bytes(res.into_body(), 1 << 20).await.unwrap().to_vec(),
        }
    }

    async fn get(&self, path: &str) -> Res {
        self.send(Request::get(path).body(Body::empty()).unwrap())
            .await
    }

    async fn post_json(&self, path: &str, body: Value) -> Res {
        self.send(
            Request::post(path)
                .header(header::CONTENT_TYPE, "application/json")
                .body(body.to_string().into())
                .unwrap(),
        )
        .await
    }

    async fn post_form(&self, path: &str, pairs: &[(String, String)]) -> Res {
        let pairs: Vec<(&str, &str)> = pairs
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        self.send(
            Request::post(path)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(form(&pairs).into())
                .unwrap(),
        )
        .await
    }

    async fn register(&self, name: &str) -> String {
        let res = self
            .post_json(
                "/register",
                json!({ "client_name": name, "redirect_uris": [CALLBACK] }),
            )
            .await;
        assert_eq!(res.status, StatusCode::CREATED);
        res.json()["client_id"].as_str().unwrap().into()
    }

    async fn authorize(&self, client_id: &str, overrides: &[(&str, &str)]) -> Res {
        let base = [
            ("response_type", "code"),
            ("client_id", client_id),
            ("redirect_uri", CALLBACK),
            ("code_challenge", CHALLENGE),
            ("code_challenge_method", "S256"),
            ("resource", MAILBOX),
            ("state", "xyz"),
        ];
        let pairs = with(&base, overrides);
        let pairs: Vec<(&str, &str)> = pairs
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        self.get(&format!("/authorize?{}", form(&pairs))).await
    }

    async fn request_id(&self, client_id: &str) -> String {
        param(&self.authorize(client_id, &[]).await.location(), "request").unwrap()
    }

    /// What a passkey approval leaves behind.
    fn seed_code(&self, client_id: &str, code: &str, expires_at: i64) {
        let db = self.state.db();
        db.execute(
            "INSERT OR IGNORE INTO users (id, name, created_at) VALUES ('user-1', 'owner', 0)",
            [],
        )
        .unwrap();
        db.execute(
            "INSERT INTO authorization_codes (code_hash, user_id, client_id, redirect_uri, code_challenge, scope, resource, expires_at)
             VALUES (?, 'user-1', ?, ?, ?, 'mailbox:read', ?, ?)",
            params![hash(code), client_id, CALLBACK, CHALLENGE, MAILBOX, expires_at],
        )
        .unwrap();
    }

    async fn exchange(&self, client_id: &str, code: &str, overrides: &[(&str, &str)]) -> Res {
        let base = [
            ("grant_type", "authorization_code"),
            ("code", code),
            ("client_id", client_id),
            ("redirect_uri", CALLBACK),
            ("code_verifier", VERIFIER),
        ];
        self.post_form("/token", &with(&base, overrides)).await
    }

    async fn refresh(&self, client_id: &str, token: &str, overrides: &[(&str, &str)]) -> Res {
        let base = [
            ("grant_type", "refresh_token"),
            ("refresh_token", token),
            ("client_id", client_id),
        ];
        self.post_form("/token", &with(&base, overrides)).await
    }

    async fn refresh_token(&self, client_id: &str) -> String {
        self.seed_code(client_id, "seed", now() + 60);
        self.exchange(client_id, "seed", &[]).await.json()["refresh_token"]
            .as_str()
            .unwrap()
            .into()
    }
}

#[tokio::test]
async fn metadata_advertises_cimd_the_way_claude_needs() {
    let m = App::new()
        .get("/.well-known/oauth-authorization-server")
        .await
        .json();
    assert_eq!(m["issuer"], "https://warden.example");
    assert_eq!(m["client_id_metadata_document_supported"], true);
    assert_eq!(m["token_endpoint_auth_methods_supported"], json!(["none"]));
}

#[tokio::test]
async fn registration_requires_safe_redirect_uris() {
    let app = App::new();
    for bad in [
        json!({}),
        json!({ "redirect_uris": [] }),
        json!({ "redirect_uris": ["http://claude.ai/cb"] }),
        json!({ "redirect_uris": ["https://claude.ai/cb#x"] }),
        // On Claude's host but not its callback: any page there that leaks its URL would leak the code.
        json!({ "redirect_uris": ["https://claude.ai/cb"] }),
        json!({ "redirect_uris": ["https://claude.com/login?next=https://evil.example"] }),
        json!({ "redirect_uris": [format!("{CALLBACK}?x=1")] }),
    ] {
        assert_eq!(
            app.post_json("/register", bad.clone()).await.status,
            StatusCode::BAD_REQUEST,
            "{bad}"
        );
    }
}

#[tokio::test]
async fn authorize_never_redirects_to_an_unverified_address() {
    let app = App::new();
    let client = app.register("Claude").await;
    for res in [
        app.authorize("unknown", &[]).await,
        app.authorize("https://evil.example/client.json", &[]).await,
        app.authorize(&client, &[("redirect_uri", "https://evil.example/cb")])
            .await,
        app.authorize(&client, &[("redirect_uri", "")]).await,
    ] {
        assert_eq!(res.status, StatusCode::BAD_REQUEST);
        assert!(!res.headers.contains_key(header::LOCATION));
    }
}

#[tokio::test]
async fn authorize_returns_other_errors_to_the_client() {
    let app = App::new();
    let client = app.register("Claude").await;
    for (overrides, error) in [
        (
            &[("response_type", "token")][..],
            "unsupported_response_type",
        ),
        (&[("code_challenge", "")], "invalid_request"),
        (&[("code_challenge_method", "plain")], "invalid_request"),
        (
            &[("resource", "https://evil.example/mcp")],
            "invalid_target",
        ),
        (&[("scope", "life:all")], "invalid_scope"),
    ] {
        let loc = app.authorize(&client, overrides).await.location();
        assert!(loc.as_str().starts_with(CALLBACK));
        assert_eq!(param(&loc, "error").as_deref(), Some(error));
        assert_eq!(param(&loc, "state").as_deref(), Some("xyz"));
    }
}

#[tokio::test]
async fn consent_page_escapes_the_client_name_and_shows_the_destination() {
    let app = App::new();
    let client = app.register("<script>x</script>").await;
    let page = app
        .get(&format!(
            "/consent?request={}",
            app.request_id(&client).await
        ))
        .await;
    let html = String::from_utf8(page.body).unwrap();
    assert!(html.contains("&lt;script&gt;x&lt;/script&gt;") && !html.contains("<script>x"));
    assert!(html.contains("<strong>claude.ai</strong>"));
}

#[tokio::test]
async fn approval_needs_a_started_ceremony_and_a_known_passkey() {
    let app = App::new();
    let client = app.register("Claude").await;
    let request = app.request_id(&client).await;
    let credential = json!({
        "id": "AAAA", "rawId": "AAAA", "type": "public-key",
        "response": { "authenticatorData": "AAAA", "clientDataJSON": "AAAA", "signature": "AAAA", "userHandle": "AAAA" },
    });
    let finish = json!({ "request": request, "credential": credential });
    assert_eq!(
        app.post_json("/consent/finish", finish.clone())
            .await
            .status,
        StatusCode::BAD_REQUEST
    );

    let options = app
        .post_json("/consent/start", json!({ "request": request }))
        .await
        .json();
    assert_eq!(options["publicKey"]["userVerification"], "required");
    assert_eq!(
        app.post_json("/consent/finish", finish).await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn deny_works_once() {
    let app = App::new();
    let client = app.register("Claude").await;
    let request = app.request_id(&client).await;
    let back = Url::parse(
        app.post_json("/consent/deny", json!({ "request": request }))
            .await
            .json()["redirect"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(param(&back, "error").as_deref(), Some("access_denied"));
    assert_eq!(
        app.post_json("/consent/deny", json!({ "request": request }))
            .await
            .status,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn a_code_gives_tokens_for_one_app_once() {
    use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode};

    let app = App::new();
    let client = app.register("Claude").await;
    app.seed_code(&client, "code", now() + 60);
    let res = app.exchange(&client, "code", &[]).await;
    assert_eq!(res.headers[header::CACHE_CONTROL], "no-store");
    let token = res.json()["access_token"].as_str().unwrap().to_string();

    let x = app.state.keys.jwks()["keys"][0]["x"]
        .as_str()
        .unwrap()
        .to_string();
    let key = DecodingKey::from_ed_components(&x).unwrap();
    let mut v = Validation::new(Algorithm::EdDSA);
    v.set_issuer(&["https://warden.example"]);
    v.set_audience(&[MAILBOX]);
    assert_eq!(
        decode::<Value>(&token, &key, &v).unwrap().claims["sub"],
        "user-1"
    );
    v.set_audience(&["https://life.example/mcp"]);
    assert!(decode::<Value>(&token, &key, &v).is_err());

    assert_eq!(
        app.exchange(&client, "code", &[]).await.json()["error"],
        "invalid_grant"
    );
}

#[tokio::test]
async fn a_bad_code_exchange_also_burns_the_code() {
    let app = App::new();
    let client = app.register("Claude").await;
    let other = app.register("Other").await;
    for overrides in [
        &[("client_id", other.as_str())][..],
        &[("redirect_uri", "http://localhost/cb")],
        &[(
            "code_verifier",
            "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXl",
        )],
        &[("resource", "https://life.example/mcp")],
    ] {
        app.seed_code(&client, "code", now() + 60);
        assert_eq!(
            app.exchange(&client, "code", overrides).await.json()["error"],
            "invalid_grant",
            "{overrides:?}"
        );
        assert_eq!(
            app.exchange(&client, "code", &[]).await.json()["error"],
            "invalid_grant"
        );
    }
    app.seed_code(&client, "expired", now() - 1);
    assert_eq!(
        app.exchange(&client, "expired", &[]).await.json()["error"],
        "invalid_grant"
    );
}

#[tokio::test]
async fn a_reused_refresh_token_ends_the_grant() {
    let app = App::new();
    let client = app.register("Claude").await;
    let first = app.refresh_token(&client).await;
    let second = app.refresh(&client, &first, &[]).await.json()["refresh_token"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        app.refresh(&client, &first, &[]).await.json()["error"],
        "invalid_grant"
    );
    assert_eq!(
        app.refresh(&client, &second, &[]).await.json()["error"],
        "invalid_grant"
    );
}

#[tokio::test]
async fn a_refresh_token_only_works_for_its_client() {
    let app = App::new();
    let client = app.register("Claude").await;
    let other = app.register("Other").await;
    let token = app.refresh_token(&client).await;
    assert_eq!(
        app.refresh(&other, &token, &[]).await.json()["error"],
        "invalid_grant"
    );
    assert_eq!(
        app.refresh(&client, &token, &[]).await.status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn revoking_ends_the_grant() {
    let app = App::new();
    let client = app.register("Claude").await;
    let token = app.refresh_token(&client).await;
    assert_eq!(
        app.post_form("/revoke", &[("token".into(), token.clone())])
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(
        app.refresh(&client, &token, &[]).await.json()["error"],
        "invalid_grant"
    );
}

#[tokio::test]
async fn setup_needs_the_code_and_asks_for_a_discoverable_passkey() {
    let app = App::new();
    assert_eq!(
        app.post_json("/setup/start", json!({ "code": "wrong" }))
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    let res = app
        .post_json(
            "/setup/start",
            json!({ "code": "0123456789abcdef0123456789abcdef" }),
        )
        .await
        .json();
    assert_eq!(
        res["options"]["publicKey"]["authenticatorSelection"]["residentKey"],
        "required"
    );
}

#[tokio::test]
async fn an_app_signs_in_only_to_itself_and_only_back_to_its_callback() {
    let app = App::new();
    let (own, callback) = (
        "https://mailbox.example",
        "https://mailbox.example/auth/callback",
    );
    let consent = app
        .authorize(own, &[("redirect_uri", callback)])
        .await
        .location();
    assert_eq!(consent.path(), "/consent");
    let page = app
        .get(&format!("/consent?{}", consent.query().unwrap()))
        .await;
    assert!(
        String::from_utf8(page.body)
            .unwrap()
            .contains("Sign in to mailbox")
    );

    let other_app = app
        .authorize(
            own,
            &[
                ("redirect_uri", callback),
                ("resource", "https://life.example/mcp"),
            ],
        )
        .await;
    assert_eq!(
        param(&other_app.location(), "error").as_deref(),
        Some("invalid_target")
    );
    for elsewhere in ["https://mailbox.example/other", CALLBACK] {
        assert_eq!(
            app.authorize(own, &[("redirect_uri", elsewhere)])
                .await
                .status,
            StatusCode::BAD_REQUEST
        );
    }
}
