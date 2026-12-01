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
    /// The browser's cookie, as /authorize set it.
    cookie: std::sync::Mutex<Option<String>>,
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
            cookie: Default::default(),
        }
    }

    /// Another browser: one a consent link was forwarded to.
    fn forget_cookie(&self) -> Option<String> {
        self.cookie.lock().unwrap().take()
    }

    async fn send(&self, mut req: Request<Body>) -> Res {
        if let Some(cookie) = self.cookie.lock().unwrap().clone() {
            req.headers_mut()
                .insert(header::COOKIE, cookie.parse().unwrap());
        }
        let res = self.router.clone().oneshot(req).await.unwrap();
        let (status, headers) = (res.status(), res.headers().clone());
        if let Some(set) = headers.get(header::SET_COOKIE) {
            let pair = set.to_str().unwrap().split(';').next().unwrap();
            *self.cookie.lock().unwrap() = Some(pair.to_string());
        }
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
async fn a_forwarded_consent_link_is_refused() {
    let app = App::new();
    let client = app.register("Claude").await;
    let request = app.request_id(&client).await;
    let cookie = app.forget_cookie().unwrap();
    assert!(cookie.starts_with("__Host-warden-browser="));

    // Someone else's browser: no cookie, then a cookie of its own.
    for other in [
        None,
        Some(format!(
            "__Host-warden-browser={}",
            crate::util::random_token()
        )),
    ] {
        *app.cookie.lock().unwrap() = other;
        let page = app.get(&format!("/consent?request={request}")).await;
        assert_eq!(page.status, StatusCode::BAD_REQUEST);
        for path in ["/consent/start", "/consent/deny"] {
            let res = app.post_json(path, json!({ "request": request })).await;
            assert_eq!(res.status, StatusCode::BAD_REQUEST, "{path}");
        }
    }

    // Still there for the browser that started it.
    *app.cookie.lock().unwrap() = Some(cookie);
    let page = app.get(&format!("/consent?request={request}")).await;
    assert_eq!(page.status, StatusCode::OK);
}

#[tokio::test]
async fn a_browser_keeps_its_cookie_across_requests() {
    let app = App::new();
    let client = app.register("Claude").await;
    let first = app.request_id(&client).await;
    let cookie = app.cookie.lock().unwrap().clone();
    let second = app.request_id(&client).await;
    assert_eq!(*app.cookie.lock().unwrap(), cookie);
    // Two flows started in one browser both stay approvable there.
    for request in [first, second] {
        let page = app.get(&format!("/consent?request={request}")).await;
        assert_eq!(page.status, StatusCode::OK);
    }
}

#[test]
fn an_older_database_gains_the_browser_column() {
    let path = std::env::temp_dir().join(format!("warden-{}.db", crate::util::random_token()));
    let old = rusqlite::Connection::open(&path).unwrap();
    old.execute_batch(
        "CREATE TABLE authorization_requests (id TEXT PRIMARY KEY, client_id TEXT NOT NULL, client_name TEXT,
         redirect_uri TEXT NOT NULL, code_challenge TEXT NOT NULL, scope TEXT NOT NULL, resource TEXT NOT NULL,
         state TEXT, created_at INTEGER NOT NULL);
         INSERT INTO authorization_requests VALUES ('r', 'c', NULL, 'u', 'x', 's', 'res', NULL, 0);",
    )
    .unwrap();
    drop(old);
    let db = crate::db::open(path.to_str().unwrap()).unwrap();
    let browser: String = db
        .query_row(
            "SELECT browser FROM authorization_requests WHERE id = 'r'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(browser, "");
    drop(db);
    crate::db::open(path.to_str().unwrap()).unwrap(); // and boots again
    std::fs::remove_file(path).unwrap();
}

#[tokio::test]
async fn one_address_cant_use_up_the_global_caps() {
    let app = App::new();
    let from = |address: &str| {
        Request::post("/consent/start")
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-forwarded-for", format!("1.2.3.4, {address}"))
            .body(json!({ "request": "nope" }).to_string().into())
            .unwrap()
    };
    for _ in 0..60 {
        assert_eq!(
            app.send(from("10.0.0.1")).await.status,
            StatusCode::BAD_REQUEST
        );
    }
    assert_eq!(
        app.send(from("10.0.0.1")).await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
    // Keyed by what Traefik saw (the last entry), not what the client claimed before it.
    assert_eq!(
        app.send(from("10.0.0.2")).await.status,
        StatusCode::BAD_REQUEST
    );
    // Unlimited routes aren't counted.
    assert_eq!(app.get("/jwks.json").await.status, StatusCode::OK);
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
