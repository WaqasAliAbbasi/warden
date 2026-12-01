# warden

Rust (axum, rusqlite, webauthn-rs) OAuth 2.1 authorization server for the apps on hub. What it does and why: `README.md`.

```sh
cargo test && cargo clippy --all-targets -- -D warnings && cargo fmt --check   # CI runs all three
```

`config.rs` env · `keys.rs` signing/JWKS · `db.rs` + `schema.sql` storage · `web.rs` router/metadata/headers ·
`oauth.rs` authorize/consent/token/revoke · `clients.rs` DCR/CIMD · `passkeys.rs` WebAuthn and /setup ·
`pages.rs` + `static/` the pages · `tests.rs` the flows through the router.

Rules:
- This is security code: keep it small. No feature without a need, no config without a reason.
- Every refusal on an auth path gets a test; trivial code doesn't.
- Codes and tokens only as hashes. Every access token has exactly one `aud`. PKCE S256 only. Redirects only to
  Claude's callback URLs or loopback, exact match.
- Comments say why, not what.
