# warden

The only sign-in for the apps on hub (life, woodshed, mailbox), for Claude and for their web apps alike. Claude connects
to an app's `/mcp`, is sent here to approve with a passkey, and gets a token that works for that one app only. An app's
web page does the same through its own `/auth/login`. The apps keep no passwords, sessions or OAuth state.

```
Claude ──/mcp──► app: verifies tokens offline, keeps no auth state
   └──/authorize, /token──► warden: users, passkeys, clients, refresh tokens (SQLite)
                              └─ /jwks.json ◄── apps fetch and cache the public key
```

## How it stays safe

- **Approving is signing in.** No passwords, sessions or cookies: "Approve" on the consent page is a passkey check
  (user verification required) bound to that one request.
- **An approval page works only in the browser that opened it.** `/authorize` sets a cookie and the request
  answers only to it, so a consent link someone else started and forwarded to you can't be approved.
- **Approvals only go to Claude or the app itself.** Redirect URIs must be Claude's callback
  (`https://claude.ai/api/mcp/auth_callback` or its claude.com twin) or loopback (for Claude Code), and match exactly.
  Each app in `RESOURCES` is also a built-in client (client_id = its origin) whose only redirect is its own
  `/auth/callback`, and which can only get tokens for itself. Metadata documents (CIMD) are fetched only
  from those hosts, with no redirects, a 5 s timeout and a 16 KB cap.
- **Tokens are narrow.** Access tokens are EdDSA JWTs (`typ: at+jwt`), valid 10 minutes, with `aud` set to one app's
  MCP URL. Codes work once (deleted on first use, even if the exchange fails) and need the PKCE S256 verifier.
- **Refresh tokens rotate.** A refresh token presented twice means it was copied, so the whole grant is revoked.
  `/revoke` ends a grant. Codes and tokens are stored only as SHA-256 hashes.
- **Pages run only this origin's script** (CSP), can't be framed, and send no referrer.

Apps verifying tokens must check: `alg` EdDSA, `typ` at+jwt, `kid` in `/jwks.json`, `iss` =
`https://warden.waqasali.dev`, `aud` = their own MCP URL, `exp`, and the scopes they need.

## Adding a passkey

1. Put `SETUP_CODE` (`openssl rand -hex 24`) in `secrets.enc.env` and deploy.
2. Open `https://warden.waqasali.dev/setup`, enter the code, and create the passkey. iCloud Keychain syncs it to your
   other Apple devices; anything else can approve by scanning a QR code with your phone.
3. Remove `SETUP_CODE` and deploy again. `/setup` stays closed until you set one again (e.g. to recover).

## Configuration

| Variable | |
|---|---|
| `PUBLIC_URL` | The issuer, e.g. `https://warden.waqasali.dev` |
| `DB_PATH` | SQLite file |
| `SIGNING_KEY` | secret: `openssl rand -base64 32` |
| `SETUP_CODE` | secret, optional: opens `/setup` while set |
| `RESOURCES` | JSON list of apps: `[{"name":"mailbox","url":"https://mailbox.waqasali.dev/mcp","scopes":["mailbox:read"]}]` |

## Running

```sh
cargo test
PUBLIC_URL=http://localhost:3000 DB_PATH=warden.db SIGNING_KEY=$(openssl rand -base64 32) \
  SETUP_CODE=$(openssl rand -hex 24) RESOURCES='[{"name":"mailbox","url":"http://localhost:4000/mcp","scopes":["mailbox:read"]}]' \
  cargo run
```

## Deploying

Pushing to `main` deploys through hub (`.github/workflows/deploy.yml`) once tests, clippy and fmt pass. First time:
register `warden` in hub's `hosts/hub/apps.nix`, create the repo's `production` environment (main only), and create
`secrets.enc.env` from the example with `sops`.

## Not yet

- Signing key rotation (publish the next key in `/jwks.json` before signing with it).
- A page listing active grants. Until then, revoke with `/revoke` or by deleting rows.
