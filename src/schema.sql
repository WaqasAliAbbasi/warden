-- Applied at every boot, so everything here must be idempotent. Codes and tokens are stored only as SHA-256 hashes.

CREATE TABLE IF NOT EXISTS users (
  id          TEXT PRIMARY KEY,           -- the `sub` apps see
  name        TEXT NOT NULL UNIQUE,
  created_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS passkeys (
  credential_id TEXT PRIMARY KEY,
  user_id       TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  passkey       TEXT NOT NULL,            -- webauthn-rs Passkey, JSON
  created_at    INTEGER NOT NULL,
  last_used_at  INTEGER
);

-- DCR registrations, and cached Client ID Metadata Documents (client_id is then the document's URL).
CREATE TABLE IF NOT EXISTS clients (
  client_id   TEXT PRIMARY KEY,
  kind        TEXT NOT NULL CHECK (kind IN ('dcr', 'cimd')),
  metadata    TEXT NOT NULL,              -- {client_name, redirect_uris}
  created_at  INTEGER NOT NULL,
  fetched_at  INTEGER
);

CREATE TABLE IF NOT EXISTS authorization_requests (
  id              TEXT PRIMARY KEY,
  client_id       TEXT NOT NULL,
  client_name     TEXT,
  redirect_uri    TEXT NOT NULL,
  code_challenge  TEXT NOT NULL,
  scope           TEXT NOT NULL,
  resource        TEXT NOT NULL,
  state           TEXT,
  created_at      INTEGER NOT NULL,
  browser         TEXT NOT NULL DEFAULT '' -- hash of the cookie of the browser that started it (oauth.rs)
);

CREATE TABLE IF NOT EXISTS authorization_codes (
  code_hash       TEXT PRIMARY KEY,
  user_id         TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  client_id       TEXT NOT NULL,
  redirect_uri    TEXT NOT NULL,
  code_challenge  TEXT NOT NULL,
  scope           TEXT NOT NULL,
  resource        TEXT NOT NULL,
  expires_at      INTEGER NOT NULL
);

-- One family per grant; every refresh adds a row and marks the old one used.
CREATE TABLE IF NOT EXISTS refresh_tokens (
  token_hash  TEXT PRIMARY KEY,
  family_id   TEXT NOT NULL,
  user_id     TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  client_id   TEXT NOT NULL,
  scope       TEXT NOT NULL,
  resource    TEXT NOT NULL,
  expires_at  INTEGER NOT NULL,
  used_at     INTEGER,
  revoked     INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS refresh_tokens_family ON refresh_tokens (family_id);
