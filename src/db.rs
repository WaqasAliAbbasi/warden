use rusqlite::Connection;

use crate::oauth::REQUEST_TTL_SECS;
use crate::util::now;

pub fn open(path: &str) -> rusqlite::Result<Connection> {
    let conn = Connection::open(path)?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;",
    )?;
    conn.execute_batch(include_str!("schema.sql"))?;
    // CREATE TABLE IF NOT EXISTS leaves an older table as it was. Its rows have no browser, so none can be approved:
    // they're at most ten minutes of pending requests.
    let has_browser: bool = conn.query_row(
        "SELECT count(*) > 0 FROM pragma_table_info('authorization_requests') WHERE name = 'browser'",
        [],
        |r| r.get(0),
    )?;
    if !has_browser {
        conn.execute_batch(
            "ALTER TABLE authorization_requests ADD COLUMN browser TEXT NOT NULL DEFAULT ''",
        )?;
    }
    Ok(conn)
}

/// Deletes expired rows. Used refresh tokens stay until they expire: they're how reuse is detected.
pub fn sweep(conn: &Connection) -> rusqlite::Result<()> {
    let now = now();
    conn.execute(
        "DELETE FROM authorization_requests WHERE created_at < ?",
        [now - REQUEST_TTL_SECS],
    )?;
    conn.execute(
        "DELETE FROM authorization_codes WHERE expires_at < ?",
        [now],
    )?;
    conn.execute(
        "DELETE FROM refresh_tokens WHERE expires_at < ? OR revoked = 1",
        [now],
    )?;
    conn.execute(
        "DELETE FROM clients WHERE kind = 'dcr' AND created_at < ? AND client_id NOT IN (SELECT client_id FROM refresh_tokens)",
        [now - 24 * 3600],
    )?;
    Ok(())
}
