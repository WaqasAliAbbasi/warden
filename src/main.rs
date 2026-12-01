//! warden: one OAuth 2.1 authorization server for the apps on hub. Apps verify its access tokens offline against
//! /jwks.json and keep no auth state of their own. See README.md.

mod clients;
mod config;
mod db;
mod keys;
mod oauth;
mod pages;
mod passkeys;
#[cfg(test)]
mod tests;
mod util;
mod web;

use std::time::Duration;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt().init();

    let config = config::Config::from_env().unwrap_or_else(|e| fail(&e));
    let db = db::open(&config.db_path)
        .unwrap_or_else(|e| fail(&format!("database {}: {e}", config.db_path)));
    db::sweep(&db).unwrap_or_else(|e| fail(&format!("sweep: {e}")));
    let port = config.port;
    let state = web::AppState::new(config, db);
    tracing::info!(issuer = %state.issuer, kid = %state.keys.kid, "starting");

    let sweeper = state.clone();
    tokio::spawn(async move {
        let mut hourly = tokio::time::interval(Duration::from_secs(3600));
        loop {
            hourly.tick().await;
            if let Err(e) = db::sweep(&sweeper.db()) {
                tracing::error!("sweep: {e}");
            }
        }
    });

    let listener = tokio::net::TcpListener::bind(("0.0.0.0", port))
        .await
        .unwrap_or_else(|e| fail(&format!("bind :{port}: {e}")));
    axum::serve(listener, web::router(state))
        .with_graceful_shutdown(shutdown())
        .await
        .unwrap_or_else(|e| fail(&e.to_string()));
}

fn fail(message: &str) -> ! {
    eprintln!("warden: {message}");
    std::process::exit(1)
}

async fn shutdown() {
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .expect("SIGTERM handler");
    tokio::select! {
        _ = term.recv() => {}
        _ = tokio::signal::ctrl_c() => {}
    }
}
