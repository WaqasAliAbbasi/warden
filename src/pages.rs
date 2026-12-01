//! The consent, setup and error pages, plus their one script and stylesheet.

use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};

use crate::util::escape_html;

const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; \
                   form-action 'none'; frame-ancestors 'none'; base-uri 'none'";

/// `body` must already be escaped. `data` becomes data-* attributes on `<main>`, for the script.
pub fn page(title: &str, data: &[(&str, &str)], body: &str) -> Response {
    let attrs: String = data
        .iter()
        .map(|(k, v)| format!(r#" data-{k}="{}""#, escape_html(v)))
        .collect();
    let html = format!(
        r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer"><title>{} · warden</title><link rel="stylesheet" href="/static/app.css">
<script type="module" src="/static/app.js"></script></head>
<body><main class="card"{attrs}>{body}</main></body></html>"#,
        escape_html(title)
    );
    let mut res = Html(html).into_response();
    let h = res.headers_mut();
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}

pub fn error(status: StatusCode, message: &str) -> Response {
    let mut res = page(
        "Error",
        &[],
        &format!("<h1>Can't continue</h1><p>{}</p>", escape_html(message)),
    );
    *res.status_mut() = status;
    res
}

pub async fn script() -> Response {
    asset(
        "text/javascript; charset=utf-8",
        include_str!("static/app.js"),
    )
}

pub async fn stylesheet() -> Response {
    asset("text/css; charset=utf-8", include_str!("static/app.css"))
}

fn asset(content_type: &'static str, body: &'static str) -> Response {
    (
        [
            (header::CONTENT_TYPE, content_type),
            (header::CACHE_CONTROL, "public, max-age=300"),
        ],
        body,
    )
        .into_response()
}
