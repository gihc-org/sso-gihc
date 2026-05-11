use axum::{
    extract::State,
    http::{HeaderMap, HeaderValue, StatusCode},
    response::Response,
    routing::get,
    Router,
};
use axum_extra::extract::CookieJar;

use crate::{routes::authenticate, AppState};

pub fn router() -> Router<AppState> {
    Router::new().route("/validate", get(validate))
}

/// Caddy forward_auth endpoint.
/// Returnerer 200 + X-User-* headers ved gyldig session,
/// 302 til login-siden ellers (Caddy videresender redirect til browseren).
pub async fn validate(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
) -> Response {
    match authenticate(&state.db, &jar).await {
        Ok(user) => {
            let mut response = Response::new(axum::body::Body::empty());
            *response.status_mut() = StatusCode::OK;
            let h = response.headers_mut();
            if let Ok(v) = HeaderValue::from_str(&user.id.to_string()) {
                h.insert("X-User-Id", v);
            }
            if let Ok(v) = HeaderValue::from_str(&user.email) {
                h.insert("X-User-Email", v);
            }
            if let Ok(v) = HeaderValue::from_str(&user.role) {
                h.insert("X-User-Role", v);
            }
            response
        }
        Err(_) => {
            let original = reconstruct_original_url(&headers);
            let location = format!(
                "{}/login?redirect={}",
                state.config.base_url,
                urlencoding::encode(&original)
            );
            Response::builder()
                .status(StatusCode::FOUND)
                .header("Location", location)
                .body(axum::body::Body::empty())
                .unwrap()
        }
    }
}

fn reconstruct_original_url(headers: &HeaderMap) -> String {
    let proto = headers
        .get("X-Forwarded-Proto")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("https");
    let host = headers
        .get("X-Forwarded-Host")
        .or_else(|| headers.get("Host"))
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let uri = headers
        .get("X-Forwarded-Uri")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("/");

    if host.is_empty() {
        uri.to_string()
    } else {
        format!("{proto}://{host}{uri}")
    }
}
