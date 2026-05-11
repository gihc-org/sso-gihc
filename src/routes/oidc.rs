use axum::{
    extract::State,
    http::HeaderMap,
    routing::get,
    Json, Router,
};
use serde_json::{json, Value};

use crate::{crypto, error::AppError, AppState};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/.well-known/openid-configuration", get(discovery))
        .route("/.well-known/jwks.json", get(jwks))
        .route("/userinfo", get(userinfo).post(userinfo))
}

pub async fn discovery(State(state): State<AppState>) -> Json<Value> {
    let base = &state.config.base_url;
    Json(json!({
        "issuer": base,
        "authorization_endpoint": format!("{base}/oauth2/authorize"),
        "token_endpoint": format!("{base}/oauth2/token"),
        "userinfo_endpoint": format!("{base}/userinfo"),
        "jwks_uri": format!("{base}/.well-known/jwks.json"),
        "revocation_endpoint": format!("{base}/oauth2/revoke"),
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "scopes_supported": ["openid", "email", "profile"],
        "token_endpoint_auth_methods_supported": ["none", "client_secret_post"],
        "code_challenge_methods_supported": ["S256"],
        "claims_supported": ["sub", "iss", "aud", "exp", "iat", "email", "email_verified", "name"]
    }))
}

pub async fn jwks(State(state): State<AppState>) -> Result<Json<Value>, AppError> {
    let jwks = crypto::build_jwks(&state.config.jwt_public_key, &state.config.jwt_kid)
        .map_err(|e| AppError::Internal(e))?;
    Ok(Json(jwks))
}

/// Accepterer Bearer-token i Authorization-headeren (RFC 6750)
pub async fn userinfo(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, AppError> {
    let token = bearer_token(&headers).ok_or(AppError::Unauthorized)?;
    let claims = crypto::verify_access_token(token, &state.config)?;

    let uid = uuid::Uuid::parse_str(&claims.sub)
        .map_err(|e| AppError::Internal(e.into()))?;
    let user = crate::db::users::find_by_id(&state.db, uid)
        .await?
        .ok_or(AppError::Unauthorized)?;

    let scopes: Vec<&str> = claims.scope.split_whitespace().collect();
    let mut info = json!({ "sub": claims.sub });

    if scopes.contains(&"email") {
        info["email"] = json!(user.email);
        info["email_verified"] = json!(user.email_verified);
    }
    if scopes.contains(&"profile") {
        if let Some(name) = &user.display_name {
            info["name"] = json!(name);
        }
    }

    Ok(Json(info))
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get("Authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
}
