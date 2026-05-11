use axum::{
    extract::State,
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
    Form, Json, Router,
};
use axum_extra::extract::CookieJar;
use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::{
    crypto::{
        html_escape, issue_access_token, issue_id_token, random_token, verify_pkce_s256,
    },
    db,
    error::AppError,
    routes::authenticate,
    AppState,
};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/oauth2/authorize", get(authorize))
        .route("/oauth2/token", post(token))
        .route("/oauth2/revoke", post(revoke))
}

// ─── /oauth2/authorize ───────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct AuthorizeQuery {
    response_type: Option<String>,
    client_id: Option<String>,
    redirect_uri: Option<String>,
    scope: Option<String>,
    state: Option<String>,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
    nonce: Option<String>,
}

pub async fn authorize(
    State(state): State<AppState>,
    jar: CookieJar,
    axum::extract::Query(q): axum::extract::Query<AuthorizeQuery>,
) -> Response {
    // Fejl i client_id / redirect_uri må IKKE resultere i redirect (RFC 6749)
    let client_id = match q.client_id.as_deref() {
        Some(id) if !id.is_empty() => id,
        _ => return error_page("Manglende client_id"),
    };

    let client = match db::clients::find_by_id(&state.db, client_id).await {
        Ok(Some(c)) => c,
        Ok(None) => return error_page("Ukendt client_id"),
        Err(_) => return error_page("Intern fejl"),
    };

    let redirect_uri = match q.redirect_uri.as_deref() {
        Some(uri) if client.redirect_uris.iter().any(|u| u == uri) => uri,
        Some(_) => return error_page("redirect_uri er ikke registreret"),
        None => return error_page("Manglende redirect_uri"),
    };

    // Herefter kan vi redirect til redirect_uri med fejl
    let state_param = q.state.as_deref().unwrap_or("");
    let err_redirect = |code: &str, desc: &str| {
        Redirect::to(&format!(
            "{}?error={}&error_description={}&state={}",
            redirect_uri,
            code,
            urlencoding::encode(desc),
            urlencoding::encode(state_param),
        ))
        .into_response()
    };

    if q.response_type.as_deref() != Some("code") {
        return err_redirect("unsupported_response_type", "Kun response_type=code understøttes");
    }

    let scope = q.scope.as_deref().unwrap_or("openid");
    if !scope.split_whitespace().any(|s| s == "openid") {
        return err_redirect("invalid_scope", "scope skal indeholde openid");
    }

    // PKCE er obligatorisk for public clients
    if client.is_public && q.code_challenge.is_none() {
        return err_redirect("invalid_request", "PKCE code_challenge er påkrævet");
    }
    if let Some(method) = q.code_challenge_method.as_deref() {
        if method != "S256" {
            return err_redirect("invalid_request", "Kun code_challenge_method=S256 understøttes");
        }
    }

    // Tjek session — ellers redirect til login
    let user = match authenticate(&state.db, &jar).await {
        Ok(u) => u,
        Err(_) => {
            let authorize_url = format!(
                "/oauth2/authorize?response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&nonce={}{}",
                urlencoding::encode(client_id),
                urlencoding::encode(redirect_uri),
                urlencoding::encode(scope),
                urlencoding::encode(state_param),
                urlencoding::encode(q.nonce.as_deref().unwrap_or("")),
                q.code_challenge
                    .as_deref()
                    .map(|c| format!("&code_challenge={}&code_challenge_method=S256", urlencoding::encode(c)))
                    .unwrap_or_default(),
            );
            return Redirect::to(&format!(
                "{}/login?redirect={}",
                state.config.base_url,
                urlencoding::encode(&authorize_url)
            ))
            .into_response();
        }
    };

    // Udsted authorization code
    let code = random_token();
    let expires_at = Utc::now() + chrono::Duration::seconds(state.config.auth_code_ttl_secs);

    if let Err(_) = db::auth_codes::create(
        &state.db,
        &code,
        client_id,
        user.id,
        redirect_uri,
        scope,
        q.code_challenge.as_deref(),
        q.code_challenge_method.as_deref().or(Some("S256")),
        q.nonce.as_deref(),
        expires_at,
    )
    .await
    {
        return err_redirect("server_error", "Intern fejl");
    }

    Redirect::to(&format!(
        "{}?code={}&state={}",
        redirect_uri,
        urlencoding::encode(&code),
        urlencoding::encode(state_param),
    ))
    .into_response()
}

// ─── /oauth2/token ───────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct TokenForm {
    grant_type: String,
    // authorization_code
    code: Option<String>,
    redirect_uri: Option<String>,
    client_id: Option<String>,
    code_verifier: Option<String>,
    // refresh_token
    refresh_token: Option<String>,
}

#[derive(Serialize)]
pub struct TokenResponse {
    access_token: String,
    token_type: &'static str,
    expires_in: i64,
    id_token: String,
    refresh_token: String,
    scope: String,
}

pub async fn token(
    State(state): State<AppState>,
    Form(form): Form<TokenForm>,
) -> Result<Json<TokenResponse>, AppError> {
    match form.grant_type.as_str() {
        "authorization_code" => handle_auth_code(state, form).await,
        "refresh_token" => handle_refresh_token(state, form).await,
        _ => Err(AppError::BadRequest("Ukendt grant_type".into())),
    }
}

async fn handle_auth_code(
    state: AppState,
    form: TokenForm,
) -> Result<Json<TokenResponse>, AppError> {
    let code = form
        .code
        .ok_or_else(|| AppError::BadRequest("Manglende code".into()))?;
    let client_id = form
        .client_id
        .ok_or_else(|| AppError::BadRequest("Manglende client_id".into()))?;
    let redirect_uri = form
        .redirect_uri
        .ok_or_else(|| AppError::BadRequest("Manglende redirect_uri".into()))?;

    let auth_code = db::auth_codes::consume(&state.db, &code)
        .await?
        .ok_or_else(|| AppError::BadRequest("Ugyldig eller allerede brugt code".into()))?;

    if auth_code.client_id != client_id {
        return Err(AppError::BadRequest("client_id matcher ikke".into()));
    }
    if auth_code.redirect_uri != redirect_uri {
        return Err(AppError::BadRequest("redirect_uri matcher ikke".into()));
    }

    // PKCE-verifikation
    if let Some(ref challenge) = auth_code.code_challenge {
        let verifier = form
            .code_verifier
            .ok_or_else(|| AppError::BadRequest("Manglende code_verifier".into()))?;
        if !verify_pkce_s256(&verifier, challenge) {
            return Err(AppError::BadRequest("PKCE-verifikation fejlede".into()));
        }
    }

    let user = db::users::find_by_id(&state.db, auth_code.user_id)
        .await?
        .ok_or(AppError::Unauthorized)?;

    issue_tokens(&state, &user.id.to_string(), &user.email, user.display_name.as_deref(),
        user.email_verified, &client_id, &auth_code.scope, auth_code.nonce.as_deref()).await
}

async fn handle_refresh_token(
    state: AppState,
    form: TokenForm,
) -> Result<Json<TokenResponse>, AppError> {
    let rt_token = form
        .refresh_token
        .ok_or_else(|| AppError::BadRequest("Manglende refresh_token".into()))?;
    let client_id = form
        .client_id
        .ok_or_else(|| AppError::BadRequest("Manglende client_id".into()))?;

    let rt = db::refresh_tokens::find_valid(&state.db, &rt_token, &client_id)
        .await?
        .ok_or_else(|| AppError::BadRequest("Ugyldigt refresh_token".into()))?;

    db::refresh_tokens::revoke(&state.db, &rt_token).await?;

    let user = db::users::find_by_id(&state.db, rt.user_id)
        .await?
        .ok_or(AppError::Unauthorized)?;

    issue_tokens(&state, &user.id.to_string(), &user.email, user.display_name.as_deref(),
        user.email_verified, &client_id, &rt.scope, None).await
}

async fn issue_tokens(
    state: &AppState,
    user_id: &str,
    email: &str,
    display_name: Option<&str>,
    email_verified: bool,
    client_id: &str,
    scope: &str,
    nonce: Option<&str>,
) -> Result<Json<TokenResponse>, AppError> {
    let uid = uuid::Uuid::parse_str(user_id).map_err(|e| AppError::Internal(e.into()))?;

    let user_full = db::users::find_by_id(&state.db, uid)
        .await?
        .ok_or(AppError::Unauthorized)?;

    let access_token = issue_access_token(uid, email, &user_full.role, client_id, scope, &state.config)
        .map_err(|e| AppError::Internal(e))?;
    let id_token = issue_id_token(uid, email, display_name, email_verified, client_id, scope, nonce, &state.config)
        .map_err(|e| AppError::Internal(e))?;

    let rt_token = random_token();
    let rt_expires = Utc::now() + chrono::Duration::seconds(state.config.refresh_token_ttl_secs);
    db::refresh_tokens::create(&state.db, &rt_token, client_id, uid, scope, rt_expires).await?;

    Ok(Json(TokenResponse {
        access_token,
        token_type: "Bearer",
        expires_in: state.config.access_token_ttl_secs,
        id_token,
        refresh_token: rt_token,
        scope: scope.to_string(),
    }))
}

// ─── /oauth2/revoke ──────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct RevokeForm {
    token: String,
}

pub async fn revoke(
    State(state): State<AppState>,
    Form(form): Form<RevokeForm>,
) -> axum::http::StatusCode {
    let _ = db::refresh_tokens::revoke(&state.db, &form.token).await;
    axum::http::StatusCode::OK
}

// ─── Hjælper ─────────────────────────────────────────────────────────────────

fn error_page(msg: &str) -> Response {
    (
        axum::http::StatusCode::BAD_REQUEST,
        axum::response::Html(format!(
            "<h1>Fejl</h1><p>{}</p>",
            html_escape(msg)
        )),
    )
        .into_response()
}
