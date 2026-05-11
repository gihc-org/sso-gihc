use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use axum::{
    extract::State,
    response::{Html, IntoResponse, Redirect},
    routing::{get, post},
    Form, Json, Router,
};
use axum_extra::extract::{
    cookie::{Cookie, SameSite},
    CookieJar,
};
use rand_core::OsRng;
use serde::{Deserialize, Serialize};

use crate::{
    crypto::{html_escape, random_token, safe_redirect_url},
    db,
    error::AppError,
    models::NewUser,
    routes::authenticate,
    AppState,
};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/login", get(login_get).post(login_post))
        .route("/logout", post(logout))
        .route("/register", get(register_get).post(register_post))
        .route("/auth/me", get(me_get).delete(me_delete))
        .route("/admin/setup", get(setup_get).post(setup_post))
}

// ─── Login ───────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct LoginQuery {
    redirect: Option<String>,
    error: Option<String>,
}

pub async fn login_get(
    axum::extract::Query(q): axum::extract::Query<LoginQuery>,
) -> Html<String> {
    Html(login_html(
        q.redirect.as_deref().unwrap_or(""),
        q.error.as_deref(),
    ))
}

#[derive(Deserialize)]
pub struct LoginForm {
    email: String,
    password: String,
    redirect: Option<String>,
}

pub async fn login_post(
    State(state): State<AppState>,
    jar: CookieJar,
    Form(form): Form<LoginForm>,
) -> impl IntoResponse {
    let redirect = form.redirect.as_deref().unwrap_or("");

    let err_redirect = |msg: &str| {
        let url = format!(
            "/login?error={}&redirect={}",
            urlencoding::encode(msg),
            urlencoding::encode(redirect)
        );
        (jar.clone(), Redirect::to(&url)).into_response()
    };

    let user = match db::users::find_by_email(&state.db, &form.email).await {
        Ok(Some(u)) => u,
        Ok(None) => return err_redirect("Forkert e-mail eller adgangskode"),
        Err(_) => return err_redirect("Intern fejl"),
    };

    let parsed = match PasswordHash::new(&user.password_hash) {
        Ok(h) => h,
        Err(_) => return err_redirect("Intern fejl"),
    };
    if Argon2::default()
        .verify_password(form.password.as_bytes(), &parsed)
        .is_err()
    {
        return err_redirect("Forkert e-mail eller adgangskode");
    }

    let token = random_token();
    let expires_at =
        chrono::Utc::now() + chrono::Duration::seconds(state.config.session_ttl_secs);

    if db::sessions::create(&state.db, user.id, &token, expires_at)
        .await
        .is_err()
    {
        return err_redirect("Intern fejl");
    }

    let cookie = build_session_cookie(&token, &state);
    let destination = safe_redirect_url(redirect, &state.config.base_url);
    let destination = if destination.is_empty() || destination == "/" {
        "/auth/me".to_string()
    } else {
        destination
    };

    (jar.add(cookie), Redirect::to(&destination)).into_response()
}

// ─── Logout ──────────────────────────────────────────────────────────────────

pub async fn logout(State(state): State<AppState>, jar: CookieJar) -> impl IntoResponse {
    if let Some(cookie) = jar.get("session") {
        let _ = db::sessions::delete_by_token(&state.db, cookie.value()).await;
    }
    let removal = Cookie::build(("session", ""))
        .path("/")
        .max_age(time::Duration::ZERO)
        .build();
    (jar.remove(removal), Redirect::to("/login")).into_response()
}

// ─── Register (invite-only) ──────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct RegisterQuery {
    token: Option<String>,
    error: Option<String>,
}

pub async fn register_get(
    State(state): State<AppState>,
    axum::extract::Query(q): axum::extract::Query<RegisterQuery>,
) -> impl IntoResponse {
    let token = match q.token {
        Some(t) => t,
        None => return Html("<p>Ugyldigt invite-link.</p>".to_string()).into_response(),
    };
    let invite = match db::invites::find_valid(&state.db, &token).await {
        Ok(Some(i)) => i,
        _ => return Html("<p>Invite-linket er ugyldigt eller udløbet.</p>".to_string()).into_response(),
    };
    Html(register_html(
        &token,
        invite.email.as_deref().unwrap_or(""),
        q.error.as_deref(),
    ))
    .into_response()
}

#[derive(Deserialize)]
pub struct RegisterForm {
    invite_token: String,
    email: String,
    display_name: String,
    password: String,
    password_confirm: String,
}

pub async fn register_post(
    State(state): State<AppState>,
    Form(form): Form<RegisterForm>,
) -> impl IntoResponse {
    let err = |msg: &str| {
        Redirect::to(&format!(
            "/register?token={}&error={}",
            urlencoding::encode(&form.invite_token),
            urlencoding::encode(msg)
        ))
    };

    if form.password != form.password_confirm {
        return err("Adgangskoderne er ikke ens").into_response();
    }
    if form.password.len() < 8 {
        return err("Adgangskoden skal være mindst 8 tegn").into_response();
    }

    let invite = match db::invites::find_valid(&state.db, &form.invite_token).await {
        Ok(Some(i)) => i,
        _ => return err("Invite-linket er ugyldigt eller udløbet").into_response(),
    };

    if db::users::find_by_email(&state.db, &form.email)
        .await
        .ok()
        .flatten()
        .is_some()
    {
        return err("E-mailen er allerede i brug").into_response();
    }

    let salt = SaltString::generate(&mut OsRng);
    let password_hash = match Argon2::default().hash_password(form.password.as_bytes(), &salt) {
        Ok(h) => h.to_string(),
        Err(_) => return err("Intern fejl").into_response(),
    };

    let new_user = NewUser {
        email: form.email.clone(),
        display_name: Some(form.display_name.clone()).filter(|s| !s.is_empty()),
        password_hash,
        role: invite.role.clone(),
        invited_by: Some(invite.created_by),
    };

    let user = match db::users::create(&state.db, &new_user).await {
        Ok(u) => u,
        Err(_) => return err("Intern fejl").into_response(),
    };

    let _ = db::invites::mark_used(&state.db, &form.invite_token, user.id).await;

    Redirect::to("/login?redirect=%2Fauth%2Fme").into_response()
}

// ─── /auth/me ────────────────────────────────────────────────────────────────

#[derive(Serialize)]
pub struct MeResponse {
    id: String,
    email: String,
    display_name: Option<String>,
    role: String,
    email_verified: bool,
}

pub async fn me_get(
    State(state): State<AppState>,
    jar: CookieJar,
) -> Result<Json<MeResponse>, AppError> {
    let user = authenticate(&state.db, &jar).await?;
    Ok(Json(MeResponse {
        id: user.id.to_string(),
        email: user.email,
        display_name: user.display_name,
        role: user.role,
        email_verified: user.email_verified,
    }))
}

pub async fn me_delete(
    State(state): State<AppState>,
    jar: CookieJar,
) -> Result<impl IntoResponse, AppError> {
    let user = authenticate(&state.db, &jar).await?;
    db::refresh_tokens::revoke_for_user(&state.db, user.id).await?;
    db::users::delete(&state.db, user.id).await?; // CASCADE sletter sessions
    let removal = Cookie::build(("session", ""))
        .path("/")
        .max_age(time::Duration::ZERO)
        .build();
    Ok((jar.remove(removal), axum::http::StatusCode::NO_CONTENT).into_response())
}

// ─── Setup (bootstrap første admin) ─────────────────────────────────────────

pub async fn setup_get(State(state): State<AppState>) -> impl IntoResponse {
    if db::users::count(&state.db).await.unwrap_or(1) > 0 {
        return Redirect::to("/login").into_response();
    }
    Html(setup_html(None)).into_response()
}

#[derive(Deserialize)]
pub struct SetupForm {
    email: String,
    display_name: String,
    password: String,
    password_confirm: String,
}

pub async fn setup_post(
    State(state): State<AppState>,
    Form(form): Form<SetupForm>,
) -> impl IntoResponse {
    if db::users::count(&state.db).await.unwrap_or(1) > 0 {
        return Redirect::to("/login").into_response();
    }

    let err =
        |msg: &str| Html(setup_html(Some(msg))).into_response();

    if form.password != form.password_confirm {
        return err("Adgangskoderne er ikke ens");
    }
    if form.password.len() < 12 {
        return err("Admin-adgangskode skal være mindst 12 tegn");
    }

    let salt = SaltString::generate(&mut OsRng);
    let password_hash = match Argon2::default().hash_password(form.password.as_bytes(), &salt) {
        Ok(h) => h.to_string(),
        Err(_) => return err("Intern fejl"),
    };

    let new_user = NewUser {
        email: form.email.clone(),
        display_name: Some(form.display_name).filter(|s| !s.is_empty()),
        password_hash,
        role: "admin".into(),
        invited_by: None,
    };

    match db::users::create(&state.db, &new_user).await {
        Ok(_) => Redirect::to("/login").into_response(),
        Err(_) => err("Intern fejl"),
    }
}

// ─── Cookie-hjælper ──────────────────────────────────────────────────────────

fn build_session_cookie(token: &str, state: &AppState) -> Cookie<'static> {
    let mut builder = Cookie::build(("session", token.to_owned()))
        .http_only(true)
        .secure(state.config.cookie_secure)
        .same_site(SameSite::Lax)
        .path("/")
        .max_age(time::Duration::seconds(state.config.session_ttl_secs));

    if !state.config.cookie_domain.is_empty() {
        builder = builder.domain(state.config.cookie_domain.clone());
    }

    builder.build()
}

// ─── HTML-templates ──────────────────────────────────────────────────────────

fn card_html(title: &str, body: &str) -> String {
    format!(
        r#"<!DOCTYPE html>
<html lang="da">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title} – gihc.online</title>
<style>
*,*::before,*::after{{box-sizing:border-box;margin:0;padding:0}}
body{{font-family:system-ui,-apple-system,sans-serif;background:#f0f2f5;display:grid;place-items:center;min-height:100vh}}
.card{{background:#fff;padding:2rem;border-radius:8px;box-shadow:0 1px 4px rgba(0,0,0,.15);width:100%;max-width:340px}}
h1{{font-size:1.25rem;margin-bottom:1.5rem;color:#111}}
label{{display:block;font-size:.875rem;color:#555;margin:.75rem 0 .25rem}}
input{{display:block;width:100%;padding:.5rem .75rem;border:1px solid #d1d5db;border-radius:4px;font-size:1rem}}
input:focus{{outline:none;border-color:#4f7df3;box-shadow:0 0 0 3px rgba(79,125,243,.15)}}
button{{display:block;width:100%;padding:.625rem;background:#4f7df3;color:#fff;border:none;border-radius:4px;font-size:1rem;cursor:pointer;margin-top:1.25rem}}
button:hover{{background:#3a6ae0}}
.error{{background:#fef2f2;color:#dc2626;padding:.5rem .75rem;border-radius:4px;font-size:.875rem;margin-bottom:.5rem;border:1px solid #fecaca}}
</style>
</head>
<body><div class="card"><h1>{title}</h1>{body}</div></body>
</html>"#,
        title = html_escape(title),
        body = body
    )
}

fn login_html(redirect: &str, error: Option<&str>) -> String {
    let err = error
        .map(|e| format!(r#"<p class="error">{}</p>"#, html_escape(e)))
        .unwrap_or_default();
    card_html(
        "Log ind",
        &format!(
            r#"{err}
<form method="POST" action="/login">
<input type="hidden" name="redirect" value="{redirect}">
<label for="email">E-mail</label>
<input type="email" id="email" name="email" required autofocus>
<label for="password">Adgangskode</label>
<input type="password" id="password" name="password" required>
<button type="submit">Log ind</button>
</form>"#,
            redirect = html_escape(redirect),
        ),
    )
}

fn register_html(token: &str, email: &str, error: Option<&str>) -> String {
    let err = error
        .map(|e| format!(r#"<p class="error">{}</p>"#, html_escape(e)))
        .unwrap_or_default();
    card_html(
        "Opret konto",
        &format!(
            r#"{err}
<form method="POST" action="/register">
<input type="hidden" name="invite_token" value="{token}">
<label for="email">E-mail</label>
<input type="email" id="email" name="email" value="{email}" required autofocus>
<label for="display_name">Navn</label>
<input type="text" id="display_name" name="display_name">
<label for="password">Adgangskode</label>
<input type="password" id="password" name="password" required minlength="8">
<label for="password_confirm">Bekræft adgangskode</label>
<input type="password" id="password_confirm" name="password_confirm" required>
<button type="submit">Opret konto</button>
</form>"#,
            token = html_escape(token),
            email = html_escape(email),
        ),
    )
}

fn setup_html(error: Option<&str>) -> String {
    let err = error
        .map(|e| format!(r#"<p class="error">{}</p>"#, html_escape(e)))
        .unwrap_or_default();
    card_html(
        "Opret admin",
        &format!(
            r#"{err}
<form method="POST" action="/admin/setup">
<label for="email">E-mail</label>
<input type="email" id="email" name="email" required autofocus>
<label for="display_name">Navn (valgfri)</label>
<input type="text" id="display_name" name="display_name">
<label for="password">Adgangskode (min. 12 tegn)</label>
<input type="password" id="password" name="password" required minlength="12">
<label for="password_confirm">Bekræft adgangskode</label>
<input type="password" id="password_confirm" name="password_confirm" required>
<button type="submit">Opret admin-bruger</button>
</form>"#,
        ),
    )
}
