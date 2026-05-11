pub mod admin;
pub mod auth;
pub mod oauth2;
pub mod oidc;
pub mod validate;

use axum_extra::extract::CookieJar;
use sqlx::PgPool;

use crate::{db, error::AppError, models::User};

/// ADR-0005: authenticate som plain async fn frem for FromRequestParts
pub async fn authenticate(db: &PgPool, jar: &CookieJar) -> Result<User, AppError> {
    let token = jar
        .get("session")
        .map(|c| c.value().to_string())
        .ok_or(AppError::Unauthorized)?;

    let session = db::sessions::find_by_token(db, &token)
        .await?
        .ok_or(AppError::Unauthorized)?;

    // expires_at-tjek sker i SQL, men dobbelttjek her for robusthed
    if session.expires_at < chrono::Utc::now() {
        return Err(AppError::Unauthorized);
    }

    db::users::find_by_id(db, session.user_id)
        .await?
        .ok_or(AppError::Unauthorized)
}

pub async fn authenticate_admin(db: &PgPool, jar: &CookieJar) -> Result<User, AppError> {
    let user = authenticate(db, jar).await?;
    if user.role != "admin" {
        return Err(AppError::Forbidden);
    }
    Ok(user)
}
