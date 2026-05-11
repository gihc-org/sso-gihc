use chrono::{DateTime, Utc};
use sqlx::PgPool;
use uuid::Uuid;

use crate::models::AuthCode;

#[allow(clippy::too_many_arguments)]
pub async fn create(
    db: &PgPool,
    code: &str,
    client_id: &str,
    user_id: Uuid,
    redirect_uri: &str,
    scope: &str,
    code_challenge: Option<&str>,
    code_challenge_method: Option<&str>,
    nonce: Option<&str>,
    expires_at: DateTime<Utc>,
) -> Result<AuthCode, sqlx::Error> {
    sqlx::query_as::<_, AuthCode>(
        "INSERT INTO authorization_codes
         (code, client_id, user_id, redirect_uri, scope,
          code_challenge, code_challenge_method, nonce, expires_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
         RETURNING *",
    )
    .bind(code)
    .bind(client_id)
    .bind(user_id)
    .bind(redirect_uri)
    .bind(scope)
    .bind(code_challenge)
    .bind(code_challenge_method)
    .bind(nonce)
    .bind(expires_at)
    .fetch_one(db)
    .await
}

pub async fn consume(db: &PgPool, code: &str) -> Result<Option<AuthCode>, sqlx::Error> {
    sqlx::query_as::<_, AuthCode>(
        "UPDATE authorization_codes
         SET used_at = NOW()
         WHERE code = $1 AND used_at IS NULL AND expires_at > NOW()
         RETURNING *",
    )
    .bind(code)
    .fetch_optional(db)
    .await
}
