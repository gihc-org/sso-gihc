use chrono::{DateTime, Utc};
use sqlx::PgPool;
use uuid::Uuid;

use crate::models::RefreshToken;

pub async fn create(
    db: &PgPool,
    token: &str,
    client_id: &str,
    user_id: Uuid,
    scope: &str,
    expires_at: DateTime<Utc>,
) -> Result<RefreshToken, sqlx::Error> {
    sqlx::query_as::<_, RefreshToken>(
        "INSERT INTO refresh_tokens (token, client_id, user_id, scope, expires_at)
         VALUES ($1, $2, $3, $4, $5)
         RETURNING *",
    )
    .bind(token)
    .bind(client_id)
    .bind(user_id)
    .bind(scope)
    .bind(expires_at)
    .fetch_one(db)
    .await
}

pub async fn find_valid(
    db: &PgPool,
    token: &str,
    client_id: &str,
) -> Result<Option<RefreshToken>, sqlx::Error> {
    sqlx::query_as::<_, RefreshToken>(
        "SELECT * FROM refresh_tokens
         WHERE token = $1 AND client_id = $2
           AND revoked_at IS NULL AND expires_at > NOW()",
    )
    .bind(token)
    .bind(client_id)
    .fetch_optional(db)
    .await
}

pub async fn revoke(db: &PgPool, token: &str) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE refresh_tokens SET revoked_at = NOW() WHERE token = $1")
        .bind(token)
        .execute(db)
        .await?;
    Ok(())
}

pub async fn revoke_for_user(db: &PgPool, user_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE refresh_tokens SET revoked_at = NOW()
         WHERE user_id = $1 AND revoked_at IS NULL",
    )
    .bind(user_id)
    .execute(db)
    .await?;
    Ok(())
}
