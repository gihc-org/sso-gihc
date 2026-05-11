use chrono::{DateTime, Utc};
use sqlx::PgPool;
use uuid::Uuid;

use crate::models::Invite;

pub async fn create(
    db: &PgPool,
    token: &str,
    email: Option<&str>,
    role: &str,
    created_by: Uuid,
    expires_at: DateTime<Utc>,
) -> Result<Invite, sqlx::Error> {
    sqlx::query_as::<_, Invite>(
        "INSERT INTO invites (token, email, role, created_by, expires_at)
         VALUES ($1, $2, $3, $4, $5)
         RETURNING *",
    )
    .bind(token)
    .bind(email)
    .bind(role)
    .bind(created_by)
    .bind(expires_at)
    .fetch_one(db)
    .await
}

pub async fn find_valid(db: &PgPool, token: &str) -> Result<Option<Invite>, sqlx::Error> {
    sqlx::query_as::<_, Invite>(
        "SELECT * FROM invites
         WHERE token = $1 AND used_by IS NULL AND expires_at > NOW()",
    )
    .bind(token)
    .fetch_optional(db)
    .await
}

pub async fn mark_used(db: &PgPool, token: &str, user_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE invites SET used_by = $1 WHERE token = $2")
        .bind(user_id)
        .bind(token)
        .execute(db)
        .await?;
    Ok(())
}

pub async fn list_active(db: &PgPool) -> Result<Vec<Invite>, sqlx::Error> {
    sqlx::query_as::<_, Invite>(
        "SELECT * FROM invites WHERE used_by IS NULL AND expires_at > NOW() ORDER BY created_at DESC",
    )
    .fetch_all(db)
    .await
}
