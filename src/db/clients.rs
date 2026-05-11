use sqlx::PgPool;

use crate::models::{Client, NewClient};

pub async fn create(
    db: &PgPool,
    c: &NewClient,
    secret_hash: Option<&str>,
) -> Result<Client, sqlx::Error> {
    let scopes = c
        .allowed_scopes
        .clone()
        .unwrap_or_else(|| vec!["openid".into(), "profile".into(), "email".into()]);
    let is_public = c.is_public.unwrap_or(true);
    sqlx::query_as::<_, Client>(
        "INSERT INTO clients (id, secret_hash, name, redirect_uris, allowed_scopes, is_public)
         VALUES ($1, $2, $3, $4, $5, $6)
         RETURNING *",
    )
    .bind(&c.id)
    .bind(secret_hash)
    .bind(&c.name)
    .bind(&c.redirect_uris)
    .bind(&scopes)
    .bind(is_public)
    .fetch_one(db)
    .await
}

pub async fn find_by_id(db: &PgPool, id: &str) -> Result<Option<Client>, sqlx::Error> {
    sqlx::query_as::<_, Client>("SELECT * FROM clients WHERE id = $1")
        .bind(id)
        .fetch_optional(db)
        .await
}

pub async fn list(db: &PgPool) -> Result<Vec<Client>, sqlx::Error> {
    sqlx::query_as::<_, Client>("SELECT * FROM clients ORDER BY created_at")
        .fetch_all(db)
        .await
}
