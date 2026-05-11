use anyhow::{Context, Result};
use std::env;

#[derive(Clone)]
pub struct Config {
    pub database_url: String,
    pub jwt_private_key: String,
    pub jwt_public_key: String,
    pub jwt_kid: String,
    pub base_url: String,
    pub cookie_domain: String,
    pub cookie_secure: bool,
    pub session_ttl_secs: i64,
    pub access_token_ttl_secs: i64,
    pub refresh_token_ttl_secs: i64,
    pub auth_code_ttl_secs: i64,
    pub invite_ttl_secs: i64,
}

impl Config {
    pub fn from_env() -> Result<Self> {
        Ok(Config {
            database_url: env::var("DATABASE_URL").context("DATABASE_URL")?,
            // Støtter både direkte PEM-indhold og filsti (_FILE-pattern)
            jwt_private_key: read_pem("JWT_PRIVATE_KEY")?,
            jwt_public_key: read_pem("JWT_PUBLIC_KEY")?,
            jwt_kid: env::var("JWT_KID").unwrap_or_else(|_| "key-1".into()),
            base_url: env::var("BASE_URL").context("BASE_URL")?,
            // Tom streng = ingen domain-attribut (lokal dev, ADR-0012)
            cookie_domain: env::var("COOKIE_DOMAIN").unwrap_or_default(),
            cookie_secure: env::var("COOKIE_SECURE")
                .map(|v| v != "false" && !v.is_empty())
                .unwrap_or(true),
            session_ttl_secs: parse_env("SESSION_TTL_SECS", 86400 * 30),
            access_token_ttl_secs: parse_env("ACCESS_TOKEN_TTL_SECS", 900),
            refresh_token_ttl_secs: parse_env("REFRESH_TOKEN_TTL_SECS", 86400 * 90),
            auth_code_ttl_secs: parse_env("AUTH_CODE_TTL_SECS", 600),
            invite_ttl_secs: parse_env("INVITE_TTL_SECS", 86400 * 7),
        })
    }
}

/// Læser PEM-indhold fra `KEY` (direkte) eller `KEY_FILE` (filsti).
fn read_pem(key: &str) -> Result<String> {
    if let Ok(val) = env::var(key) {
        return Ok(val);
    }
    let file_key = format!("{key}_FILE");
    let path = env::var(&file_key)
        .with_context(|| format!("{key} eller {file_key} er påkrævet"))?;
    std::fs::read_to_string(&path)
        .with_context(|| format!("Kunne ikke læse {file_key}={path}"))
}

fn parse_env(key: &str, default: i64) -> i64 {
    env::var(key)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}
