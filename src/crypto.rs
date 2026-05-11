use anyhow::Result;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::config::Config;

// --- Token-strukturer ---

#[derive(Debug, Serialize, Deserialize)]
pub struct AccessTokenClaims {
    pub sub: String,
    pub iss: String,
    pub aud: Vec<String>,
    pub exp: i64,
    pub iat: i64,
    pub scope: String,
    pub email: String,
    pub role: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct IdTokenClaims {
    pub sub: String,
    pub iss: String,
    pub aud: Vec<String>,
    pub exp: i64,
    pub iat: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_verified: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

// --- JWT-udstedelse ---

pub fn issue_access_token(
    user_id: Uuid,
    email: &str,
    role: &str,
    client_id: &str,
    scope: &str,
    config: &Config,
) -> Result<String> {
    let now = chrono::Utc::now().timestamp();
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(config.jwt_kid.clone());
    let claims = AccessTokenClaims {
        sub: user_id.to_string(),
        iss: config.base_url.clone(),
        aud: vec![client_id.to_string()],
        exp: now + config.access_token_ttl_secs,
        iat: now,
        scope: scope.to_string(),
        email: email.to_string(),
        role: role.to_string(),
    };
    let key = EncodingKey::from_rsa_pem(config.jwt_private_key.as_bytes())?;
    Ok(jsonwebtoken::encode(&header, &claims, &key)?)
}

pub fn issue_id_token(
    user_id: Uuid,
    email: &str,
    display_name: Option<&str>,
    email_verified: bool,
    client_id: &str,
    scope: &str,
    nonce: Option<&str>,
    config: &Config,
) -> Result<String> {
    let now = chrono::Utc::now().timestamp();
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(config.jwt_kid.clone());
    let scopes: Vec<&str> = scope.split_whitespace().collect();
    let claims = IdTokenClaims {
        sub: user_id.to_string(),
        iss: config.base_url.clone(),
        aud: vec![client_id.to_string()],
        exp: now + config.access_token_ttl_secs,
        iat: now,
        nonce: nonce.map(String::from),
        email: scopes.contains(&"email").then(|| email.to_string()),
        email_verified: scopes.contains(&"email").then_some(email_verified),
        name: scopes
            .contains(&"profile")
            .then(|| display_name.map(String::from))
            .flatten(),
    };
    let key = EncodingKey::from_rsa_pem(config.jwt_private_key.as_bytes())?;
    Ok(jsonwebtoken::encode(&header, &claims, &key)?)
}

pub fn verify_access_token(token: &str, config: &Config) -> Result<AccessTokenClaims> {
    let key = DecodingKey::from_rsa_pem(config.jwt_public_key.as_bytes())?;
    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_issuer(&[&config.base_url]);
    validation.validate_aud = false;
    let data = jsonwebtoken::decode::<AccessTokenClaims>(token, &key, &validation)?;
    Ok(data.claims)
}

// --- JWKS til /.well-known/jwks.json ---

pub fn build_jwks(public_key_pem: &str, kid: &str) -> Result<serde_json::Value> {
    use rsa::{pkcs8::DecodePublicKey, traits::PublicKeyParts, RsaPublicKey};
    let key = RsaPublicKey::from_public_key_pem(public_key_pem)?;
    let n = URL_SAFE_NO_PAD.encode(key.n().to_bytes_be());
    let e = URL_SAFE_NO_PAD.encode(key.e().to_bytes_be());
    Ok(serde_json::json!({
        "keys": [{ "kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid, "n": n, "e": e }]
    }))
}

// --- Hjælpefunktioner ---

pub fn random_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// PKCE S256: SHA256(code_verifier) == base64url(code_challenge)
pub fn verify_pkce_s256(code_verifier: &str, code_challenge: &str) -> bool {
    let hash = Sha256::digest(code_verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(hash) == code_challenge
}

pub fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}

/// Kun relative URL'er er sikre redirects (forhindrer open redirect)
pub fn safe_redirect_url(redirect: &str, base_url: &str) -> String {
    if redirect.starts_with('/') && !redirect.starts_with("//") {
        redirect.to_string()
    } else if redirect.starts_with(base_url) {
        redirect.to_string()
    } else {
        "/".to_string()
    }
}
