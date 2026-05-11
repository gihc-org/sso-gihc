use axum::{
    extract::State,
    http::StatusCode,
    response::IntoResponse,
    routing::get,
    Json, Router,
};
use axum_extra::extract::CookieJar;
use serde::{Deserialize, Serialize};

use crate::{
    crypto::random_token,
    db,
    error::AppError,
    models::{Client, Invite, NewClient, User},
    routes::authenticate_admin,
    AppState,
};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/admin/users", get(list_users))
        .route("/admin/invites", get(list_invites).post(create_invite))
        .route("/admin/clients", get(list_clients).post(create_client))
}

// ─── Brugere ─────────────────────────────────────────────────────────────────

pub async fn list_users(
    State(state): State<AppState>,
    jar: CookieJar,
) -> Result<Json<Vec<User>>, AppError> {
    authenticate_admin(&state.db, &jar).await?;
    let users = db::users::list(&state.db).await?;
    Ok(Json(users))
}

// ─── Invites ─────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct CreateInviteBody {
    email: Option<String>,
    role: Option<String>,
}

#[derive(Serialize)]
pub struct InviteCreated {
    invite_url: String,
    invite: Invite,
}

pub async fn create_invite(
    State(state): State<AppState>,
    jar: CookieJar,
    Json(body): Json<CreateInviteBody>,
) -> Result<Json<InviteCreated>, AppError> {
    let admin = authenticate_admin(&state.db, &jar).await?;

    let token = random_token();
    let role = body.role.as_deref().unwrap_or("member");
    let expires_at =
        chrono::Utc::now() + chrono::Duration::seconds(state.config.invite_ttl_secs);

    let invite = db::invites::create(
        &state.db,
        &token,
        body.email.as_deref(),
        role,
        admin.id,
        expires_at,
    )
    .await?;

    let invite_url = format!(
        "{}/register?token={}",
        state.config.base_url,
        urlencoding::encode(&token)
    );

    Ok(Json(InviteCreated { invite_url, invite }))
}

pub async fn list_invites(
    State(state): State<AppState>,
    jar: CookieJar,
) -> Result<Json<Vec<Invite>>, AppError> {
    authenticate_admin(&state.db, &jar).await?;
    let invites = db::invites::list_active(&state.db).await?;
    Ok(Json(invites))
}

// ─── OIDC-klienter ───────────────────────────────────────────────────────────

pub async fn list_clients(
    State(state): State<AppState>,
    jar: CookieJar,
) -> Result<Json<Vec<Client>>, AppError> {
    authenticate_admin(&state.db, &jar).await?;
    let clients = db::clients::list(&state.db).await?;
    Ok(Json(clients))
}

#[derive(Serialize)]
pub struct ClientCreated {
    client: Client,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_secret: Option<String>,
}

pub async fn create_client(
    State(state): State<AppState>,
    jar: CookieJar,
    Json(body): Json<NewClient>,
) -> Result<impl IntoResponse, AppError> {
    authenticate_admin(&state.db, &jar).await?;

    let is_public = body.is_public.unwrap_or(true);
    let (secret_hash, client_secret) = if !is_public {
        let secret = random_token();
        use argon2::{
            password_hash::{PasswordHasher, SaltString},
            Argon2,
        };
        use rand_core::OsRng;
        let salt = SaltString::generate(&mut OsRng);
        let hash = Argon2::default()
            .hash_password(secret.as_bytes(), &salt)
            .map_err(|e| AppError::Internal(anyhow::anyhow!(e.to_string())))?
            .to_string();
        (Some(hash), Some(secret))
    } else {
        (None, None)
    };

    let client = db::clients::create(&state.db, &body, secret_hash.as_deref()).await?;

    Ok((
        StatusCode::CREATED,
        Json(ClientCreated { client, client_secret }),
    ))
}
