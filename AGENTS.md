@../adrs/README.md
@../guidelines/README.md

# AGENTS.md

This file provides guidance to AI coding agents working in this repository.

## Generelle guidelines

@.guidelines/security.md
@.guidelines/rust-axum.md
@.guidelines/testing-and-docs.md
@.guidelines/process.md

## Project Overview

OIDC Authorization Server til gihc.online og fremtidige domæner. Håndterer
login, brugeroprettelse (invite-only), session-management og udsteder RS256
JWT-tokens via standard Authorization Code + PKCE flow.

Fase 1: `GET /validate` bruges af Caddy `forward_auth` til at beskytte
eksisterende apps uden kodeændringer i dem.  
Fase 2 (fremtidig): Apps implementerer native OIDC-klient for cross-domain SSO.

## Arkitektur

```
Browser
  │
  ▼
Caddy (platform_net) ──── forward_auth sso:3000/validate ────► SSO-service
  │                                                               │
  ├── notes.apps.gihc.online → reverse_proxy notes:PORT          ├── PostgreSQL
  ├── chat.apps.gihc.online  → reverse_proxy chat:PORT           └── RS256 nøglepar
  └── sso.gihc.online        → reverse_proxy sso:3000

OIDC-flow (cross-domain, fase 2):
  App ──/oauth2/authorize──► SSO login ──code──► App ──/oauth2/token──► access_token
```

## Projektstruktur

```
src/
  main.rs              Tyndt entrypoint (ADR-0004)
  lib.rs               AppState, app() med security headers
  config.rs            Config fra env — understøtter KEY og KEY_FILE
  error.rs             AppError → JSON-fejlsvar
  crypto.rs            RS256 JWT, PKCE S256, JWKS-eksport, tilfældige tokens
  models.rs            Alle DB-modeller (sqlx::FromRow)
  db/
    users.rs           CRUD for brugere
    sessions.rs        CRUD for browser-sessioner (opaque token)
    clients.rs         CRUD for OIDC-klienter
    auth_codes.rs      Opret + consume (single-use) authorization codes
    invites.rs         Opret + brug invite-links
    refresh_tokens.rs  Opret + revoke refresh tokens
  routes/
    mod.rs             authenticate() + authenticate_admin() (ADR-0005)
    auth.rs            /login /logout /register /auth/me /admin/setup
    validate.rs        /validate — Caddy forward_auth
    oauth2.rs          /oauth2/authorize /oauth2/token /oauth2/revoke
    oidc.rs            /.well-known/* /userinfo
    admin.rs           /admin/users /admin/invites /admin/clients
migrations/            SQL-migrationer (køres automatisk ved opstart)
ansible/
  deploy.yml           Ansible-playbook til VPS-deploy
  group_vars/all/
    vars.yml           Ikke-hemmelige variable
    vault.yml          Krypterede hemmeligheder (ansible-vault)
  templates/
    env.j2             .env til Docker Compose
    sso.caddy.j2       Caddy-blok til platform conf.d
```

## API-oversigt

### Browser-flows (HTML)

| Metode | Sti | Beskrivelse |
|--------|-----|-------------|
| GET | `/admin/setup` | Bootstrap første admin (kun hvis ingen brugere) |
| POST | `/admin/setup` | Opret første admin |
| GET | `/login` | Login-formular (`?redirect=`, `?error=`) |
| POST | `/login` | Valider kreds, sæt session-cookie, redirect |
| POST | `/logout` | Slet session, clear cookie |
| GET | `/register` | Registreringsformular (`?token=<invite>`) |
| POST | `/register` | Opret bruger via invite-token |

### Bruger-API (JSON, kræver session-cookie)

| Metode | Sti | Beskrivelse |
|--------|-----|-------------|
| GET | `/auth/me` | Returnerer brugeroplysninger |
| DELETE | `/auth/me` | Slet bruger + alle data (GDPR) |

### Caddy forward_auth

| Metode | Sti | Beskrivelse |
|--------|-----|-------------|
| GET | `/validate` | 200 + `X-User-Id/Email/Role` ved gyldig session, 302 til login ellers |

### OIDC-protokol

| Metode | Sti | Beskrivelse |
|--------|-----|-------------|
| GET | `/.well-known/openid-configuration` | Discovery-dokument |
| GET | `/.well-known/jwks.json` | RSA public key (JWKS) |
| GET | `/oauth2/authorize` | Authorization Code + PKCE flow |
| POST | `/oauth2/token` | Token-udveksling (auth_code / refresh_token) |
| POST | `/oauth2/revoke` | Tilbagekald refresh token |
| GET/POST | `/userinfo` | Brugeroplysninger via Bearer-token |

### Admin (JSON, kræver admin-rolle)

| Metode | Sti | Beskrivelse |
|--------|-----|-------------|
| GET | `/admin/users` | List alle brugere |
| POST | `/admin/invites` | Opret invite-link (returnerer URL) |
| GET | `/admin/invites` | List aktive (ubrugte) invites |
| POST | `/admin/clients` | Registrér OIDC-klient |
| GET | `/admin/clients` | List OIDC-klienter |

## Auth-mønstre

### Session (browser)

`authenticate(&db, &jar).await?` — henter session-token fra `session`-cookie,
slår op i DB, returnerer `User`. Kalder fra routes, ikke som extractor (ADR-0005).

`authenticate_admin(&db, &jar).await?` — som authenticate, men fejler med 403
hvis `user.role != "admin"`.

### OIDC-token (API)

`crypto::verify_access_token(token, &config)` — validerer RS256 JWT, tjekker
`iss` og `exp`. Returnerer `AccessTokenClaims`. Bruges i `/userinfo`.

## OIDC-flow (Authorization Code + PKCE)

```
1. App → GET /oauth2/authorize?client_id=...&redirect_uri=...
         &code_challenge=<SHA256(verifier)>&code_challenge_method=S256
         &scope=openid+email+profile&state=<random>&nonce=<random>

2. Ingen session → redirect til /login?redirect=<encoded_authorize_url>
   Session OK    → opret authorization_code (10 min TTL, single-use)
               → redirect til redirect_uri?code=<code>&state=<state>

3. App → POST /oauth2/token
         grant_type=authorization_code&code=...&code_verifier=...
         &client_id=...&redirect_uri=...

4. SSO verificerer PKCE: SHA256(code_verifier) == code_challenge
   → returnerer { access_token, id_token, refresh_token, expires_in }
```

PKCE er obligatorisk for public clients (`is_public = true`). Kun `S256` understøttes.

## Tokens

| Token | Format | TTL | Signering |
|-------|--------|-----|-----------|
| Session | Opaque (32 random bytes, base64url) | 30 dage | — (DB-opslag) |
| Access token | JWT RS256 | 15 min | RSA 2048-bit privat nøgle |
| ID token | JWT RS256 | 15 min | RSA 2048-bit privat nøgle |
| Refresh token | Opaque | 90 dage | — (DB-opslag) |
| Authorization code | Opaque | 10 min, single-use | — |

## Miljøvariable

| Variabel | Standard | Formål |
|----------|----------|--------|
| `DATABASE_URL` | påkrævet | PostgreSQL connection string |
| `JWT_PRIVATE_KEY` | — | RSA privat nøgle (PEM) |
| `JWT_PRIVATE_KEY_FILE` | — | Alternativt: filsti til privat nøgle |
| `JWT_PUBLIC_KEY` | — | RSA offentlig nøgle (PEM) |
| `JWT_PUBLIC_KEY_FILE` | — | Alternativt: filsti til offentlig nøgle |
| `JWT_KID` | `key-1` | Key ID i JWKS |
| `BASE_URL` | påkrævet | `https://sso.gihc.online` i produktion |
| `COOKIE_DOMAIN` | `` | `.gihc.online` i prod, tom = same-origin (ADR-0012) |
| `COOKIE_SECURE` | `true` | `false` i lokal dev |
| `SESSION_TTL_SECS` | `2592000` | 30 dage |
| `ACCESS_TOKEN_TTL_SECS` | `900` | 15 min |
| `REFRESH_TOKEN_TTL_SECS` | `7776000` | 90 dage |
| `INVITE_TTL_SECS` | `604800` | 7 dage |

`JWT_PRIVATE_KEY` og `JWT_PRIVATE_KEY_FILE` er gensidigt eksklusive —
`config.rs` prøver `KEY` først, derefter `KEY_FILE`.

## Kommandoer

### Lokal udvikling

```bash
# Generer RSA-nøglepar (én gang)
openssl genrsa -out private.pem 2048
openssl rsa -in private.pem -pubout -out public.pem

# Kopiér og udfyld env
cp .env.example .env
# Sæt JWT_PRIVATE_KEY / JWT_PUBLIC_KEY til PEM-indholdet

# Start
docker compose up --build

# Bootstrap første admin
open http://localhost:3000/admin/setup
```

```bash
# Tjek kompilering
cargo check

# Kør tests
cargo test

# Byg release
cargo build --release
```

### Deploy til VPS

```bash
# Første gang: udfyld vault.yml med nøgler og kryptér
ansible-vault encrypt ansible/group_vars/all/vault.yml

# Deploy
ansible-playbook ansible/deploy.yml -i inventory.yml --ask-vault-pass
```

Smoke-testen verificerer at `/.well-known/openid-configuration` svarer med
korrekt `issuer` og `authorization_endpoint`.

### Registrér OIDC-klient (efter login som admin)

```bash
curl -b 'session=<token>' \
  -X POST https://sso.gihc.online/admin/clients \
  -H 'Content-Type: application/json' \
  -d '{
    "id": "notes-app",
    "name": "Notes",
    "redirect_uris": ["https://notes.apps.gihc.online/auth/callback"],
    "is_public": true
  }'
```

### Opret invite-link

```bash
curl -b 'session=<token>' \
  -X POST https://sso.gihc.online/admin/invites \
  -H 'Content-Type: application/json' \
  -d '{"email": "nyt-medlem@example.com", "role": "member"}'
```

## Caddy forward_auth (fase 1)

Tilføj til en apps `.caddy`-blok i platform `conf.d/`:

```caddy
notes.apps.gihc.online {
    # API-nøgle-adgang bypasser SSO (ADR-0022)
    @api_key header Authorization "Bearer *"
    handle @api_key {
        reverse_proxy notes:PORT
    }

    forward_auth sso:3000 {
        uri /validate
        copy_headers X-User-Id X-User-Email X-User-Role
    }
    reverse_proxy notes:PORT
}
```

`/validate` returnerer 302 til `https://sso.gihc.online/login?redirect=<original-url>`
ved ugyldig session. Caddy videresender dette redirect direkte til browseren.

## Key decisions

| ADR | Beslutning |
|-----|------------|
| [0001](../adrs/0001-axum-over-actix.md) | Axum over Actix-web |
| [0002](../adrs/0002-sqlx-runtime-api.md) | SQLx runtime API — ingen `query!`-makro |
| [0003](../adrs/0003-rustls-over-native-tls.md) | rustls over native-tls |
| [0004](../adrs/0004-lib-bin-split.md) | lib + bin split |
| [0005](../adrs/0005-authenticate-plain-async-fn.md) | `authenticate` som plain async fn |
| [0009](../adrs/0009-caddy-reverse-proxy.md) | Caddy som reverse proxy |
| [0010](../adrs/0010-ansible-templates-caddyfile.md) | Ansible-templates til Caddyfile |
| [0011](../adrs/0011-argon2id-passwords.md) | Argon2id til password-hashing |
| [0012](../adrs/0012-feature-flags-via-empty-env.md) | Tom env-variabel som feature flag |
| [0013](../adrs/0013-owasp-by-default.md) | OWASP-sikkerhed som del af definition of done |
| [0014](../adrs/0014-gdpr-and-cis-docker.md) | GDPR og CIS Docker Benchmark |
| [0015](../adrs/0015-gdpr-deletion-strategy-and-smoke-test.md) | GDPR-sletningstrategi og smoke test |
| [0017](../adrs/0017-ansible-infra-deploy-split.md) | Ansible infra/app-deploy-split |
| [0019](../adrs/0019-shared-caddy-platform-layer.md) | Delt Caddy via platform-lag |
| [0023](../adrs/0023-rs256-oidc-server.md) | RS256 over HS256 til OIDC Authorization Server |

## Projekt-specifikke detaljer

- **PKCE er obligatorisk for public clients:** `is_public = true` kræver
  `code_challenge` i `/oauth2/authorize`. Kun `S256` accepteres — `plain` er
  ikke implementeret.

- **Authorization codes er single-use:** `db::auth_codes::consume` bruger
  `UPDATE ... WHERE used_at IS NULL ... RETURNING *` — atomisk, race-condition-fri.

- **`/validate` redirect-logik:** Caddy sender `X-Forwarded-Host`,
  `X-Forwarded-Proto` og `X-Forwarded-Uri` til forward_auth-endpointet.
  `validate.rs` rekonstruerer original URL fra disse headers og inkluderer den
  som `?redirect=`-parameter i login-redirectet.

- **PEM-nøgler som filer i produktion:** `docker-compose.prod.yml` monterer
  `jwt_private.pem` og `jwt_public.pem` som read-only bind mounts og sætter
  `JWT_PRIVATE_KEY_FILE` / `JWT_PUBLIC_KEY_FILE`. Nøgler sendes aldrig som
  env-variabel-strenge i produktion — reducerer risiko for lækage i logs.

- **Bootstrap:** `/admin/setup` er kun tilgængeligt når `COUNT(*) FROM users = 0`.
  Herefter er eneste måde at oprette brugere på via admin-invite-flow.

- **Refresh token rotation:** Ved brug af et refresh token (`grant_type=refresh_token`)
  revokes det eksisterende token atomisk og udstedes et nyt. Kompromitteret
  refresh token kan dermed kun bruges én gang.
