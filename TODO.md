# TODO — sso-gihc

## v1 — OIDC Authorization Server

- [x] Projektstruktur (lib/bin, migrations, Dockerfile)
- [x] Migrations: users, clients, sessions, auth_codes, invites, refresh_tokens
- [x] Config fra env
- [x] Crypto: RS256 JWT, PKCE S256, JWKS-eksport
- [x] DB-lag: users, sessions, clients, auth_codes, invites, refresh_tokens
- [x] Ruter:
  - [x] `GET/POST /admin/setup` — bootstrap første admin
  - [x] `GET/POST /login` — HTML-login
  - [x] `POST /logout` — slet session
  - [x] `GET/POST /register` — invite-baseret registrering
  - [x] `GET /auth/me` + `DELETE /auth/me` — GDPR
  - [x] `GET /validate` — Caddy forward_auth
  - [x] `GET /oauth2/authorize` — OIDC authorize endpoint
  - [x] `POST /oauth2/token` — token-udveksling (auth code + PKCE)
  - [x] `POST /oauth2/revoke` — token-tilbagekaldelse
  - [x] `GET /.well-known/openid-configuration` — discovery
  - [x] `GET /.well-known/jwks.json` — public keys
  - [x] `GET|POST /userinfo` — UserInfo endpoint
  - [x] `GET /admin/users` — list brugere
  - [x] `POST /admin/invites` — opret invite-link
  - [x] `POST /admin/clients` + `GET /admin/clients` — OIDC-klient management
- [x] Sikkerhedsheaders (OWASP ADR-0013)
- [x] Ansible deploy-playbook
- [x] Caddy-template (`sso.caddy.j2`)
- [x] Smoke test
- [ ] Rate limiting på `/login` og `/oauth2/token`

## Registrerede OIDC-klienter (2026-05-11)

| id | Navn | redirect_uri | is_public |
|----|------|-------------|-----------|
| `notes` | Notes | `https://notes.apps.gihc.online/auth/callback` | ja |
| `chat` | Chat | `https://chat.apps.gihc.online/auth/callback` | ja |

## Fremtidige versioner

- [ ] Consent-side til tredjepartsklienter
- [ ] E-mail-verifikation (Resend)
- [ ] Password-reset via e-mail
- [ ] Client Credentials grant (server-til-server)
- [ ] Token introspection endpoint
- [ ] Audit log
