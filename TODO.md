# TODO — sso-gihc

## v1 — OIDC Authorization Server

- [x] Projektstruktur (lib/bin, migrations, Dockerfile)
- [ ] Migrations: users, clients, sessions, auth_codes, invites, refresh_tokens
- [ ] Config fra env
- [ ] Crypto: RS256 JWT, PKCE S256, JWKS-eksport
- [ ] DB-lag: users, sessions, clients, auth_codes, invites, refresh_tokens
- [ ] Ruter:
  - [ ] `GET/POST /admin/setup` — bootstrap første admin
  - [ ] `GET/POST /login` — HTML-login
  - [ ] `POST /logout` — slet session
  - [ ] `GET/POST /register` — invite-baseret registrering
  - [ ] `GET /auth/me` + `DELETE /auth/me` — GDPR
  - [ ] `GET /validate` — Caddy forward_auth
  - [ ] `GET /oauth2/authorize` — OIDC authorize endpoint
  - [ ] `POST /oauth2/token` — token-udveksling (auth code + PKCE)
  - [ ] `POST /oauth2/revoke` — token-tilbagekaldelse
  - [ ] `GET /.well-known/openid-configuration` — discovery
  - [ ] `GET /.well-known/jwks.json` — public keys
  - [ ] `GET|POST /userinfo` — UserInfo endpoint
  - [ ] `GET /admin/users` — list brugere
  - [ ] `POST /admin/invites` — opret invite-link
  - [ ] `POST /admin/clients` + `GET /admin/clients` — OIDC-klient management
- [ ] Sikkerhedsheaders (OWASP ADR-0013)
- [ ] Rate limiting på `/login` og `/oauth2/token`
- [ ] Ansible deploy-playbook
- [ ] Caddy-template (`sso.caddy.j2`)
- [ ] Smoke test

## Fremtidige versioner

- [ ] Consent-side til tredjepartsklienter
- [ ] E-mail-verifikation (Resend)
- [ ] Password-reset via e-mail
- [ ] Client Credentials grant (server-til-server)
- [ ] Token introspection endpoint
- [ ] Audit log
