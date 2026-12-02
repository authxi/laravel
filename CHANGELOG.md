# Changelog

## 0.1.0 (unreleased)

- `authxi` Socialite driver: OpenID Connect code flow with PKCE S256, `state` and `nonce`, cached discovery, RS256 ID
  token verification against the JWKS (refreshed on an unknown `kid`), and the RFC 9207 `iss` check on the callback.
- `AuthxiUser` with `hostedDomain()`, `amr()`, `acr()`, `mfaTime()`, `verifiedWithin()` and the ID token.
- Optional `/auth/login`, `/auth/callback` and `/auth/logout` routes with a configurable user resolver.
- `Authxi` facade: `login()`, `stepUp()`, `verifiedWithin()`, `claims()`, `logoutUrl()`, `verifyIdToken()`,
  `resolveUsersUsing()`.
- `authxi.verified:{seconds}` middleware for step-up two-step verification.
- `AuthxiException` with authxi's error code and description.
- Publishable migration adding `users.authxi_id`.
- Laravel 11, 12 and 13 on PHP 8.2 or newer.
