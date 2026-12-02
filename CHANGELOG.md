# Changelog

## 0.2.0 (2026-12-03)

- No longer depends on `laravel/socialite`. The sign-in flow, the provider and the user are the package's own, with
  the same checks as before: single-use `state`, PKCE S256, `nonce`, the RFC 9207 `iss` parameter and the RS256 ID
  token (`iss`, `aud`, `exp`, `iat`, `nonce`).
- Breaking: `Authxi\Laravel\Socialite\AuthxiUser` is now `Authxi\Laravel\AuthxiUser`, and
  `Authxi\Laravel\Socialite\AuthxiProvider` is now `Authxi\Laravel\AuthxiProvider`.
- Breaking: the `authxi` Socialite driver is gone. Use `Authxi::provider()` instead of `Socialite::driver('authxi')`.
- Breaking: `AuthxiUser` no longer implements Socialite's `User` contract or `ArrayAccess`. Use `claim($name)` or
  `getRaw()`.
- `AuthxiProvider` keeps `redirect()`, `user()`, `stepUp()`, `prompt()`, `loginHint()`, `with()`, `scopes()`,
  `setScopes()`, `getScopes()`, `redirectUrl()`, `userFromToken()` and `getAccessTokenResponse()`.
- Requires `illuminate/database` and `illuminate/hashing`, which the default user resolver uses.

### Upgrading from 0.1

1. `composer require authxi/laravel:^0.2`
2. Rename `Authxi\Laravel\Socialite\AuthxiUser` to `Authxi\Laravel\AuthxiUser` and
   `Authxi\Laravel\Socialite\AuthxiProvider` to `Authxi\Laravel\AuthxiProvider`, in your code and tests.
3. Replace `Socialite::driver('authxi')` with `Authxi::provider()` (`use Authxi\Laravel\Facades\Authxi;`).
4. If your composer.json requires `laravel/socialite` only for authxi, `composer remove laravel/socialite`.

Routes, the `Authxi` facade, the `authxi.verified` middleware, config keys and session keys are unchanged.

## 0.1.0 (2026-12-02)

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
