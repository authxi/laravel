<?php

namespace Authxi\Laravel\Socialite;

use Authxi\Laravel\Claims;
use Laravel\Socialite\Two\User;

/**
 * A user signed in through authxi. `id` is the token's `sub` (stable per workspace), `avatar` its `picture`,
 * and `getRaw()` returns every ID token claim.
 */
class AuthxiUser extends User
{
    public ?string $idToken = null;

    public function setIdToken(?string $idToken): static
    {
        $this->idToken = $idToken;

        return $this;
    }

    public function getIdToken(): ?string
    {
        return $this->idToken;
    }

    /** @return array<string, mixed> */
    public function claims(): array
    {
        return $this->user;
    }

    public function claim(string $name, mixed $default = null): mixed
    {
        return $this->user[$name] ?? $default;
    }

    public function emailVerified(): bool
    {
        return ($this->user['email_verified'] ?? false) === true;
    }

    /** Google Workspace domain of the account ("x9trader.com"), or null for a personal Gmail account. */
    public function hostedDomain(): ?string
    {
        return is_string($this->user['hd'] ?? null) ? $this->user['hd'] : null;
    }

    /** How the user signed in: ["google"], or ["google", "mfa", "otp" | "hwk" | "email" | "backup"] after a 2FA check. */
    public function amr(): array
    {
        return is_array($this->user['amr'] ?? null) ? array_values($this->user['amr']) : [];
    }

    /** "mfa" once the authxi session passed a two-step verification check. */
    public function acr(): ?string
    {
        return is_string($this->user['acr'] ?? null) ? $this->user['acr'] : null;
    }

    /** When the last two-step verification check passed, in seconds since epoch. */
    public function mfaTime(): ?int
    {
        return is_int($this->user['mfa_time'] ?? null) ? $this->user['mfa_time'] : null;
    }

    /** Whether a two-step verification check passed in the last `$seconds`. */
    public function verifiedWithin(int $seconds): bool
    {
        return Claims::verifiedWithin($this->user, $seconds);
    }

    public function authTime(): ?int
    {
        return is_int($this->user['auth_time'] ?? null) ? $this->user['auth_time'] : null;
    }

    /** The authxi session id (`sid`). */
    public function sessionId(): ?string
    {
        return is_string($this->user['sid'] ?? null) ? $this->user['sid'] : null;
    }

    /** @return array<string, mixed> */
    public function appMetadata(): array
    {
        return is_array($this->user['app_metadata'] ?? null) ? $this->user['app_metadata'] : [];
    }
}
