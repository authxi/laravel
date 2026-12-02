<?php

namespace Authxi\Laravel;

/**
 * A user signed in through authxi. `id` is the token's `sub` (stable per workspace), `avatar` its `picture`,
 * and `getRaw()` returns every ID token claim.
 */
class AuthxiUser
{
    /** The `sub` claim. */
    public ?string $id = null;

    public ?string $nickname = null;

    public ?string $name = null;

    public ?string $email = null;

    /** The `picture` claim. */
    public ?string $avatar = null;

    /**
     * Every claim of the ID token (or of /userinfo, for `userFromToken()`).
     *
     * @var array<string, mixed>
     */
    public array $user = [];

    public ?string $token = null;

    public ?string $refreshToken = null;

    public ?int $expiresIn = null;

    /** @var list<string> */
    public array $approvedScopes = [];

    public ?string $idToken = null;

    public function getId(): ?string
    {
        return $this->id;
    }

    public function getNickname(): ?string
    {
        return $this->nickname;
    }

    public function getName(): ?string
    {
        return $this->name;
    }

    public function getEmail(): ?string
    {
        return $this->email;
    }

    public function getAvatar(): ?string
    {
        return $this->avatar;
    }

    /** @return array<string, mixed> */
    public function getRaw(): array
    {
        return $this->user;
    }

    /** @param array<string, mixed> $user */
    public function setRaw(array $user): static
    {
        $this->user = $user;

        return $this;
    }

    /**
     * Sets `id`, `nickname`, `name`, `email` and `avatar` from `$attributes`. Other keys are ignored.
     *
     * @param  array<string, mixed>  $attributes
     */
    public function map(array $attributes): static
    {
        foreach (['id', 'nickname', 'name', 'email', 'avatar'] as $key) {
            if (array_key_exists($key, $attributes)) {
                $value = $attributes[$key];
                $this->{$key} = is_string($value) || is_int($value) ? (string) $value : null;
            }
        }

        return $this;
    }

    public function setToken(?string $token): static
    {
        $this->token = $token;

        return $this;
    }

    public function setRefreshToken(?string $refreshToken): static
    {
        $this->refreshToken = $refreshToken;

        return $this;
    }

    public function setExpiresIn(mixed $expiresIn): static
    {
        $this->expiresIn = is_numeric($expiresIn) ? (int) $expiresIn : null;

        return $this;
    }

    /** @param list<string> $approvedScopes */
    public function setApprovedScopes(array $approvedScopes): static
    {
        $this->approvedScopes = array_values($approvedScopes);

        return $this;
    }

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

    /** How the user signed in: ["google"] or ["email", "otp"], then "mfa" and "otp" | "hwk" | "email" | "backup" after a 2FA check. */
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
