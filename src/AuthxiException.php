<?php

namespace Authxi\Laravel;

use RuntimeException;

/**
 * A failed sign-in. `error` is an OAuth error code from authxi (`access_denied`, `login_required`, ...)
 * or one of the package's checks: `state_mismatch`, `issuer_mismatch`, `invalid_token`, `discovery_failed`,
 * `token_exchange_failed`, `invalid_return_to`, `not_a_callback`, `step_up_failed`, `user_conflict`, `invalid_config`.
 */
class AuthxiException extends RuntimeException
{
    public function __construct(
        public readonly string $error,
        ?string $message = null,
        public readonly ?string $description = null,
        ?\Throwable $previous = null,
    ) {
        parent::__construct($message ?? $description ?? $error, 0, $previous);
    }

    /** authxi's `error_description` when it sent one, else a short message that is safe to show to the user. */
    public function userMessage(): string
    {
        if ($this->description !== null && $this->description !== '') {
            return $this->description;
        }

        return match ($this->error) {
            'access_denied' => 'Sign-in was refused.',
            'login_required' => 'Sign in to continue.',
            'state_mismatch', 'not_a_callback' => 'This sign-in expired or was started in another browser. Sign in again.',
            'step_up_failed' => 'The two-step verification check did not complete. Try again.',
            default => 'Sign-in failed. Try again.',
        };
    }
}
