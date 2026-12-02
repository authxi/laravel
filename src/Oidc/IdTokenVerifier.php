<?php

namespace Authxi\Laravel\Oidc;

use Authxi\Laravel\AuthxiException;
use Firebase\JWT\BeforeValidException;
use Firebase\JWT\ExpiredException;
use Firebase\JWT\JWK;
use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use Firebase\JWT\SignatureInvalidException;
use stdClass;
use Throwable;

/** Verifies authxi ID tokens: RS256 against the issuer's JWKS, then iss, aud, exp, iat and nonce. */
class IdTokenVerifier
{
    public function __construct(
        private readonly Discovery $discovery,
        private readonly string $clientId,
        private readonly int $leeway = 60,
    ) {}

    /**
     * Returns the token's claims or throws an `AuthxiException` with code `invalid_token`.
     *
     * @param  string|null  $nonce  the nonce sent to /authorize; checked when given
     * @param  int|null  $maxAge  maximum age of the sign-in (`auth_time`) in seconds
     * @return array<string, mixed>
     */
    public function verify(string $token, ?string $nonce = null, ?int $maxAge = null): array
    {
        $parts = explode('.', $token);
        if (count($parts) !== 3) {
            throw self::invalid('The ID token is not a JWT.');
        }
        try {
            $header = JWT::jsonDecode(JWT::urlsafeB64Decode($parts[0]));
        } catch (Throwable) {
            $header = null;
        }
        if (! $header instanceof stdClass) {
            throw self::invalid('The ID token header is not valid JSON.');
        }

        $alg = $header->alg ?? null;
        // Only RS256: no "none", and no HS256, where anyone holding the client secret could forge tokens.
        if ($alg !== 'RS256') {
            throw self::invalid('Unsupported signing algorithm: '.(is_string($alg) ? $alg : 'none').'.');
        }
        $kid = isset($header->kid) && is_string($header->kid) ? $header->kid : null;

        $jwks = $this->discovery->jwks();
        $key = $this->pickKey($jwks['keys'], $kid);
        if ($key === null && ! $jwks['fresh'] && $this->discovery->canRefreshJwks($jwks)) {
            // Unknown kid: the keys may have rotated since they were cached.
            $key = $this->pickKey($this->discovery->jwks(refresh: true)['keys'], $kid);
        }
        if ($key === null) {
            throw self::invalid('No signing key matches this token.');
        }

        $previousLeeway = JWT::$leeway;
        JWT::$leeway = $this->leeway;
        try {
            $payload = JWT::decode($token, $key);
        } catch (ExpiredException $e) {
            throw self::invalid('The ID token has expired.', $e);
        } catch (BeforeValidException $e) {
            throw self::invalid('The ID token was issued in the future.', $e);
        } catch (SignatureInvalidException $e) {
            throw self::invalid('The ID token signature is not valid.', $e);
        } catch (Throwable $e) {
            throw self::invalid("The ID token could not be verified: {$e->getMessage()}", $e);
        } finally {
            JWT::$leeway = $previousLeeway;
        }

        $claims = json_decode((string) json_encode($payload), true);
        if (! is_array($claims)) {
            throw self::invalid('The ID token claims are not an object.');
        }
        $this->checkClaims($claims, $nonce, $maxAge);

        return $claims;
    }

    /** @param array<string, mixed> $claims */
    private function checkClaims(array $claims, ?string $nonce, ?int $maxAge): void
    {
        $now = time();
        $issuer = $claims['iss'] ?? null;
        if (! is_string($issuer) || Discovery::normalizeIssuer($issuer) !== $this->discovery->issuer) {
            throw self::invalid('The token was issued by '.(is_string($issuer) ? $issuer : 'nobody').", expected {$this->discovery->issuer}.");
        }
        $audiences = (array) ($claims['aud'] ?? []);
        if (! in_array($this->clientId, $audiences, true)) {
            throw self::invalid('The token was issued for a different application.');
        }
        if (count($audiences) > 1 && isset($claims['azp']) && $claims['azp'] !== $this->clientId) {
            throw self::invalid('The token was issued for a different application.');
        }
        if (! is_string($claims['sub'] ?? null) || $claims['sub'] === '') {
            throw self::invalid('The ID token has no subject.');
        }
        if (! is_numeric($claims['exp'] ?? null) || $claims['exp'] + $this->leeway < $now) {
            throw self::invalid('The ID token has expired.');
        }
        if (! is_numeric($claims['iat'] ?? null) || $claims['iat'] - $this->leeway > $now) {
            throw self::invalid('The ID token was issued in the future.');
        }
        if ($nonce !== null && (! is_string($claims['nonce'] ?? null) || ! hash_equals($nonce, $claims['nonce']))) {
            throw self::invalid('The token nonce does not match this sign-in.');
        }
        if ($maxAge !== null && (! is_numeric($claims['auth_time'] ?? null) || $claims['auth_time'] + $maxAge + $this->leeway < $now)) {
            throw self::invalid('The sign-in is too old. Sign in again.');
        }
    }

    /** @param list<array<string, mixed>> $keys */
    private function pickKey(array $keys, ?string $kid): ?Key
    {
        $usable = array_values(array_filter($keys, fn (array $k) => ($k['kty'] ?? null) === 'RSA'
            && in_array($k['use'] ?? 'sig', ['sig'], true)
            && in_array($k['alg'] ?? 'RS256', ['RS256'], true)));

        if ($kid !== null) {
            $matches = array_values(array_filter($usable, fn (array $k) => ($k['kid'] ?? null) === $kid));
            $jwk = $matches[0] ?? null;
        } else {
            $jwk = count($usable) === 1 ? $usable[0] : null;
        }
        if ($jwk === null) {
            return null;
        }

        try {
            return JWK::parseKey($jwk, 'RS256');
        } catch (Throwable) {
            return null;
        }
    }

    private static function invalid(string $message, ?Throwable $previous = null): AuthxiException
    {
        return new AuthxiException('invalid_token', $message, previous: $previous);
    }
}
