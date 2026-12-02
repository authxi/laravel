<?php

namespace Authxi\Laravel\Oidc;

use Authxi\Laravel\AuthxiException;
use Illuminate\Contracts\Cache\Repository as Cache;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\Factory as Http;
use Illuminate\Support\Carbon;

/** The issuer's discovery document and signing keys, cached. */
class Discovery
{
    /** Least time between two JWKS fetches caused by an unknown `kid`, so forged tokens can't hammer the issuer. */
    public const JWKS_REFRESH_COOLDOWN = 10;

    public readonly string $issuer;

    private ?array $metadata = null;

    public function __construct(
        private readonly Http $http,
        private readonly Cache $cache,
        string $issuer,
        private readonly int $metadataTtl = 3600,
        private readonly int $jwksTtl = 600,
        private readonly int $timeout = 10,
    ) {
        $this->issuer = self::normalizeIssuer($issuer);
    }

    public static function normalizeIssuer(string $issuer): string
    {
        return rtrim($issuer, '/');
    }

    /** @return array<string, mixed> */
    public function metadata(): array
    {
        if ($this->metadata !== null) {
            return $this->metadata;
        }
        $key = 'authxi:discovery:'.sha1($this->issuer);
        $metadata = $this->cache->get($key);
        if (! is_array($metadata)) {
            $metadata = $this->fetchMetadata();
            $this->cache->put($key, $metadata, $this->metadataTtl);
        }

        return $this->metadata = $metadata;
    }

    public function endpoint(string $name): string
    {
        $url = $this->metadata()[$name] ?? null;
        if (! is_string($url) || $url === '') {
            throw new AuthxiException('discovery_failed', "{$this->issuer} has no {$name}.");
        }

        return $url;
    }

    /**
     * The issuer's keys. `fresh` is true when they were fetched by this call rather than read from the cache.
     *
     * @return array{keys: list<array<string, mixed>>, fetched_at: int, fresh: bool}
     */
    public function jwks(bool $refresh = false): array
    {
        $key = 'authxi:jwks:'.sha1($this->issuer);
        if (! $refresh) {
            $cached = $this->cache->get($key);
            if (is_array($cached) && isset($cached['keys'], $cached['fetched_at'])) {
                return ['fresh' => false] + $cached;
            }
        }

        $uri = $this->endpoint('jwks_uri');
        try {
            $response = $this->http->acceptJson()->timeout($this->timeout)->get($uri);
        } catch (ConnectionException $e) {
            throw new AuthxiException('invalid_token', "Couldn't read the signing keys: {$e->getMessage()}", previous: $e);
        }
        $keys = $response->json('keys');
        if (! $response->successful() || ! is_array($keys)) {
            throw new AuthxiException('invalid_token', "Couldn't read the signing keys ({$response->status()}).");
        }
        $entry = ['keys' => array_values(array_filter($keys, 'is_array')), 'fetched_at' => Carbon::now()->getTimestamp()];
        $this->cache->put($key, $entry, $this->jwksTtl);

        return ['fresh' => true] + $entry;
    }

    /** @param array{fetched_at: int} $jwks */
    public function canRefreshJwks(array $jwks): bool
    {
        return Carbon::now()->getTimestamp() - $jwks['fetched_at'] >= self::JWKS_REFRESH_COOLDOWN;
    }

    /** @return array<string, mixed> */
    private function fetchMetadata(): array
    {
        try {
            $response = $this->http->acceptJson()->timeout($this->timeout)->get($this->issuer.'/.well-known/openid-configuration');
        } catch (ConnectionException $e) {
            throw new AuthxiException('discovery_failed', "Couldn't reach {$this->issuer}: {$e->getMessage()}", previous: $e);
        }
        if (! $response->successful()) {
            throw new AuthxiException('discovery_failed', "{$this->issuer} answered {$response->status()} to discovery.");
        }
        $metadata = $response->json();
        if (! is_array($metadata)) {
            throw new AuthxiException('discovery_failed', "{$this->issuer} did not return a discovery document.");
        }
        $issuer = $metadata['issuer'] ?? null;
        if (! is_string($issuer) || self::normalizeIssuer($issuer) !== $this->issuer) {
            throw new AuthxiException('discovery_failed', 'Discovery says the issuer is '.(is_string($issuer) ? $issuer : 'missing').", expected {$this->issuer}.");
        }
        foreach (['authorization_endpoint', 'token_endpoint', 'jwks_uri'] as $field) {
            if (! is_string($metadata[$field] ?? null)) {
                throw new AuthxiException('discovery_failed', "{$this->issuer} has no {$field}.");
            }
        }

        return $metadata;
    }
}
