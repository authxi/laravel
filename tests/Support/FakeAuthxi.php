<?php

namespace Authxi\Laravel\Tests\Support;

use Firebase\JWT\JWT;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;
use PHPUnit\Framework\Assert;

/** A local authxi: discovery, JWKS and token endpoints served through Http::fake, with ID tokens signed by RSA keys made here. */
class FakeAuthxi
{
    public const ISSUER = 'https://acme.authxi.test';

    public const CLIENT_ID = 'app_test';

    public const CLIENT_SECRET = 'secret with spaces+plus';

    /** @var array<string, \OpenSSLAsymmetricKey> */
    private static array $keyPool = [];

    /** @var array<string, \OpenSSLAsymmetricKey> kid => private key, as published in the JWKS */
    public array $published = [];

    /** The kid that signs the next ID token. */
    public string $signingKid = 'key-1';

    /** Merged into the next ID token's claims. A null value removes the claim. */
    public array $claims = [];

    /** Overrides the signing: "none", "HS256" or null for RS256. */
    public ?string $alg = null;

    /** Sign with the private key of this kid while putting `signingKid` in the header. */
    public ?string $forgeWithKid = null;

    /** The /token response, when set, instead of a token. */
    public ?array $tokenError = null;

    public array $discovery;

    /** Parameters of the last /authorize URL the app redirected to. */
    public array $authorize = [];

    public int $jwksRequests = 0;

    public int $discoveryRequests = 0;

    /** @var list<Request> */
    public array $tokenRequests = [];

    public function __construct()
    {
        $this->published = ['key-1' => self::key('key-1')];
        $this->discovery = [
            'issuer' => self::ISSUER,
            'authorization_endpoint' => self::ISSUER.'/authorize',
            'token_endpoint' => self::ISSUER.'/token',
            'userinfo_endpoint' => self::ISSUER.'/userinfo',
            'jwks_uri' => self::ISSUER.'/.well-known/jwks.json',
            'end_session_endpoint' => self::ISSUER.'/logout',
            'id_token_signing_alg_values_supported' => ['RS256'],
            'code_challenge_methods_supported' => ['S256'],
            'authorization_response_iss_parameter_supported' => true,
        ];
    }

    public static function key(string $kid): \OpenSSLAsymmetricKey
    {
        return self::$keyPool[$kid] ??= openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
    }

    public function install(): void
    {
        Http::preventStrayRequests();
        Http::fake([
            self::ISSUER.'/.well-known/openid-configuration' => function () {
                $this->discoveryRequests++;

                return Http::response($this->discovery);
            },
            self::ISSUER.'/.well-known/jwks.json' => function () {
                $this->jwksRequests++;

                return Http::response(['keys' => array_map(fn (string $kid) => $this->jwk($kid), array_keys($this->published))]);
            },
            self::ISSUER.'/token' => fn (Request $request) => $this->token($request),
        ]);
    }

    /** Remembers the parameters of an /authorize redirect, as authxi would. */
    public function authorized(string $location): array
    {
        Assert::assertStringStartsWith(self::ISSUER.'/authorize?', $location);
        parse_str((string) parse_url($location, PHP_URL_QUERY), $params);

        return $this->authorize = $params;
    }

    /** The callback query authxi sends after a successful sign-in. */
    public function successParams(array $extra = []): array
    {
        return array_merge(['code' => 'code-123', 'state' => $this->authorize['state'] ?? 'none', 'iss' => self::ISSUER], $extra);
    }

    public function baseClaims(): array
    {
        $now = time();

        return [
            'iss' => self::ISSUER,
            'sub' => 'usr_123',
            'aud' => self::CLIENT_ID,
            'exp' => $now + 300,
            'iat' => $now,
            'auth_time' => $now,
            'nonce' => $this->authorize['nonce'] ?? null,
            'sid' => 'ses_1',
            'email' => 'sam@x9trader.com',
            'email_verified' => true,
            'name' => 'Sam Rivera',
            'given_name' => 'Sam',
            'family_name' => 'Rivera',
            'picture' => 'https://example.com/sam.png',
            'hd' => 'x9trader.com',
            'amr' => ['google'],
            'idp' => 'google',
        ];
    }

    public function idToken(?array $claims = null): string
    {
        $claims ??= array_filter(array_merge($this->baseClaims(), $this->claims), fn ($v) => $v !== null);

        if ($this->alg === 'none') {
            return JWT::urlsafeB64Encode(json_encode(['alg' => 'none', 'typ' => 'JWT']))
                .'.'.JWT::urlsafeB64Encode(json_encode($claims)).'.';
        }
        if ($this->alg === 'HS256') {
            return JWT::encode($claims, str_repeat(self::CLIENT_SECRET, 4), 'HS256', $this->signingKid);
        }
        $key = self::key($this->forgeWithKid ?? $this->signingKid);
        openssl_pkey_export($key, $pem);

        return JWT::encode($claims, $pem, 'RS256', $this->signingKid);
    }

    private function token(Request $request)
    {
        $this->tokenRequests[] = $request;
        if ($this->tokenError !== null) {
            return Http::response($this->tokenError, 400);
        }
        // PKCE: the verifier must hash to the challenge sent to /authorize.
        $challenge = rtrim(strtr(base64_encode(hash('sha256', (string) ($request['code_verifier'] ?? ''), true)), '+/', '-_'), '=');
        if (($this->authorize['code_challenge'] ?? null) !== $challenge) {
            return Http::response(['error' => 'invalid_grant', 'error_description' => 'PKCE verification failed.'], 400);
        }

        return Http::response([
            'access_token' => 'at_123',
            'token_type' => 'Bearer',
            'expires_in' => 3600,
            'scope' => 'openid email profile',
            'id_token' => $this->idToken(),
        ]);
    }

    private function jwk(string $kid): array
    {
        $details = openssl_pkey_get_details($this->published[$kid]);

        return [
            'kty' => 'RSA',
            'kid' => $kid,
            'use' => 'sig',
            'alg' => 'RS256',
            'n' => JWT::urlsafeB64Encode($details['rsa']['n']),
            'e' => JWT::urlsafeB64Encode($details['rsa']['e']),
        ];
    }
}
