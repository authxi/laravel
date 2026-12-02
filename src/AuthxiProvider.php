<?php

namespace Authxi\Laravel;

use Authxi\Laravel\Oidc\Discovery;
use Authxi\Laravel\Oidc\IdTokenVerifier;
use Closure;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\Factory as Http;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Str;
use LogicException;

/**
 * Sign-in through authxi: OpenID Connect authorization code flow with PKCE S256, state and nonce, and a verified
 * RS256 ID token. `Authxi::provider()` returns one set up from the config.
 */
class AuthxiProvider
{
    /** Session key of the sign-in transaction: state, nonce, PKCE verifier and step-up options. */
    public const SESSION_KEY = 'authxi_tx';

    private const TX_TTL = 600;

    /** @var list<string> */
    protected array $scopes = ['openid', 'email', 'profile'];

    /** @var array<string, string> Extra /authorize parameters. */
    protected array $parameters = [];

    protected Discovery $discovery;

    protected IdTokenVerifier $verifier;

    protected Http $http;

    protected string $tokenAuthMethod = 'client_secret_basic';

    protected int $leeway = 60;

    protected int $timeout = 10;

    protected ?AuthxiUser $user = null;

    /** @var array{state: string, nonce: string, verifier: string, step_up: bool, max_age: int|null, created_at: int}|null */
    private ?array $tx = null;

    private bool $stepUp = false;

    private ?int $maxAge = null;

    /** @var (Closure(): Request)|null */
    private ?Closure $requestResolver = null;

    private ?Request $userRequest = null;

    public function __construct(
        protected Request $request,
        protected string $clientId,
        protected ?string $clientSecret,
        protected string $redirectUrl,
    ) {}

    /** @param array{token_auth_method?: string, leeway?: int, timeout?: int} $options */
    public function useAuthxi(Discovery $discovery, IdTokenVerifier $verifier, Http $http, array $options = []): static
    {
        $this->discovery = $discovery;
        $this->verifier = $verifier;
        $this->http = $http;
        $this->tokenAuthMethod = $options['token_auth_method'] ?? $this->tokenAuthMethod;
        $this->leeway = $options['leeway'] ?? $this->leeway;
        $this->timeout = $options['timeout'] ?? $this->timeout;

        return $this;
    }

    /**
     * Reads the current request from the container on each call, so a provider kept across requests (Octane, or a
     * test making several requests) doesn't keep reading the first one.
     */
    public function resolveRequestUsing(?Closure $resolver): static
    {
        $this->requestResolver = $resolver;

        return $this;
    }

    public function setRequest(Request $request): static
    {
        $this->requestResolver = null;
        $this->request = $request;

        return $this;
    }

    protected function request(): Request
    {
        return $this->requestResolver !== null ? ($this->requestResolver)() : $this->request;
    }

    public function discovery(): Discovery
    {
        return $this->discovery;
    }

    /**
     * Asks authxi for a two-step verification check (`acr_values=mfa`). `$reason` is shown on the check
     * (cut at 120 characters). With `$maxAge`, a check passed within that many seconds is accepted without asking again.
     */
    public function stepUp(?string $reason = null, ?int $maxAge = null): static
    {
        $this->stepUp = true;
        $this->maxAge = $maxAge !== null && $maxAge > 0 ? $maxAge : null;
        $this->parameters['acr_values'] = 'mfa';
        if ($reason !== null && trim($reason) !== '') {
            $this->parameters['reason'] = mb_substr(trim($reason), 0, 120);
        }
        if ($this->maxAge !== null) {
            $this->parameters['max_age'] = (string) $this->maxAge;
        }

        return $this;
    }

    /** "login" forces a fresh Google sign-in, "select_account" shows the account chooser, "none" shows no UI. */
    public function prompt(string $prompt): static
    {
        $this->parameters['prompt'] = $prompt;

        return $this;
    }

    public function loginHint(string $email): static
    {
        $this->parameters['login_hint'] = $email;

        return $this;
    }

    /**
     * Adds parameters to the /authorize URL. `state`, `nonce` and the PKCE challenge can't be replaced.
     *
     * @param  array<string, string>  $parameters
     */
    public function with(array $parameters): static
    {
        $this->parameters = array_merge($this->parameters, $parameters);

        return $this;
    }

    /**
     * Adds scopes to the ones requested.
     *
     * @param  list<string>|string  $scopes
     */
    public function scopes(array|string $scopes): static
    {
        $this->scopes = array_values(array_unique(array_merge($this->scopes, (array) $scopes)));

        return $this;
    }

    /**
     * Replaces the requested scopes.
     *
     * @param  list<string>|string  $scopes
     */
    public function setScopes(array|string $scopes): static
    {
        $this->scopes = array_values(array_unique((array) $scopes));

        return $this;
    }

    /** @return list<string> */
    public function getScopes(): array
    {
        return $this->scopes;
    }

    public function redirectUrl(string $url): static
    {
        $this->redirectUrl = $url;

        return $this;
    }

    public function stateless(): never
    {
        throw new LogicException('authxi keeps state, nonce and the PKCE verifier in the session, so it has no stateless mode.');
    }

    /** Starts a sign-in: keeps a new transaction in the session and redirects to authxi's /authorize. */
    public function redirect(): RedirectResponse
    {
        $this->tx = [
            'state' => Str::random(40),
            'nonce' => Str::random(40),
            'verifier' => Str::random(96),
            'step_up' => $this->stepUp,
            'max_age' => $this->maxAge,
            'created_at' => time(),
        ];
        $this->request()->session()->put(self::SESSION_KEY, $this->tx);

        return new RedirectResponse($this->getAuthUrl($this->tx['state']));
    }

    protected function getAuthUrl(string $state): string
    {
        $url = $this->discovery->endpoint('authorization_endpoint');
        $separator = str_contains($url, '?') ? '&' : '?';

        return $url.$separator.http_build_query($this->getCodeFields($state), '', '&', PHP_QUERY_RFC3986);
    }

    /** @return array<string, mixed> */
    protected function getCodeFields(string $state): array
    {
        $fields = array_merge([
            'client_id' => $this->clientId,
            'redirect_uri' => $this->redirectUrl,
            'scope' => implode(' ', $this->getScopes()),
            'response_type' => 'code',
        ], $this->parameters);

        // Set last so `with()` can't replace them.
        $fields['state'] = $state;
        $fields['nonce'] = $this->tx['nonce'] ?? null;
        $fields['code_challenge'] = self::base64url(hash('sha256', $this->tx['verifier'] ?? '', true));
        $fields['code_challenge_method'] = 'S256';

        return $fields;
    }

    protected function getTokenUrl(): string
    {
        return $this->discovery->endpoint('token_endpoint');
    }

    /**
     * Completes sign-in on the callback: checks state, the `iss` parameter and any `error`, exchanges the code
     * and verifies the ID token. Throws an `AuthxiException`.
     */
    public function user(): AuthxiUser
    {
        $request = $this->request();
        if ($this->user && $this->userRequest === $request) {
            return $this->user;
        }

        $query = $request->query();
        $state = $query['state'] ?? null;
        $code = $query['code'] ?? null;
        $error = $query['error'] ?? null;
        if (! is_string($state) || $state === '' || (! is_string($code) && ! is_string($error))) {
            throw new AuthxiException('not_a_callback', 'This request was not sent by authxi.');
        }

        // Pulled, not read: a transaction is good for one callback.
        $tx = $request->session()->pull(self::SESSION_KEY);
        if (! is_array($tx) || ! is_string($tx['state'] ?? null) || ! is_string($tx['nonce'] ?? null) || ! is_string($tx['verifier'] ?? null)) {
            throw new AuthxiException('state_mismatch', 'This sign-in was not started in this browser session. Sign in again.');
        }
        if (! is_int($tx['created_at'] ?? null) || time() - $tx['created_at'] > self::TX_TTL) {
            throw new AuthxiException('state_mismatch', 'This sign-in took too long and expired. Sign in again.');
        }
        if (! hash_equals($tx['state'], $state)) {
            throw new AuthxiException('state_mismatch', 'This sign-in does not match the one started in this browser. Sign in again.');
        }
        $this->checkIssuerParameter($query['iss'] ?? null);
        if (is_string($error)) {
            $description = $query['error_description'] ?? null;
            throw new AuthxiException($error, null, is_string($description) ? $description : null);
        }

        $response = $this->exchangeCode($code, $tx['verifier']);
        $claims = $this->verifier->verify($response['id_token'], $tx['nonce']);
        if ($tx['step_up'] ?? false) {
            $this->checkStepUp($claims, $tx);
        }

        $scope = $response['scope'] ?? null;
        $user = $this->mapUserToObject($claims)
            ->setIdToken($response['id_token'])
            ->setToken(is_string($response['access_token'] ?? null) ? $response['access_token'] : null)
            ->setRefreshToken(is_string($response['refresh_token'] ?? null) ? $response['refresh_token'] : null)
            ->setExpiresIn($response['expires_in'] ?? null)
            ->setApprovedScopes(is_string($scope) && $scope !== '' ? explode(' ', $scope) : []);

        $this->userRequest = $request;

        return $this->user = $user;
    }

    /**
     * Exchanges a code for tokens with the PKCE verifier of the transaction in the session. `user()` does this and
     * verifies the ID token; this returns the token response unchecked.
     *
     * @return array<string, mixed>
     */
    public function getAccessTokenResponse(string $code): array
    {
        $tx = $this->request()->session()->get(self::SESSION_KEY);

        return $this->exchangeCode($code, is_array($tx) ? ($tx['verifier'] ?? null) : null);
    }

    /** The user /userinfo describes for an access token. Not an ID token: `getIdToken()` is null. */
    public function userFromToken(string $token): AuthxiUser
    {
        return $this->mapUserToObject($this->getUserByToken($token))->setToken($token);
    }

    /** @return array<string, mixed> */
    protected function getUserByToken(string $token): array
    {
        try {
            $response = $this->http->acceptJson()->timeout($this->timeout)->withToken($token)
                ->get($this->discovery->endpoint('userinfo_endpoint'));
        } catch (ConnectionException $e) {
            throw new AuthxiException('userinfo_failed', "Couldn't reach authxi: {$e->getMessage()}", previous: $e);
        }
        $body = $response->json();
        if (! $response->successful() || ! is_array($body) || ! is_string($body['sub'] ?? null)) {
            throw new AuthxiException('userinfo_failed', "authxi answered {$response->status()} to userinfo.");
        }

        return $body;
    }

    /** @param array<string, mixed> $user */
    protected function mapUserToObject(array $user): AuthxiUser
    {
        return (new AuthxiUser)->setRaw($user)->map([
            'id' => $user['sub'],
            'nickname' => null,
            'name' => $user['name'] ?? null,
            'email' => $user['email'] ?? null,
            'avatar' => $user['picture'] ?? null,
        ]);
    }

    /**
     * Mix-up defence (RFC 9207): the callback's `iss` must be this issuer. authxi always sends it, as its
     * discovery document says, so a callback without it is refused too.
     */
    protected function checkIssuerParameter(mixed $iss): void
    {
        if ($iss === null || $iss === '') {
            if ($this->discovery->metadata()['authorization_response_iss_parameter_supported'] ?? false) {
                throw new AuthxiException('issuer_mismatch', 'The callback has no iss parameter.');
            }

            return;
        }
        if (! is_string($iss) || Discovery::normalizeIssuer($iss) !== $this->discovery->issuer) {
            $from = is_string($iss) ? $iss : 'an unknown issuer';
            throw new AuthxiException('issuer_mismatch', "The response came from {$from}, expected {$this->discovery->issuer}.");
        }
    }

    /** @return array<string, mixed> */
    protected function exchangeCode(mixed $code, ?string $verifier): array
    {
        if (! is_string($code) || $code === '') {
            throw new AuthxiException('not_a_callback', 'The callback has no code.');
        }
        $fields = [
            'grant_type' => 'authorization_code',
            'code' => $code,
            'redirect_uri' => $this->redirectUrl,
        ];
        if ($verifier !== null) {
            $fields['code_verifier'] = $verifier;
        }
        $request = $this->http->asForm()->acceptJson()->timeout($this->timeout);
        if ($this->clientSecret && $this->tokenAuthMethod === 'client_secret_basic') {
            // RFC 6749 section 2.3.1: form-encode both parts, then Base64.
            $credentials = urlencode($this->clientId).':'.urlencode($this->clientSecret);
            $request = $request->withHeaders(['Authorization' => 'Basic '.base64_encode($credentials)]);
        } else {
            $fields['client_id'] = $this->clientId;
            if ($this->clientSecret) {
                $fields['client_secret'] = $this->clientSecret;
            }
        }

        try {
            $response = $request->post($this->getTokenUrl(), $fields);
        } catch (ConnectionException $e) {
            throw new AuthxiException('token_exchange_failed', "Couldn't reach authxi: {$e->getMessage()}", previous: $e);
        }
        $body = $response->json();
        $body = is_array($body) ? $body : [];
        if (! $response->successful() || ! is_string($body['id_token'] ?? null)) {
            $error = is_string($body['error'] ?? null) ? $body['error'] : 'token_exchange_failed';
            $description = is_string($body['error_description'] ?? null) ? $body['error_description'] : null;
            throw new AuthxiException($error, "The token request failed ({$response->status()}): ".($description ?? $error), $description);
        }

        return $body;
    }

    /** A step-up must come back with a check made after it was asked for, or within its max age. */
    protected function checkStepUp(array $claims, array $tx): void
    {
        $earliest = $tx['created_at'] - ($tx['max_age'] ?? 0) - $this->leeway;
        $at = $claims['mfa_time'] ?? null;
        if (! is_int($at) || $at < $earliest) {
            throw new AuthxiException('step_up_failed', 'authxi returned no recent two-step verification check.');
        }
    }

    private static function base64url(string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }
}
