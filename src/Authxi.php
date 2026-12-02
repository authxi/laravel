<?php

namespace Authxi\Laravel;

use Authxi\Laravel\Oidc\Discovery;
use Authxi\Laravel\Oidc\IdTokenVerifier;
use Authxi\Laravel\Socialite\AuthxiProvider;
use Authxi\Laravel\Socialite\AuthxiUser;
use Closure;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Foundation\Application;
use Illuminate\Http\Client\Factory as Http;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Route;

/** The convenience layer: login, step-up, the claims kept in the session, logout and user resolution. */
class Authxi
{
    /** Session key holding `['id_token' => ..., 'claims' => [...]]` after sign-in. */
    public const SESSION_KEY = 'authxi';

    /** @var (Closure(AuthxiUser): (Authenticatable|null))|null */
    private ?Closure $userResolver = null;

    public function __construct(private readonly Application $app) {}

    /**
     * The client settings: `config('services.authxi')`, falling back to the AUTHXI_* values in `config('authxi')`.
     *
     * @return array{issuer: string, client_id: string, client_secret: string|null, redirect: string, post_logout_redirect: string}
     */
    public function clientConfig(): array
    {
        $services = (array) $this->config('services.authxi', []);
        $pick = fn (string $key) => ($services[$key] ?? null) ?: $this->config("authxi.{$key}");

        $issuer = $pick('issuer');
        $clientId = $pick('client_id');
        if (! is_string($issuer) || $issuer === '' || ! is_string($clientId) || $clientId === '') {
            throw new AuthxiException('invalid_config', 'Set the authxi issuer and client id: AUTHXI_ISSUER and AUTHXI_CLIENT_ID, or services.authxi.issuer and services.authxi.client_id.');
        }
        $redirect = $pick('redirect') ?: (Route::has('authxi.callback') ? route('authxi.callback') : '/auth/callback');
        $postLogout = $pick('post_logout_redirect') ?: '/';

        return [
            'issuer' => Discovery::normalizeIssuer($issuer),
            'client_id' => $clientId,
            'client_secret' => $pick('client_secret') ?: null,
            'redirect' => $this->absoluteUrl($redirect),
            'post_logout_redirect' => $this->absoluteUrl($postLogout),
        ];
    }

    public function discovery(): Discovery
    {
        return new Discovery(
            $this->app->make(Http::class),
            $this->app->make('cache')->store($this->config('authxi.cache_store')),
            $this->clientConfig()['issuer'],
            (int) $this->config('authxi.discovery_ttl', 3600),
            (int) $this->config('authxi.jwks_ttl', 600),
            (int) $this->config('authxi.http_timeout', 10),
        );
    }

    public function verifier(): IdTokenVerifier
    {
        return new IdTokenVerifier($this->discovery(), $this->clientConfig()['client_id'], (int) $this->config('authxi.leeway', 60));
    }

    /** A Socialite provider for the current request. `Socialite::driver('authxi')` returns the same thing. */
    public function provider(): AuthxiProvider
    {
        $app = $this->app;
        $config = $this->clientConfig();
        $discovery = $this->discovery();
        $provider = new AuthxiProvider($this->app->make('request'), $config['client_id'], $config['client_secret'], $config['redirect']);
        $scopes = $this->config('authxi.scopes');
        if (is_array($scopes) && $scopes !== []) {
            $provider->setScopes($scopes);
        }

        $provider->resolveRequestUsing(fn () => $app->make('request'));

        return $provider->useAuthxi(
            $discovery,
            new IdTokenVerifier($discovery, $config['client_id'], (int) $this->config('authxi.leeway', 60)),
            $this->app->make(Http::class),
            [
                'token_auth_method' => (string) $this->config('authxi.token_auth_method', 'client_secret_basic'),
                'leeway' => (int) $this->config('authxi.leeway', 60),
                'timeout' => (int) $this->config('authxi.http_timeout', 10),
            ],
        );
    }

    /**
     * Redirects to authxi to sign in. The user comes back to `$returnTo`, a path on this site such as
     * "/billing?tab=due". Without it, Laravel's intended URL is used, then `authxi.home`.
     *
     * @param  array{prompt?: string, login_hint?: string}  $options
     */
    public function login(?string $returnTo = null, array $options = []): RedirectResponse
    {
        $this->rememberReturnTo($returnTo);
        $provider = $this->provider();
        if (isset($options['prompt'])) {
            $provider->prompt($options['prompt']);
        }
        if (isset($options['login_hint'])) {
            $provider->loginHint($options['login_hint']);
        }

        return $provider->redirect();
    }

    /**
     * Redirects to authxi for a fresh two-step verification check, then back to `$returnTo`.
     * `$reason` is shown on the check. With `$maxAge`, a check passed within that many seconds is accepted.
     */
    public function stepUp(?string $reason = null, ?string $returnTo = null, ?int $maxAge = null): RedirectResponse
    {
        $this->rememberReturnTo($returnTo);

        return $this->provider()->stepUp($reason, $maxAge)->redirect();
    }

    /** Whether the signed-in user passed a two-step verification check in the last `$seconds`. */
    public function verifiedWithin(int $seconds): bool
    {
        return Claims::verifiedWithin($this->claims(), $seconds);
    }

    /**
     * The ID token claims stored at sign-in, or null.
     *
     * @return array<string, mixed>|null
     */
    public function claims(): ?array
    {
        $claims = $this->session()?->get(self::SESSION_KEY.'.claims');

        return is_array($claims) ? $claims : null;
    }

    public function idToken(): ?string
    {
        $token = $this->session()?->get(self::SESSION_KEY.'.id_token');

        return is_string($token) ? $token : null;
    }

    /** Keeps the ID token and its claims in the session. The built-in callback does this; call it from your own. */
    public function storeSession(AuthxiUser $user): void
    {
        $this->session()?->put(self::SESSION_KEY, ['id_token' => $user->getIdToken(), 'claims' => $user->getRaw()]);
    }

    public function forgetSession(): void
    {
        $this->session()?->forget(self::SESSION_KEY);
    }

    /**
     * The URL that ends the authxi session (RP-initiated logout), with the stored ID token as `id_token_hint`.
     * Read it before you invalidate the Laravel session. authxi then returns to `post_logout_redirect`.
     */
    public function logoutUrl(?string $state = null, ?string $idToken = null): string
    {
        $config = $this->clientConfig();
        $endpoint = $this->discovery()->endpoint('end_session_endpoint');
        $params = [
            'client_id' => $config['client_id'],
            'post_logout_redirect_uri' => $config['post_logout_redirect'],
        ];
        $idToken ??= $this->idToken();
        if ($idToken !== null) {
            $params['id_token_hint'] = $idToken;
        }
        if ($state !== null) {
            $params['state'] = $state;
        }

        return $endpoint.(str_contains($endpoint, '?') ? '&' : '?').http_build_query($params, '', '&', PHP_QUERY_RFC3986);
    }

    /**
     * Verifies an ID token issued to this application, for example one a single-page app sent to your API.
     *
     * @return array<string, mixed>
     */
    public function verifyIdToken(string $token, ?string $nonce = null, ?int $maxAge = null): array
    {
        return $this->verifier()->verify($token, $nonce, $maxAge);
    }

    /**
     * Replaces the default user resolver. The callback gets the `AuthxiUser` and returns the user to sign in,
     * or null to refuse the sign-in.
     *
     * @param  (Closure(AuthxiUser): (Authenticatable|null))|callable  $resolver
     */
    public function resolveUsersUsing(callable $resolver): void
    {
        $this->userResolver = Closure::fromCallable($resolver);
    }

    public function resolveUser(AuthxiUser $user): Authenticatable
    {
        $resolver = $this->userResolver;
        if ($resolver === null) {
            $configured = $this->config('authxi.user_resolver');
            $resolver = $configured ? $this->app->make($configured) : $this->app->make(UserResolver::class);
        }
        $resolved = $resolver($user);
        if (! $resolved instanceof Authenticatable) {
            throw new AuthxiException('access_denied', 'The user resolver refused this user.', 'This account has no access to this app.');
        }

        return $resolved;
    }

    /** Returns `$value` if it is a path on this site, else null. */
    public static function safeReturnTo(mixed $value): ?string
    {
        return ReturnTo::safe($value);
    }

    /** Makes the intended URL a safe path on this site, or drops it. */
    public function sanitizeIntendedUrl(): void
    {
        $session = $this->session();
        if ($session === null || ! $session->has('url.intended')) {
            return;
        }
        $safe = ReturnTo::fromIntended($session->get('url.intended'), $this->request()->getSchemeAndHttpHost());
        $safe === null ? $session->forget('url.intended') : $session->put('url.intended', $safe);
    }

    private function rememberReturnTo(?string $returnTo): void
    {
        if ($returnTo === null) {
            $this->sanitizeIntendedUrl();

            return;
        }
        $safe = ReturnTo::safe($returnTo);
        if ($safe === null) {
            throw new AuthxiException('invalid_return_to', 'returnTo must be a path on this site, like "/billing".');
        }
        $this->session()?->put('url.intended', $safe);
    }

    private function request(): Request
    {
        return $this->app->make('request');
    }

    private function session(): ?\Illuminate\Contracts\Session\Session
    {
        $request = $this->request();

        return $request->hasSession() ? $request->session() : null;
    }

    private function absoluteUrl(string $url): string
    {
        return str_starts_with($url, '/') ? $this->app->make('url')->to($url) : $url;
    }

    private function config(string $key, mixed $default = null): mixed
    {
        return $this->app->make('config')->get($key, $default);
    }
}
