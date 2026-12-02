<?php

namespace Authxi\Laravel\Http\Controllers;

use Authxi\Laravel\Authxi;
use Authxi\Laravel\AuthxiException;
use Authxi\Laravel\ReturnTo;
use Illuminate\Contracts\Auth\Factory as AuthFactory;
use Illuminate\Contracts\Auth\StatefulGuard;
use Illuminate\Contracts\Config\Repository as Config;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Routing\Controller;
use Illuminate\Support\Facades\Route;
use LogicException;

/** The optional routes: GET /auth/login, GET /auth/callback, GET or POST /auth/logout. */
class AuthxiController extends Controller
{
    public function __construct(
        private readonly Authxi $authxi,
        private readonly AuthFactory $auth,
        private readonly Config $config,
    ) {}

    /** `?returnTo=/billing` picks the page to come back to. A value that isn't a path on this site is ignored. */
    public function login(Request $request): RedirectResponse
    {
        try {
            return $this->authxi->login(ReturnTo::safe($request->query('returnTo')));
        } catch (AuthxiException $e) {
            return $this->failed($e);
        }
    }

    public function callback(Request $request): RedirectResponse
    {
        try {
            $authxiUser = $this->authxi->provider()->user();
            $user = $this->authxi->resolveUser($authxiUser);
        } catch (AuthxiException $e) {
            return $this->failed($e);
        }

        $this->guard()->login($user, (bool) $this->config->get('authxi.remember', false));
        $this->authxi->storeSession($authxiUser);
        $this->authxi->sanitizeIntendedUrl();

        return redirect()->intended($this->home());
    }

    public function logout(Request $request): RedirectResponse
    {
        try {
            $url = $this->authxi->idToken() !== null ? $this->authxi->logoutUrl() : null;
        } catch (AuthxiException) {
            $url = null;
        }

        $this->guard()->logout();
        $request->session()->invalidate();
        $request->session()->regenerateToken();

        return $url !== null ? redirect()->away($url) : redirect()->to($this->home());
    }

    protected function failed(AuthxiException $e): RedirectResponse
    {
        $target = (string) $this->config->get('authxi.error_redirect', '/');
        $url = Route::has($target) ? route($target) : $target;

        return redirect()->to($url)
            ->with('authxi_error', $e->userMessage())
            ->with('authxi_error_code', $e->error);
    }

    private function guard(): StatefulGuard
    {
        $guard = $this->auth->guard($this->config->get('authxi.guard'));
        if (! $guard instanceof StatefulGuard) {
            throw new LogicException('authxi needs a session guard. Set authxi.guard to one, such as "web".');
        }

        return $guard;
    }

    private function home(): string
    {
        $home = (string) $this->config->get('authxi.home', '/');

        return Route::has($home) ? route($home) : $home;
    }
}
