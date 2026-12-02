<?php

namespace Authxi\Laravel\Http\Middleware;

use Authxi\Laravel\Authxi;
use Authxi\Laravel\ReturnTo;
use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * `authxi.verified:300` lets the request through when the user passed a two-step verification check in the last
 * 300 seconds, and sends them through a step-up otherwise. `authxi.verified:300,Change payout account` also sets the
 * reason shown on the check.
 */
class EnsureRecentlyVerified
{
    public function __construct(private readonly Authxi $authxi) {}

    public function handle(Request $request, Closure $next, string $seconds = '300', ?string $reason = null): Response
    {
        $seconds = max(1, (int) $seconds);
        if ($this->authxi->verifiedWithin($seconds)) {
            return $next($request);
        }
        if ($request->expectsJson()) {
            return response()->json([
                'error' => 'verification_required',
                'message' => 'Confirm it is you to continue.',
            ], 403);
        }

        // A POST can't be replayed after the redirect, so the user goes back to the page that sent it.
        $returnTo = $request->isMethodSafe()
            ? ReturnTo::safe($request->getRequestUri())
            : ReturnTo::fromIntended(url()->previous(), $request->getSchemeAndHttpHost());

        return $this->authxi->stepUp($reason, $returnTo ?? '/', $seconds);
    }
}
