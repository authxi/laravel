<?php

namespace Authxi\Laravel\Tests\Live;

use Authxi\Laravel\Facades\Authxi;
use Authxi\Laravel\Tests\TestCase;
use GuzzleHttp\Cookie\CookieJar;
use Illuminate\Http\Client\PendingRequest;
use Illuminate\Support\Facades\Http;

/**
 * Signs in against a running authxi backend in dev mode, through its fake Google page.
 *
 *     AUTHXI_LIVE_ISSUER=http://demo.localhost:8180 vendor/bin/phpunit --testsuite live
 *
 * Optional: AUTHXI_LIVE_CLIENT_ID (default app_demo_billing), AUTHXI_LIVE_CLIENT_SECRET, AUTHXI_LIVE_REDIRECT_URI
 * (default http://localhost:5180/demo-app/callback), AUTHXI_LIVE_ACCOUNTS (default http://accounts.localhost:8180),
 * AUTHXI_LIVE_EMAIL (the fake Google account to pick, default alice@acme.com).
 */
class LocalBackendTest extends TestCase
{
    protected bool $fakeAuthxi = false;

    protected function setUp(): void
    {
        if (! getenv('AUTHXI_LIVE_ISSUER')) {
            $this->markTestSkipped('Set AUTHXI_LIVE_ISSUER to run against a local authxi backend.');
        }
        parent::setUp();
    }

    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);
        $app['config']->set('services.authxi', [
            'issuer' => getenv('AUTHXI_LIVE_ISSUER'),
            'client_id' => getenv('AUTHXI_LIVE_CLIENT_ID') ?: 'app_demo_billing',
            'client_secret' => getenv('AUTHXI_LIVE_CLIENT_SECRET') ?: null,
            'redirect' => $this->redirectUri(),
        ]);
    }

    public function test_sign_in_and_logout_url_against_the_local_backend(): void
    {
        $issuer = rtrim((string) getenv('AUTHXI_LIVE_ISSUER'), '/');
        $accounts = rtrim(getenv('AUTHXI_LIVE_ACCOUNTS') ?: 'http://accounts.localhost:8180', '/');
        $email = getenv('AUTHXI_LIVE_EMAIL') ?: 'alice@acme.com';
        $browser = Http::withOptions(['cookies' => new CookieJar, 'allow_redirects' => false])->timeout(10);

        $authorize = $this->get('/auth/login?returnTo=/billing?tab=due')->headers->get('Location');
        $this->assertStringStartsWith($issuer.'/authorize?', $authorize);

        // /authorize sends the browser to the hosted page; its button goes to /google/start.
        $signin = $this->follow($browser, $authorize);
        parse_str((string) parse_url($signin, PHP_URL_QUERY), $query);
        $this->assertArrayHasKey('tx', $query, "Unexpected redirect: {$signin}");
        $google = $this->follow($browser, $issuer.'/google/start?tx='.$query['tx']);
        parse_str((string) parse_url($google, PHP_URL_QUERY), $query);

        $list = $browser->get($accounts.'/_hosted/api/dev/google', ['state' => $query['state']])->json('accounts');
        $account = collect($list)->firstWhere('email', $email);
        $this->assertNotNull($account, "No fake Google account {$email}.");
        $next = $browser->withHeaders(['x-authxi-hosted' => '1'])
            ->post($accounts.'/_hosted/api/dev/google/choose', ['state' => $query['state'], 'sub' => $account['sub']])
            ->json('redirectUrl');

        for ($i = 0; $i < 5 && ! str_starts_with($next, $this->redirectUri()); $i++) {
            if (str_contains($next, '/verify?')) {
                $this->markTestSkipped("{$email} needs a two-step check in this workspace. Pick another AUTHXI_LIVE_EMAIL.");
            }
            $next = $this->follow($browser, $next);
        }
        $this->assertStringStartsWith($this->redirectUri().'?', $next);
        $this->assertStringContainsString('iss='.urlencode($issuer), $next);

        $this->get('/auth/callback?'.parse_url($next, PHP_URL_QUERY))
            ->assertSessionMissing('authxi_error')
            ->assertRedirect('/billing?tab=due');
        $this->assertAuthenticated();
        $this->assertSame($issuer, Authxi::claims()['iss']);
        $this->assertSame($email, auth()->user()->email);

        $logout = Authxi::logoutUrl();
        $this->assertStringStartsWith($issuer.'/logout?', $logout);
        $this->assertStringContainsString('id_token_hint='.Authxi::idToken(), $logout);
    }

    private function follow(PendingRequest $browser, string $url): string
    {
        $response = $browser->get($url);
        $this->assertTrue($response->redirect(), "Expected a redirect from {$url}, got {$response->status()}.");
        $location = (string) $response->header('Location');
        if (str_starts_with($location, '/')) {
            $location = preg_replace('#^(https?://[^/]+).*$#', '$1', $url).$location;
        }

        return $location;
    }

    private function redirectUri(): string
    {
        return getenv('AUTHXI_LIVE_REDIRECT_URI') ?: 'http://localhost:5180/demo-app/callback';
    }
}
