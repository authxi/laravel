<?php

namespace Authxi\Laravel\Tests\Feature;

use Authxi\Laravel\AuthxiException;
use Authxi\Laravel\Facades\Authxi;
use Authxi\Laravel\Socialite\AuthxiProvider;
use Authxi\Laravel\Tests\Support\FakeAuthxi;
use Authxi\Laravel\Tests\TestCase;

class AuthorizeUrlTest extends TestCase
{
    public function test_login_redirects_to_authorize_with_pkce_state_and_nonce(): void
    {
        $params = $this->startLogin();

        $this->assertSame('code', $params['response_type']);
        $this->assertSame(FakeAuthxi::CLIENT_ID, $params['client_id']);
        $this->assertSame('http://localhost/auth/callback', $params['redirect_uri']);
        $this->assertSame('openid email profile', $params['scope']);
        $this->assertSame('S256', $params['code_challenge_method']);
        $this->assertGreaterThanOrEqual(32, strlen($params['state']));
        $this->assertGreaterThanOrEqual(32, strlen($params['nonce']));
        $this->assertArrayNotHasKey('acr_values', $params);

        $tx = session(AuthxiProvider::SESSION_KEY);
        $this->assertSame($params['state'], $tx['state']);
        $this->assertSame($params['nonce'], $tx['nonce']);
        $expected = rtrim(strtr(base64_encode(hash('sha256', $tx['verifier'], true)), '+/', '-_'), '=');
        $this->assertSame($expected, $params['code_challenge']);
        $this->assertGreaterThanOrEqual(43, strlen($tx['verifier']));
    }

    public function test_each_login_gets_new_state_nonce_and_verifier(): void
    {
        $first = $this->startLogin();
        $second = $this->startLogin();

        $this->assertNotSame($first['state'], $second['state']);
        $this->assertNotSame($first['nonce'], $second['nonce']);
        $this->assertNotSame($first['code_challenge'], $second['code_challenge']);
    }

    public function test_discovery_is_cached(): void
    {
        $this->startLogin();
        $this->startLogin();

        $this->assertSame(1, $this->fake->discoveryRequests);
    }

    public function test_step_up_sends_acr_values_reason_and_max_age(): void
    {
        $this->get('/'); // start a session for the facade call below
        $response = Authxi::stepUp(str_repeat('Pay invoice INV-1042 ', 10), '/billing?pay=INV-1042', 300);
        $params = $this->fake->authorized($response->getTargetUrl());

        $this->assertSame('mfa', $params['acr_values']);
        $this->assertSame('300', $params['max_age']);
        $this->assertSame(120, mb_strlen($params['reason']));
        $this->assertStringStartsWith('Pay invoice INV-1042', $params['reason']);
        $this->assertSame('/billing?pay=INV-1042', session('url.intended'));
        $this->assertTrue(session(AuthxiProvider::SESSION_KEY)['step_up']);
    }

    public function test_login_options_and_custom_parameters_cannot_replace_the_security_fields(): void
    {
        $this->get('/');
        $provider = Authxi::provider()->prompt('select_account')->loginHint('sam@x9trader.com')
            ->with(['state' => 'attacker', 'nonce' => 'attacker', 'code_challenge' => 'attacker']);
        $params = $this->fake->authorized($provider->redirect()->getTargetUrl());

        $this->assertSame('select_account', $params['prompt']);
        $this->assertSame('sam@x9trader.com', $params['login_hint']);
        $this->assertNotSame('attacker', $params['state']);
        $this->assertNotSame('attacker', $params['nonce']);
        $this->assertNotSame('attacker', $params['code_challenge']);
    }

    public function test_discovery_for_another_issuer_is_refused(): void
    {
        $this->fake->discovery['issuer'] = 'https://evil.authxi.test';

        $this->get('/auth/login')->assertRedirect('/')->assertSessionHas('authxi_error_code', 'discovery_failed');
    }

    public function test_missing_config_is_reported(): void
    {
        config(['services.authxi' => [], 'authxi.issuer' => null]);

        $this->expectException(AuthxiException::class);
        $this->expectExceptionMessage('AUTHXI_ISSUER');
        app(\Authxi\Laravel\Authxi::class)->clientConfig();
    }

    public function test_env_style_package_config_is_used_without_services_config(): void
    {
        config([
            'services.authxi' => null,
            'authxi.issuer' => FakeAuthxi::ISSUER,
            'authxi.client_id' => 'app_from_env',
            'authxi.redirect' => 'https://app.test/auth/callback',
        ]);

        $params = $this->startLogin();

        $this->assertSame('app_from_env', $params['client_id']);
        $this->assertSame('https://app.test/auth/callback', $params['redirect_uri']);
    }
}
