<?php

namespace Authxi\Laravel\Tests\Feature;

use Authxi\Laravel\Facades\Authxi;
use Authxi\Laravel\Tests\Support\FakeAuthxi;
use Authxi\Laravel\Tests\TestCase;

class LogoutTest extends TestCase
{
    public function test_the_logout_url_carries_the_id_token_hint(): void
    {
        $this->signIn();
        $idToken = Authxi::idToken();

        $url = Authxi::logoutUrl('xyz');
        $this->assertStringStartsWith(FakeAuthxi::ISSUER.'/logout?', $url);
        parse_str(parse_url($url, PHP_URL_QUERY), $params);
        $this->assertSame([
            'client_id' => FakeAuthxi::CLIENT_ID,
            'post_logout_redirect_uri' => 'http://localhost',
            'id_token_hint' => $idToken,
            'state' => 'xyz',
        ], $params);
    }

    public function test_the_post_logout_redirect_is_configurable(): void
    {
        config(['services.authxi.post_logout_redirect' => 'https://app.test/bye']);
        $this->signIn();

        parse_str(parse_url(Authxi::logoutUrl(), PHP_URL_QUERY), $params);
        $this->assertSame('https://app.test/bye', $params['post_logout_redirect_uri']);
    }

    public function test_the_logout_route_ends_both_sessions(): void
    {
        $this->signIn();
        $idToken = Authxi::idToken();

        $response = $this->post('/auth/logout');

        $this->assertStringContainsString('id_token_hint='.$idToken, $response->headers->get('Location'));
        $this->assertGuest();
        $this->assertNull(Authxi::claims());
    }

    public function test_logout_without_an_authxi_session_stays_local(): void
    {
        $this->get('/auth/logout')->assertRedirect('/');
    }
}
