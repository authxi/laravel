<?php

namespace Authxi\Laravel\Tests\Feature;

use Authxi\Laravel\AuthxiException;
use Authxi\Laravel\Facades\Authxi;
use Authxi\Laravel\Tests\TestCase;
use PHPUnit\Framework\Attributes\DataProvider;

class ReturnToFlowTest extends TestCase
{
    public static function unsafe(): array
    {
        return [['https://evil.com/billing'], ['//evil.com'], ['/\\evil.com'], ['http:/evil.com']];
    }

    #[DataProvider('unsafe')]
    public function test_login_refuses_an_unsafe_return_to(string $returnTo): void
    {
        $this->get('/');

        try {
            Authxi::login($returnTo);
            $this->fail('An unsafe returnTo was accepted.');
        } catch (AuthxiException $e) {
            $this->assertSame('invalid_return_to', $e->error);
        }
    }

    #[DataProvider('unsafe')]
    public function test_the_login_route_ignores_an_unsafe_return_to(string $returnTo): void
    {
        $this->signIn('/auth/login?returnTo='.urlencode($returnTo))->assertRedirect('http://localhost');
    }

    public function test_the_intended_url_from_the_auth_middleware_is_used(): void
    {
        $this->get('/billing?tab=due')->assertRedirect('/billing'); // the test app's "login" route
        $this->assertSame('http://localhost/billing?tab=due', session('url.intended'));

        $this->signIn()->assertRedirect('http://localhost/billing?tab=due');
    }

    public function test_an_intended_url_on_another_origin_is_dropped(): void
    {
        $this->get('/');
        session()->put('url.intended', 'https://evil.com/billing');

        $this->signIn()->assertRedirect('http://localhost');
    }

    public function test_an_intended_url_changed_during_sign_in_is_checked_again(): void
    {
        $this->startLogin('/auth/login?returnTo=/billing');
        session()->put('url.intended', '//evil.com');

        $this->getCallback($this->fake->successParams())->assertRedirect('http://localhost');
    }

    public function test_home_is_the_default(): void
    {
        config(['authxi.home' => '/dashboard']);

        $this->signIn()->assertRedirect('/dashboard');
    }
}
