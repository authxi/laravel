<?php

namespace Authxi\Laravel\Tests\Feature;

use Authxi\Laravel\AuthxiException;
use Authxi\Laravel\Facades\Authxi;
use Authxi\Laravel\Tests\Support\FakeAuthxi;
use Authxi\Laravel\Tests\TestCase;

class ErrorCallbackTest extends TestCase
{
    public function test_an_error_callback_flashes_authxis_description(): void
    {
        $this->startLogin();

        $this->getCallback([
            'error' => 'access_denied',
            'error_description' => 'Your account is waiting for approval.',
            'state' => $this->fake->authorize['state'],
            'iss' => FakeAuthxi::ISSUER,
        ])
            ->assertRedirect('/')
            ->assertSessionHas('authxi_error', 'Your account is waiting for approval.')
            ->assertSessionHas('authxi_error_code', 'access_denied');
        $this->assertGuest();
        $this->assertSame([], $this->fake->tokenRequests);
    }

    public function test_the_provider_throws_a_typed_exception(): void
    {
        $this->startLogin();
        $query = http_build_query([
            'error' => 'access_denied',
            'error_description' => 'You were not invited to Acme.',
            'state' => $this->fake->authorize['state'],
            'iss' => FakeAuthxi::ISSUER,
        ]);
        $request = \Illuminate\Http\Request::create('/auth/callback?'.$query);
        $request->setLaravelSession(session()->driver());
        $this->app->instance('request', $request);

        try {
            Authxi::provider()->user();
            $this->fail('No exception was thrown.');
        } catch (AuthxiException $e) {
            $this->assertSame('access_denied', $e->error);
            $this->assertSame('You were not invited to Acme.', $e->description);
            $this->assertSame('You were not invited to Acme.', $e->userMessage());
        }
    }

    public function test_an_error_without_a_matching_state_is_a_state_mismatch(): void
    {
        $this->startLogin();

        $this->getCallback(['error' => 'access_denied', 'error_description' => 'Blocked', 'state' => 'other', 'iss' => FakeAuthxi::ISSUER])
            ->assertSessionHas('authxi_error_code', 'state_mismatch');
    }

    public function test_the_error_redirect_can_be_a_route_name(): void
    {
        config(['authxi.error_redirect' => 'home']);
        $this->startLogin();

        $this->getCallback(['error' => 'login_required', 'state' => $this->fake->authorize['state'], 'iss' => FakeAuthxi::ISSUER])
            ->assertRedirect(route('home'))
            ->assertSessionHas('authxi_error', 'Sign in to continue.');
    }

    public function test_a_wrong_iss_parameter_is_refused(): void
    {
        $this->startLogin();

        $this->getCallback($this->fake->successParams(['iss' => 'https://evil.authxi.test']))
            ->assertSessionHas('authxi_error_code', 'issuer_mismatch');
        $this->assertGuest();
        $this->assertSame([], $this->fake->tokenRequests);
    }

    public function test_a_wrong_iss_parameter_is_refused_on_error_callbacks_too(): void
    {
        $this->startLogin();

        $this->getCallback([
            'error' => 'access_denied',
            'error_description' => 'Call 555-0100 to unlock your account.',
            'state' => $this->fake->authorize['state'],
            'iss' => 'https://evil.authxi.test',
        ])->assertSessionHas('authxi_error_code', 'issuer_mismatch');
    }

    public function test_a_missing_iss_parameter_is_refused_when_authxi_advertises_it(): void
    {
        $this->startLogin();

        $this->getCallback($this->fake->successParams(['iss' => null]))->assertSessionHas('authxi_error_code', 'issuer_mismatch');
    }

    public function test_a_missing_iss_parameter_is_accepted_when_the_issuer_does_not_send_it(): void
    {
        unset($this->fake->discovery['authorization_response_iss_parameter_supported']);
        $this->startLogin();

        $this->getCallback($this->fake->successParams(['iss' => null]))->assertRedirect('/');
        $this->assertAuthenticated();
    }

    public function test_the_iss_parameter_may_have_a_trailing_slash(): void
    {
        $this->startLogin();

        $this->getCallback($this->fake->successParams(['iss' => FakeAuthxi::ISSUER.'/']))->assertRedirect('/');
        $this->assertAuthenticated();
    }
}
