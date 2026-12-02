<?php

namespace Authxi\Laravel\Tests\Feature;

use Authxi\Laravel\Facades\Authxi;
use Authxi\Laravel\Tests\TestCase;

class VerifiedMiddlewareTest extends TestCase
{
    public function test_a_stale_check_redirects_through_step_up(): void
    {
        $this->signIn();

        $response = $this->get('/payouts?account=2');
        $params = $this->fake->authorized($response->headers->get('Location'));

        $this->assertSame('mfa', $params['acr_values']);
        $this->assertSame('300', $params['max_age']);
        $this->assertSame('Change payout account', $params['reason']);
        $this->assertSame('/payouts?account=2', session('url.intended'));
    }

    public function test_a_fresh_check_passes(): void
    {
        $this->fake->claims = ['acr' => 'mfa', 'amr' => ['google', 'mfa', 'otp'], 'mfa_time' => time()];
        $this->signIn();

        $this->get('/payouts')->assertOk()->assertSee('payouts');
    }

    public function test_the_check_goes_stale_after_the_window(): void
    {
        $this->fake->claims = ['acr' => 'mfa', 'mfa_time' => time()];
        $this->signIn();
        $this->assertTrue(Authxi::verifiedWithin(300));

        $this->travel(301)->seconds();

        $this->assertFalse(Authxi::verifiedWithin(300));
        $this->get('/payouts')->assertRedirectContains('acr_values=mfa');
    }

    public function test_the_full_step_up_round_trip_lands_on_the_page(): void
    {
        $this->signIn();
        $this->fake->authorized($this->get('/payouts?account=2')->headers->get('Location'));
        $this->fake->claims = ['acr' => 'mfa', 'mfa_time' => time()];

        $this->getCallback($this->fake->successParams())->assertRedirect('/payouts?account=2');
        $this->get('/payouts?account=2')->assertOk();
    }

    public function test_json_requests_get_a_403(): void
    {
        $this->signIn();

        $this->getJson('/payouts')->assertForbidden()->assertJson(['error' => 'verification_required']);
    }

    public function test_a_post_returns_to_the_previous_page_after_step_up(): void
    {
        $this->signIn();

        $response = $this->from('/billing')->post('/payouts');
        $this->fake->authorized($response->headers->get('Location'));
        $this->assertSame('/billing', session('url.intended'));
    }
}
