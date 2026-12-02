<?php

namespace Authxi\Laravel\Tests\Feature;

use Authxi\Laravel\Facades\Authxi;
use Authxi\Laravel\Socialite\AuthxiProvider;
use Authxi\Laravel\Tests\Support\FakeAuthxi;
use Authxi\Laravel\Tests\Support\User;
use Authxi\Laravel\Tests\TestCase;

class CallbackTest extends TestCase
{
    public function test_a_valid_callback_signs_the_user_in(): void
    {
        $this->signIn('/auth/login?returnTo=/billing?tab=due')->assertRedirect('/billing?tab=due');

        $user = User::where('authxi_id', 'usr_123')->firstOrFail();
        $this->assertAuthenticatedAs($user);
        $this->assertSame('Sam Rivera', $user->name);
        $this->assertSame('sam@x9trader.com', $user->email);

        $this->assertSame('usr_123', Authxi::claims()['sub']);
        $this->assertSame('x9trader.com', Authxi::claims()['hd']);
        $this->assertNotNull(Authxi::idToken());
        $this->assertNull(session(AuthxiProvider::SESSION_KEY), 'the transaction is single use');
    }

    public function test_the_token_request_uses_client_secret_basic_and_the_pkce_verifier(): void
    {
        $this->signIn()->assertRedirect('/');

        $request = $this->fake->tokenRequests[0];
        $expected = 'Basic '.base64_encode(urlencode(FakeAuthxi::CLIENT_ID).':'.urlencode(FakeAuthxi::CLIENT_SECRET));
        $this->assertSame($expected, $request->header('Authorization')[0]);
        $this->assertSame('authorization_code', $request['grant_type']);
        $this->assertSame('code-123', $request['code']);
        $this->assertSame('http://localhost/auth/callback', $request['redirect_uri']);
        $this->assertNotEmpty($request['code_verifier']);
        $this->assertArrayNotHasKey('client_secret', $request->data());
    }

    public function test_client_secret_post_sends_the_secret_in_the_body(): void
    {
        config(['authxi.token_auth_method' => 'client_secret_post']);

        $this->signIn()->assertRedirect('/');

        $request = $this->fake->tokenRequests[0];
        $this->assertSame([], $request->header('Authorization'));
        $this->assertSame(FakeAuthxi::CLIENT_ID, $request['client_id']);
        $this->assertSame(FakeAuthxi::CLIENT_SECRET, $request['client_secret']);
    }

    public function test_a_state_mismatch_is_refused(): void
    {
        $this->startLogin();

        $this->getCallback($this->fake->successParams(['state' => 'forged']))
            ->assertRedirect('/')
            ->assertSessionHas('authxi_error_code', 'state_mismatch');
        $this->assertGuest();
        $this->assertSame([], $this->fake->tokenRequests);
    }

    public function test_a_callback_without_a_started_sign_in_is_refused(): void
    {
        $this->getCallback(['code' => 'code-123', 'state' => 'abc', 'iss' => FakeAuthxi::ISSUER])
            ->assertSessionHas('authxi_error_code', 'state_mismatch');
        $this->assertGuest();
    }

    public function test_a_replayed_callback_is_refused(): void
    {
        $this->startLogin();
        $params = $this->fake->successParams();
        $this->getCallback($params)->assertRedirect('/');
        auth()->logout();

        $this->getCallback($params)->assertSessionHas('authxi_error_code', 'state_mismatch');
    }

    public function test_an_expired_transaction_is_refused(): void
    {
        $this->startLogin();
        session()->put(AuthxiProvider::SESSION_KEY.'.created_at', time() - 601);

        $this->getCallback($this->fake->successParams())->assertSessionHas('authxi_error_code', 'state_mismatch');
    }

    public function test_a_request_that_is_not_a_callback_is_refused(): void
    {
        $this->get('/auth/callback')->assertSessionHas('authxi_error_code', 'not_a_callback');
    }

    public function test_a_nonce_mismatch_is_refused(): void
    {
        $this->fake->claims = ['nonce' => 'another-sign-in'];

        $this->assertRefusedToken('The token nonce does not match this sign-in.');
    }

    public function test_a_token_without_nonce_is_refused(): void
    {
        $this->startLogin();
        $this->fake->authorize['nonce'] = null;

        $this->getCallback($this->fake->successParams())->assertSessionHas('authxi_error_code', 'invalid_token');
        $this->assertGuest();
    }

    public function test_a_token_from_another_issuer_is_refused(): void
    {
        $this->fake->claims = ['iss' => 'https://evil.authxi.test'];

        $this->assertRefusedToken('The token was issued by https://evil.authxi.test, expected https://acme.authxi.test.');
    }

    public function test_a_token_for_another_application_is_refused(): void
    {
        $this->fake->claims = ['aud' => 'app_other'];

        $this->assertRefusedToken('The token was issued for a different application.');
    }

    public function test_an_expired_token_is_refused(): void
    {
        $this->fake->claims = ['iat' => time() - 900, 'exp' => time() - 600];

        $this->assertRefusedToken('The ID token has expired.');
    }

    public function test_expiry_within_the_leeway_is_accepted(): void
    {
        $this->fake->claims = ['iat' => time() - 330, 'exp' => time() - 30];

        $this->signIn()->assertRedirect('/');
        $this->assertAuthenticated();
    }

    public function test_a_token_issued_in_the_future_is_refused(): void
    {
        $this->fake->claims = ['iat' => time() + 600, 'exp' => time() + 900];

        $this->assertRefusedToken('The ID token was issued in the future.');
    }

    public function test_alg_none_is_refused(): void
    {
        $this->fake->alg = 'none';

        $this->assertRefusedToken('Unsupported signing algorithm: none.');
    }

    public function test_hs256_is_refused(): void
    {
        $this->fake->alg = 'HS256';

        $this->assertRefusedToken('Unsupported signing algorithm: HS256.');
    }

    public function test_a_bad_signature_is_refused(): void
    {
        $this->fake->forgeWithKid = 'attacker';

        $this->assertRefusedToken('The ID token signature is not valid.');
    }

    public function test_an_unknown_kid_refreshes_the_jwks(): void
    {
        $this->signIn()->assertRedirect('/');
        $this->assertSame(1, $this->fake->jwksRequests);
        auth()->logout();

        // authxi rotates its signing key.
        $this->fake->published['key-2'] = FakeAuthxi::key('key-2');
        $this->fake->signingKid = 'key-2';
        $this->travel(15)->seconds();

        $this->signIn()->assertRedirect('/');
        $this->assertAuthenticated();
        $this->assertSame(2, $this->fake->jwksRequests);
    }

    public function test_unknown_kids_do_not_refetch_the_jwks_more_than_once_per_cooldown(): void
    {
        $this->signIn()->assertRedirect('/');
        auth()->logout();
        $this->fake->signingKid = 'key-unpublished';

        $this->signIn()->assertSessionHas('authxi_error_code', 'invalid_token');
        $this->assertSame(1, $this->fake->jwksRequests);

        $this->travel(15)->seconds();
        $this->signIn()->assertSessionHas('authxi_error_code', 'invalid_token');
        $this->assertSame(2, $this->fake->jwksRequests);
    }

    public function test_token_endpoint_errors_carry_authxis_description(): void
    {
        $this->fake->tokenError = ['error' => 'invalid_grant', 'error_description' => 'The code has expired.'];

        $this->signIn()
            ->assertSessionHas('authxi_error_code', 'invalid_grant')
            ->assertSessionHas('authxi_error', 'The code has expired.');
        $this->assertGuest();
    }

    public function test_a_step_up_without_a_recent_check_is_refused(): void
    {
        $this->signIn()->assertRedirect('/');
        $user = auth()->user();

        $response = Authxi::stepUp('Pay invoice', '/billing');
        $this->fake->authorized($response->getTargetUrl());
        $this->fake->claims = ['acr' => 'mfa', 'mfa_time' => time() - 3600];

        $this->getCallback($this->fake->successParams())->assertSessionHas('authxi_error_code', 'step_up_failed');
        $this->assertAuthenticatedAs($user);
    }

    public function test_a_step_up_with_a_fresh_check_returns_to_the_page(): void
    {
        $this->signIn()->assertRedirect('/');

        $response = Authxi::stepUp('Pay invoice', '/billing?pay=INV-1042');
        $this->fake->authorized($response->getTargetUrl());
        $this->fake->claims = ['acr' => 'mfa', 'amr' => ['google', 'mfa', 'otp'], 'mfa_time' => time()];

        $this->getCallback($this->fake->successParams())->assertRedirect('/billing?pay=INV-1042');
        $this->assertTrue(Authxi::verifiedWithin(300));
    }

    private function assertRefusedToken(string $message): void
    {
        $this->startLogin();
        try {
            app(\Authxi\Laravel\Authxi::class)->verifyIdToken($this->fake->idToken(), $this->fake->authorize['nonce']);
            $this->fail('The token was accepted.');
        } catch (\Authxi\Laravel\AuthxiException $e) {
            $this->assertSame('invalid_token', $e->error);
            $this->assertSame($message, $e->getMessage());
        }

        $this->getCallback($this->fake->successParams())
            ->assertRedirect('/')
            ->assertSessionHas('authxi_error_code', 'invalid_token')
            ->assertSessionHas('authxi_error', 'Sign-in failed. Try again.');
        $this->assertGuest();
        $this->assertSame(0, User::count());
    }
}
