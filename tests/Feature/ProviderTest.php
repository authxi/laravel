<?php

namespace Authxi\Laravel\Tests\Feature;

use Authxi\Laravel\AuthxiException;
use Authxi\Laravel\AuthxiProvider;
use Authxi\Laravel\AuthxiUser;
use Authxi\Laravel\Facades\Authxi;
use Authxi\Laravel\Tests\Support\FakeAuthxi;
use Authxi\Laravel\Tests\TestCase;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Route;
use Illuminate\Testing\TestResponse;

/** `Authxi::provider()` in an app's own login and callback controller, with the package routes off. */
class ProviderTest extends TestCase
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);
        $app['config']->set('services.authxi.redirect', '/my/callback');
    }

    protected function defineRoutes($router): void
    {
        parent::defineRoutes($router);
        Route::middleware('web')->get('/my/login', fn () => Authxi::provider()->redirect());
        Route::middleware('web')->get('/my/callback', function () {
            try {
                $user = Authxi::provider()->user();
            } catch (AuthxiException $e) {
                return response()->json(['error' => $e->error, 'message' => $e->getMessage()], 400);
            }

            return response()->json([
                'class' => $user::class,
                'id' => $user->getId(),
                'nickname' => $user->getNickname(),
                'email' => $user->getEmail(),
                'name' => $user->getName(),
                'avatar' => $user->getAvatar(),
                'hd' => $user->hostedDomain(),
                'amr' => $user->amr(),
                'acr' => $user->acr(),
                'mfa_time' => $user->mfaTime(),
                'verified' => $user->verifiedWithin(60),
                'email_verified' => $user->emailVerified(),
                'raw_sub' => $user->getRaw()['sub'],
                'claim_sid' => $user->claim('sid'),
                'token' => $user->token,
                'expires_in' => $user->expiresIn,
                'approved_scopes' => $user->approvedScopes,
                'properties' => [$user->id, $user->name, $user->email, $user->avatar],
                'has_id_token' => $user->getIdToken() !== null,
                'app_metadata' => $user->appMetadata(),
            ]);
        });
    }

    private function myCallback(array $extra = []): TestResponse
    {
        return $this->get('/my/callback?'.http_build_query($this->fake->successParams($extra)));
    }

    private function assertCallbackRefused(string $error, array $extra = []): void
    {
        $this->myCallback($extra)->assertStatus(400)->assertJsonPath('error', $error);
    }

    public function test_an_app_can_use_its_own_controller(): void
    {
        $mfaTime = time();
        $this->fake->claims = ['acr' => 'mfa', 'amr' => ['google', 'mfa', 'hwk'], 'mfa_time' => $mfaTime, 'app_metadata' => ['plan' => 'pro']];

        $this->assertSame('http://localhost/my/callback', $this->startLogin('/my/login')['redirect_uri']);
        $this->myCallback()->assertExactJson([
            'class' => AuthxiUser::class,
            'id' => 'usr_123',
            'nickname' => null,
            'email' => 'sam@x9trader.com',
            'name' => 'Sam Rivera',
            'avatar' => 'https://example.com/sam.png',
            'hd' => 'x9trader.com',
            'amr' => ['google', 'mfa', 'hwk'],
            'acr' => 'mfa',
            'mfa_time' => $mfaTime,
            'verified' => true,
            'email_verified' => true,
            'raw_sub' => 'usr_123',
            'claim_sid' => 'ses_1',
            'token' => 'at_123',
            'expires_in' => 3600,
            'approved_scopes' => ['openid', 'email', 'profile'],
            'properties' => ['usr_123', 'Sam Rivera', 'sam@x9trader.com', 'https://example.com/sam.png'],
            'has_id_token' => true,
            'app_metadata' => ['plan' => 'pro'],
        ]);
        $this->assertNull(session(AuthxiProvider::SESSION_KEY), 'the transaction is single use');
    }

    public function test_the_user_is_kept_for_the_rest_of_the_request(): void
    {
        $this->startLogin('/my/login');
        Route::middleware('web')->get('/my/twice', function () {
            $provider = Authxi::provider();

            return response()->json(['same' => $provider->user() === $provider->user()]);
        });

        $this->get('/my/twice?'.http_build_query($this->fake->successParams()))->assertExactJson(['same' => true]);
        $this->assertCount(1, $this->fake->tokenRequests);
    }

    public function test_a_forged_state_is_refused(): void
    {
        $this->startLogin('/my/login');

        $this->assertCallbackRefused('state_mismatch', ['state' => 'forged']);
        $this->assertSame([], $this->fake->tokenRequests);
    }

    public function test_a_replayed_state_is_refused(): void
    {
        $this->startLogin('/my/login');
        $this->myCallback()->assertOk();

        $this->assertCallbackRefused('state_mismatch');
    }

    public function test_a_callback_from_another_issuer_is_refused(): void
    {
        $this->startLogin('/my/login');

        $this->assertCallbackRefused('issuer_mismatch', ['iss' => 'https://evil.authxi.test']);
        $this->assertSame([], $this->fake->tokenRequests);
    }

    public function test_a_callback_without_iss_is_refused(): void
    {
        $this->startLogin('/my/login');

        $this->assertCallbackRefused('issuer_mismatch', ['iss' => null]);
    }

    public function test_a_wrong_nonce_is_refused(): void
    {
        $this->startLogin('/my/login');
        $this->fake->claims = ['nonce' => 'another-sign-in'];

        $this->assertCallbackRefused('invalid_token');
    }

    public function test_a_bad_signature_is_refused(): void
    {
        $this->startLogin('/my/login');
        $this->fake->forgeWithKid = 'attacker';

        $this->assertCallbackRefused('invalid_token');
    }

    public function test_a_token_for_another_audience_is_refused(): void
    {
        $this->startLogin('/my/login');
        $this->fake->claims = ['aud' => 'app_other'];

        $this->assertCallbackRefused('invalid_token');
    }

    public function test_an_expired_token_is_refused(): void
    {
        $this->startLogin('/my/login');
        $this->fake->claims = ['iat' => time() - 900, 'exp' => time() - 600];

        $this->assertCallbackRefused('invalid_token');
    }

    public function test_the_pkce_verifier_must_match_the_challenge(): void
    {
        $this->startLogin('/my/login');
        $this->fake->authorize['code_challenge'] = 'another-challenge';

        $this->assertCallbackRefused('invalid_grant');
    }

    public function test_client_secret_basic_is_the_default(): void
    {
        $this->startLogin('/my/login');
        $this->myCallback()->assertOk();

        $request = $this->fake->tokenRequests[0];
        $expected = 'Basic '.base64_encode(urlencode(FakeAuthxi::CLIENT_ID).':'.urlencode(FakeAuthxi::CLIENT_SECRET));
        $this->assertSame($expected, $request->header('Authorization')[0]);
        $this->assertSame('application/x-www-form-urlencoded', $request->header('Content-Type')[0]);
        $this->assertArrayNotHasKey('client_id', $request->data());
        $this->assertArrayNotHasKey('client_secret', $request->data());
        $this->assertSame('http://localhost/my/callback', $request['redirect_uri']);
    }

    public function test_client_secret_post_sends_the_credentials_in_the_body(): void
    {
        config(['authxi.token_auth_method' => 'client_secret_post']);
        $this->startLogin('/my/login');
        $this->myCallback()->assertOk();

        $request = $this->fake->tokenRequests[0];
        $this->assertSame([], $request->header('Authorization'));
        $this->assertSame(FakeAuthxi::CLIENT_ID, $request['client_id']);
        $this->assertSame(FakeAuthxi::CLIENT_SECRET, $request['client_secret']);
    }

    public function test_without_a_secret_only_the_client_id_and_pkce_are_sent(): void
    {
        config(['services.authxi.client_secret' => null, 'authxi.client_secret' => null]);
        $this->startLogin('/my/login');
        $this->myCallback()->assertOk();

        $request = $this->fake->tokenRequests[0];
        $this->assertSame([], $request->header('Authorization'));
        $this->assertSame(FakeAuthxi::CLIENT_ID, $request['client_id']);
        $this->assertArrayNotHasKey('client_secret', $request->data());
        $this->assertNotEmpty($request['code_verifier']);
    }

    public function test_scopes_and_the_redirect_url_can_be_changed(): void
    {
        $this->get('/');
        $provider = Authxi::provider()->scopes(['offline', 'email'])->redirectUrl('https://app.test/other/callback');
        $this->assertSame(['openid', 'email', 'profile', 'offline'], $provider->getScopes());

        $params = $this->fake->authorized($provider->redirect()->getTargetUrl());
        $this->assertSame('openid email profile offline', $params['scope']);
        $this->assertSame('https://app.test/other/callback', $params['redirect_uri']);

        $params = $this->fake->authorized(Authxi::provider()->setScopes('openid')->redirect()->getTargetUrl());
        $this->assertSame('openid', $params['scope']);
    }

    public function test_scopes_come_from_the_config(): void
    {
        config(['authxi.scopes' => ['openid', 'email']]);

        $this->assertSame('openid email', $this->startLogin('/my/login')['scope']);
    }

    public function test_stateless_mode_is_refused(): void
    {
        $this->expectException(\LogicException::class);
        Authxi::provider()->stateless();
    }

    public function test_user_from_token_reads_userinfo(): void
    {
        Http::fake([FakeAuthxi::ISSUER.'/userinfo' => Http::response(['sub' => 'usr_123', 'email' => 'sam@x9trader.com', 'name' => 'Sam Rivera'])]);

        $user = Authxi::provider()->userFromToken('at_123');

        $this->assertSame('usr_123', $user->getId());
        $this->assertSame('sam@x9trader.com', $user->getEmail());
        $this->assertSame('at_123', $user->token);
        $this->assertNull($user->getIdToken());
        Http::assertSent(fn ($request) => $request->url() === FakeAuthxi::ISSUER.'/userinfo'
            && $request->header('Authorization')[0] === 'Bearer at_123');
    }

    public function test_user_from_token_refuses_a_rejected_token(): void
    {
        Http::fake([FakeAuthxi::ISSUER.'/userinfo' => Http::response(['error' => 'invalid_token'], 401)]);

        try {
            Authxi::provider()->userFromToken('at_bad');
            $this->fail('The token was accepted.');
        } catch (AuthxiException $e) {
            $this->assertSame('userinfo_failed', $e->error);
        }
    }

    public function test_a_user_can_be_built_by_hand_for_tests(): void
    {
        $user = (new AuthxiUser)->setRaw(['sub' => 'usr_9', 'email_verified' => true, 'hd' => 'acme.com'])
            ->map(['id' => 'usr_9', 'name' => 'Ada', 'email' => 'ada@acme.com', 'unknown' => 'ignored'])
            ->setIdToken('test-id-token');

        $this->assertSame('usr_9', $user->getId());
        $this->assertSame('Ada', $user->getName());
        $this->assertSame('ada@acme.com', $user->getEmail());
        $this->assertNull($user->getAvatar());
        $this->assertTrue($user->emailVerified());
        $this->assertSame('acme.com', $user->hostedDomain());
        $this->assertSame('test-id-token', $user->getIdToken());
        $this->assertFalse(property_exists($user, 'unknown'));
    }
}
