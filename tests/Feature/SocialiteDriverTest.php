<?php

namespace Authxi\Laravel\Tests\Feature;

use Authxi\Laravel\Socialite\AuthxiProvider;
use Authxi\Laravel\Socialite\AuthxiUser;
use Authxi\Laravel\Tests\TestCase;
use Illuminate\Support\Facades\Route;
use Laravel\Socialite\Facades\Socialite;

class SocialiteDriverTest extends TestCase
{
    public function test_the_driver_is_registered(): void
    {
        $this->assertInstanceOf(AuthxiProvider::class, Socialite::driver('authxi'));
    }

    public function test_an_app_can_use_its_own_controller_with_socialite(): void
    {
        config(['services.authxi.redirect' => '/my/callback']);
        Route::middleware('web')->get('/my/login', fn () => Socialite::driver('authxi')->redirect());
        Route::middleware('web')->get('/my/callback', function () {
            $user = Socialite::driver('authxi')->user();

            return response()->json([
                'class' => $user::class,
                'id' => $user->getId(),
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
                'token' => $user->token,
                'has_id_token' => $user->getIdToken() !== null,
                'app_metadata' => $user->appMetadata(),
            ]);
        });
        $mfaTime = time();
        $this->fake->claims = ['acr' => 'mfa', 'amr' => ['google', 'mfa', 'hwk'], 'mfa_time' => $mfaTime, 'app_metadata' => ['plan' => 'pro']];

        $this->assertSame('http://localhost/my/callback', $this->startLogin('/my/login')['redirect_uri']);
        $this->get('/my/callback?'.http_build_query($this->fake->successParams()))->assertExactJson([
            'class' => AuthxiUser::class,
            'id' => 'usr_123',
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
            'token' => 'at_123',
            'has_id_token' => true,
            'app_metadata' => ['plan' => 'pro'],
        ]);
    }

    public function test_stateless_mode_is_refused(): void
    {
        $this->expectException(\LogicException::class);
        Socialite::driver('authxi')->stateless();
    }
}
