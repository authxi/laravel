<?php

namespace Authxi\Laravel\Tests;

use Authxi\Laravel\AuthxiServiceProvider;
use Authxi\Laravel\Tests\Support\FakeAuthxi;
use Authxi\Laravel\Tests\Support\User;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use Illuminate\Testing\TestResponse;
use Laravel\Socialite\SocialiteServiceProvider;
use Orchestra\Testbench\TestCase as Orchestra;

abstract class TestCase extends Orchestra
{
    protected FakeAuthxi $fake;

    /** Serve authxi through Http::fake. The live tests turn it off. */
    protected bool $fakeAuthxi = true;

    protected function setUp(): void
    {
        parent::setUp();
        $this->fake = new FakeAuthxi;
        if ($this->fakeAuthxi) {
            $this->fake->install();
        }
    }

    protected function getPackageProviders($app): array
    {
        return [SocialiteServiceProvider::class, AuthxiServiceProvider::class];
    }

    protected function defineEnvironment($app): void
    {
        $app['config']->set('app.key', 'base64:'.base64_encode(str_repeat('k', 32)));
        $app['config']->set('database.default', 'testing');
        $app['config']->set('cache.default', 'array');
        $app['config']->set('session.driver', 'array');
        $app['config']->set('auth.providers.users.model', User::class);
        $app['config']->set('services.authxi', [
            'issuer' => FakeAuthxi::ISSUER.'/',
            'client_id' => FakeAuthxi::CLIENT_ID,
            'client_secret' => FakeAuthxi::CLIENT_SECRET,
            'redirect' => '/auth/callback',
        ]);
    }

    protected function defineDatabaseMigrations(): void
    {
        Schema::create('users', function (Blueprint $table) {
            $table->id();
            $table->string('name');
            $table->string('email')->unique();
            $table->string('password');
            $table->rememberToken();
            $table->timestamps();
        });
        (require __DIR__.'/../database/migrations/add_authxi_id_to_users_table.php.stub')->up();
    }

    protected function defineRoutes($router): void
    {
        Route::middleware('web')->group(function () {
            Route::get('/', fn () => 'home')->name('home');
            Route::get('/billing', fn () => 'billing')->middleware('auth')->name('login');
            Route::get('/payouts', fn () => 'payouts')->middleware('authxi.verified:300,Change payout account');
            Route::post('/payouts', fn () => 'paid')->middleware('authxi.verified:300');
        });
    }

    /** Follows GET /auth/login (or `$uri`) and records the /authorize parameters on the fake. */
    protected function startLogin(string $uri = '/auth/login'): array
    {
        $response = $this->get($uri);
        $response->assertRedirect();

        return $this->fake->authorized($response->headers->get('Location'));
    }

    protected function getCallback(array $params): TestResponse
    {
        return $this->get('/auth/callback?'.http_build_query($params));
    }

    /** A full sign-in. Returns the callback response. */
    protected function signIn(string $uri = '/auth/login', array $extra = []): TestResponse
    {
        $this->startLogin($uri);

        return $this->getCallback($this->fake->successParams($extra));
    }

    protected function https(): static
    {
        return $this->withServerVariables(['HTTPS' => 'on', 'HTTP_HOST' => 'app.test']);
    }
}
