<?php

namespace Authxi\Laravel;

use Authxi\Laravel\Http\Middleware\EnsureRecentlyVerified;
use Illuminate\Support\ServiceProvider;
use Laravel\Socialite\Contracts\Factory as SocialiteFactory;

class AuthxiServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__.'/../config/authxi.php', 'authxi');
        $this->app->singleton(Authxi::class, fn ($app) => new Authxi($app));
        $this->app->alias(Authxi::class, 'authxi');
    }

    public function boot(): void
    {
        $this->callAfterResolving(SocialiteFactory::class, function ($socialite, $app) {
            if (method_exists($socialite, 'extend')) {
                $socialite->extend('authxi', fn () => $app->make(Authxi::class)->provider());
            }
        });

        $this->app['router']->aliasMiddleware('authxi.verified', EnsureRecentlyVerified::class);

        if ($this->app['config']->get('authxi.routes.enabled', true)) {
            $this->loadRoutesFrom(__DIR__.'/../routes/authxi.php');
        }

        if ($this->app->runningInConsole()) {
            $this->publishes([__DIR__.'/../config/authxi.php' => config_path('authxi.php')], 'authxi-config');
            $this->publishes([
                __DIR__.'/../database/migrations/add_authxi_id_to_users_table.php.stub' => database_path('migrations/'.date('Y_m_d_His').'_add_authxi_id_to_users_table.php'),
            ], 'authxi-migrations');
        }
    }
}
