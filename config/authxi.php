<?php

return [

    // Client settings. Values in config('services.authxi') take precedence over these.
    'issuer' => env('AUTHXI_ISSUER'),
    'client_id' => env('AUTHXI_CLIENT_ID'),
    'client_secret' => env('AUTHXI_CLIENT_SECRET'),
    // Registered callback URL. A path such as "/auth/callback" is made absolute with APP_URL. Default: the package route.
    'redirect' => env('AUTHXI_REDIRECT_URI'),
    // Registered URL authxi returns to after sign-out. Default: the site root.
    'post_logout_redirect' => env('AUTHXI_POST_LOGOUT_REDIRECT_URI'),
    // client_secret_basic or client_secret_post. Without a secret, the client id is sent alone (PKCE only).
    'token_auth_method' => env('AUTHXI_TOKEN_AUTH_METHOD', 'client_secret_basic'),
    'scopes' => ['openid', 'email', 'profile'],

    // GET /auth/login, GET /auth/callback and GET or POST /auth/logout.
    'routes' => [
        'enabled' => env('AUTHXI_ROUTES', true),
        'prefix' => 'auth',
        'middleware' => ['web'],
    ],

    // Where users land after sign-in when there is no intended page, and after a local sign-out. A path or a route name.
    'home' => '/',
    // Where a failed sign-in goes, with the message in session('authxi_error'). A path or a route name.
    'error_redirect' => '/',

    // The guard to sign users in to. Null uses the default guard.
    'guard' => null,
    'remember' => false,

    // The default resolver finds users of this model by user_id_column. Null uses the guard's provider model.
    'user_model' => null,
    'user_id_column' => 'authxi_id',
    // An invokable class that takes an AuthxiUser and returns the user to sign in, or null to refuse.
    'user_resolver' => null,

    // Discovery and signing keys are cached in this store (null: the default store), for these many seconds.
    'cache_store' => null,
    'discovery_ttl' => 3600,
    'jwks_ttl' => 600,
    // Clock skew allowed on exp and iat, in seconds.
    'leeway' => 60,
    'http_timeout' => 10,

];
