<?php

namespace Authxi\Laravel\Facades;

use Illuminate\Support\Facades\Facade;

/**
 * @method static \Illuminate\Http\RedirectResponse login(?string $returnTo = null, array $options = [])
 * @method static \Illuminate\Http\RedirectResponse stepUp(?string $reason = null, ?string $returnTo = null, ?int $maxAge = null)
 * @method static bool verifiedWithin(int $seconds)
 * @method static array|null claims()
 * @method static string|null idToken()
 * @method static string logoutUrl(?string $state = null, ?string $idToken = null)
 * @method static array verifyIdToken(string $token, ?string $nonce = null, ?int $maxAge = null)
 * @method static void resolveUsersUsing(callable $resolver)
 * @method static \Illuminate\Contracts\Auth\Authenticatable resolveUser(\Authxi\Laravel\Socialite\AuthxiUser $user)
 * @method static void storeSession(\Authxi\Laravel\Socialite\AuthxiUser $user)
 * @method static void forgetSession()
 * @method static \Authxi\Laravel\Socialite\AuthxiProvider provider()
 * @method static \Authxi\Laravel\Oidc\Discovery discovery()
 * @method static string|null safeReturnTo(mixed $value)
 *
 * @see \Authxi\Laravel\Authxi
 */
class Authxi extends Facade
{
    protected static function getFacadeAccessor(): string
    {
        return \Authxi\Laravel\Authxi::class;
    }
}
