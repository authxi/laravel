<?php

namespace Authxi\Laravel;

use Authxi\Laravel\Socialite\AuthxiUser;
use Illuminate\Contracts\Config\Repository as Config;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Str;

/**
 * The default resolver: finds the user by `authxi_id`, else links an unlinked user with the same verified email,
 * else creates one. Name and email are updated from authxi on every sign-in.
 */
class UserResolver
{
    public function __construct(private readonly Config $config) {}

    public function __invoke(AuthxiUser $authxi): Model
    {
        $model = $this->model();
        $column = (string) $this->config->get('authxi.user_id_column', 'authxi_id');
        $email = $authxi->getEmail();

        $user = $model->newQuery()->where($column, $authxi->getId())->first();
        // Link by email only when authxi verified it, or anyone could claim an account by its address.
        if ($user === null && $email !== null && $authxi->emailVerified()) {
            $user = $model->newQuery()->where('email', $email)->whereNull($column)->first();
        }
        $user ??= $model->newInstance();

        $user->forceFill(array_filter([
            $column => $authxi->getId(),
            'email' => $email,
            'name' => $authxi->getName(),
        ], fn ($value) => $value !== null));

        if (! $user->exists) {
            if ($user->getAttribute('name') === null) {
                $user->setAttribute('name', $email ?? 'authxi user');
            }
            if ($this->hasColumn($user, 'password')) {
                // authxi does the sign-in; a random password keeps the NOT NULL column of Laravel's default users table happy.
                $user->setAttribute('password', Hash::make(Str::random(64)));
            }
        }

        if ($email !== null && $user->isDirty('email') && $this->emailTaken($user, $email)) {
            throw new AuthxiException(
                'user_conflict',
                "Another user already has the email {$email}.",
                'This email belongs to another account here. Ask an administrator to link them.',
            );
        }
        $user->save();

        return $user;
    }

    protected function model(): Model
    {
        $class = $this->config->get('authxi.user_model');
        if (! $class) {
            $guard = $this->config->get('authxi.guard') ?: $this->config->get('auth.defaults.guard');
            $provider = $this->config->get("auth.guards.{$guard}.provider");
            $class = $this->config->get("auth.providers.{$provider}.model", 'App\\Models\\User');
        }

        return new $class;
    }

    private function emailTaken(Model $user, string $email): bool
    {
        $query = $user->newQuery()->where('email', $email);
        if ($user->exists) {
            $query->whereKeyNot($user->getKey());
        }

        return $query->exists();
    }

    private function hasColumn(Model $user, string $column): bool
    {
        return $user->getConnection()->getSchemaBuilder()->hasColumn($user->getTable(), $column);
    }
}
