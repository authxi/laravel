<?php

namespace Authxi\Laravel\Tests\Feature;

use Authxi\Laravel\Facades\Authxi;
use Authxi\Laravel\Socialite\AuthxiUser;
use Authxi\Laravel\Tests\Support\User;
use Authxi\Laravel\Tests\TestCase;

class UserResolutionTest extends TestCase
{
    public function test_a_new_user_is_created(): void
    {
        $this->signIn();

        $user = User::sole();
        $this->assertSame('usr_123', $user->authxi_id);
        $this->assertSame('sam@x9trader.com', $user->email);
        $this->assertNotEmpty($user->password);
    }

    public function test_a_linked_user_is_found_and_updated(): void
    {
        $existing = User::create(['authxi_id' => 'usr_123', 'name' => 'Old Name', 'email' => 'old@x9trader.com', 'password' => 'x']);

        $this->signIn();

        $this->assertAuthenticatedAs($existing);
        $existing->refresh();
        $this->assertSame('Sam Rivera', $existing->name);
        $this->assertSame('sam@x9trader.com', $existing->email);
        $this->assertSame(1, User::count());
    }

    public function test_an_unlinked_user_with_the_same_verified_email_is_linked(): void
    {
        $existing = User::create(['name' => 'Sam', 'email' => 'sam@x9trader.com', 'password' => 'x']);

        $this->signIn();

        $this->assertAuthenticatedAs($existing);
        $this->assertSame('usr_123', $existing->refresh()->authxi_id);
    }

    public function test_an_unverified_email_does_not_link_an_account(): void
    {
        User::create(['name' => 'Sam', 'email' => 'sam@x9trader.com', 'password' => 'x']);
        $this->fake->claims = ['email_verified' => false];

        $this->signIn()->assertSessionHas('authxi_error_code', 'user_conflict');
        $this->assertGuest();
        $this->assertNull(User::sole()->authxi_id);
    }

    public function test_a_user_linked_to_another_authxi_id_is_not_taken_over(): void
    {
        User::create(['authxi_id' => 'usr_other', 'name' => 'Sam', 'email' => 'sam@x9trader.com', 'password' => 'x']);

        $this->signIn()->assertSessionHas('authxi_error_code', 'user_conflict');
        $this->assertGuest();
    }

    public function test_a_custom_resolver_replaces_the_default(): void
    {
        $seen = null;
        Authxi::resolveUsersUsing(function (AuthxiUser $authxi) use (&$seen) {
            $seen = $authxi;

            return User::create(['name' => 'Custom', 'email' => 'custom@example.com', 'password' => 'x']);
        });

        $this->signIn();

        $this->assertSame('usr_123', $seen->getId());
        $this->assertSame('Custom', auth()->user()->name);
    }

    public function test_a_resolver_returning_null_refuses_the_sign_in(): void
    {
        Authxi::resolveUsersUsing(fn () => null);

        $this->signIn()
            ->assertSessionHas('authxi_error_code', 'access_denied')
            ->assertSessionHas('authxi_error', 'This account has no access to this app.');
        $this->assertGuest();
    }

    public function test_a_resolver_class_can_be_configured(): void
    {
        config(['authxi.user_resolver' => FirstUserResolver::class]);
        $first = User::create(['name' => 'First', 'email' => 'first@example.com', 'password' => 'x']);

        $this->signIn();

        $this->assertAuthenticatedAs($first);
    }
}

class FirstUserResolver
{
    public function __invoke(AuthxiUser $user): ?User
    {
        return User::first();
    }
}
