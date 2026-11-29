<?php

use Crlcu\AuthLog\KnownAccounts\KnownAccount;
use Crlcu\AuthLog\Models\AuthEvent;
use Crlcu\AuthLog\Models\Device;
use Crlcu\AuthLog\Tests\Fixtures\User;
use Crlcu\AuthLog\Tests\TestCase;

/**
 * Sign the user in and return only the device cookie, as a browser that
 * signed out (or whose session ended) still holds it.
 *
 * @param  array<string, string>  $cookies
 * @return array<string, string>
 */
function deviceCookieAfterSigningIn(TestCase $test, User $user, array $cookies = []): array
{
    $name = config('auth-log.cookie.name');

    return [$name => keptCookies(signInFrom($test, $user, $cookies), $cookies)[$name]];
}

/**
 * Pick the account from the login page's list and return the cookies the
 * browser holds afterwards, for the page that follows.
 *
 * @param  array<string, string>  $cookies
 * @return array<string, string>
 */
function chooseKnownAccount(TestCase $test, Device $device, array $cookies): array
{
    $response = revisit($test, $cookies)->post(route('known-accounts.store'), ['account' => (new KnownAccount($device))->reference()]);

    $response->assertRedirect(route('login'));

    return keptCookies($response, $cookies);
}

it('lists the accounts that signed in on this browser, with their emails masked', function () {
    $andrei = User::factory()->create(['email' => 'andrei@example.com']);
    $maria = User::factory()->create(['email' => 'maria@example.com']);
    $cookies = deviceCookieAfterSigningIn($this, $andrei);
    $this->travel(1)->minute();
    $cookies = deviceCookieAfterSigningIn($this, $maria, $cookies);

    $page = revisit($this, $cookies)->get(route('login'));

    $page->assertJson(['accounts' => ['ma****@example.com', 'an****@example.com'], 'chosen' => null, 'shows_form' => false]);
});

it('shows the usual form to a browser that never signed in', function () {
    User::factory()->create();

    revisit($this)->get(route('login'))->assertJson(['accounts' => [], 'chosen' => null, 'shows_form' => true]);
});

it('shows the usual form when asked for another account', function () {
    $cookies = deviceCookieAfterSigningIn($this, User::factory()->create());

    $response = revisit($this, $cookies)->post(route('known-accounts.another'));

    revisit($this, keptCookies($response, $cookies))->get(route('login'))->assertJson(['accounts' => [], 'chosen' => null, 'shows_form' => true]);
});

it('goes straight to the only account this browser knows', function () {
    $cookies = deviceCookieAfterSigningIn($this, User::factory()->create(['email' => 'andrei@example.com']));

    revisit($this, $cookies)->get(route('login'))->assertJson(['chosen' => 'andrei@example.com', 'has_other_accounts' => false]);
});

it('asks only for the password of the account chosen among several', function () {
    $andrei = User::factory()->create(['email' => 'andrei@example.com']);
    $cookies = deviceCookieAfterSigningIn($this, $andrei);
    $cookies = deviceCookieAfterSigningIn($this, User::factory()->create(), $cookies);

    $cookies = chooseKnownAccount($this, $andrei->devices()->sole(), $cookies);

    revisit($this, $cookies)->get(route('login'))->assertJson(['accounts' => [], 'chosen' => 'andrei@example.com', 'has_other_accounts' => true]);
});

it('keeps the account chosen after a wrong password', function () {
    $andrei = User::factory()->create(['email' => 'andrei@example.com']);
    $cookies = deviceCookieAfterSigningIn($this, $andrei);
    $cookies = deviceCookieAfterSigningIn($this, User::factory()->create(), $cookies);

    $response = revisit($this, $cookies)->from(route('login'))->post(route('login.store'), ['email' => 'andrei@example.com', 'password' => 'wrong-password']);

    revisit($this, keptCookies($response, $cookies))->get(route('login'))->assertJson(['chosen' => 'andrei@example.com']);
});

it('does not let a browser choose an account that never signed in on it', function () {
    $user = User::factory()->create();
    deviceCookieAfterSigningIn($this, $user);

    $cookies = chooseKnownAccount($this, $user->devices()->sole(), []);

    revisit($this, $cookies)->get(route('login'))->assertJson(['accounts' => [], 'chosen' => null, 'shows_form' => true]);
});

it('leaves out a device still waiting for its emailed code', function () {
    $user = User::factory()->create();
    AuthEvent::factory()->failed()->count(5)->for($user, 'authenticatable')->create();

    $cookies = deviceCookieAfterSigningIn($this, $user);

    revisit($this, $cookies)->get(route('login'))->assertJson(['accounts' => [], 'chosen' => null]);
});

it('takes an account off the list until it signs in again', function () {
    $user = User::factory()->create(['email' => 'andrei@example.com']);
    $cookies = deviceCookieAfterSigningIn($this, $user);
    $device = $user->devices()->sole();

    revisit($this, $cookies)->delete(route('known-accounts.destroy'), ['account' => (new KnownAccount($device))->reference()])
        ->assertRedirect(route('login'));
    $afterForgetting = revisit($this, $cookies)->get(route('login'))->json('chosen');
    $cookies = deviceCookieAfterSigningIn($this, $user, $cookies);
    $afterSigningInAgain = revisit($this, $cookies)->get(route('login'))->json('chosen');

    expect($afterForgetting)->toBeNull()
        ->and($afterSigningInAgain)->toBe('andrei@example.com');
});

it('does not let another browser take an account off the list', function () {
    $user = User::factory()->create();
    deviceCookieAfterSigningIn($this, $user);
    $device = $user->devices()->sole();

    revisit($this)->delete(route('known-accounts.destroy'), ['account' => (new KnownAccount($device))->reference()])
        ->assertRedirect(route('login'));

    expect($device->refresh()->forgotten_at)->toBeNull();
});

it('ignores a made-up account reference', function () {
    $user = User::factory()->create();
    $cookies = deviceCookieAfterSigningIn($this, $user);
    $device = $user->devices()->sole();

    revisit($this, $cookies)->delete(route('known-accounts.destroy'), ['account' => (string) $device->getKey()])
        ->assertRedirect(route('login'));
    revisit($this, $cookies)->post(route('known-accounts.store'), ['account' => 'not-a-reference'])
        ->assertRedirect(route('login'));

    expect($device->refresh()->forgotten_at)->toBeNull();
});
