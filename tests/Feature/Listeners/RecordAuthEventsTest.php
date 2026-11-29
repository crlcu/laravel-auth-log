<?php

use Crlcu\AuthLog\Enums\AuthEventType;
use Crlcu\AuthLog\Models\AuthEvent;
use Crlcu\AuthLog\Models\Device;
use Crlcu\AuthLog\Tests\Fixtures\User;
use Illuminate\Auth\Events\Lockout;
use Illuminate\Auth\Events\PasswordReset;
use Illuminate\Http\Request;

it('records a wrong password against the account', function () {
    $user = User::factory()->create();

    revisit($this)->post(route('login.store'), ['email' => $user->email, 'password' => 'wrong-password']);

    $event = AuthEvent::sole();
    expect($event->type)->toBe(AuthEventType::Failed)
        ->and($event->authenticatable_id)->toBe($user->id)
        ->and($event->email)->toBe($user->email);
});

it('records a sign-in attempt for an email address with no account', function () {
    revisit($this)->post(route('login.store'), ['email' => 'Nobody@Example.com', 'password' => 'wrong-password']);

    $event = AuthEvent::sole();
    expect($event->type)->toBe(AuthEventType::Failed)
        ->and($event->authenticatable_id)->toBeNull()
        ->and($event->email)->toBe('nobody@example.com');
});

it('flags the wrong password that reaches five in an hour', function () {
    $user = User::factory()->create();
    AuthEvent::factory()->failed()->count(4)->for($user, 'authenticatable')->create();

    revisit($this)->post(route('login.store'), ['email' => $user->email, 'password' => 'wrong-password']);

    $event = AuthEvent::latest('id')->first();
    expect($event->is_suspicious)->toBeTrue()
        ->and($event->suspicion_reasons)->toBe(['too_many_failed_attempts']);
});

it('records a sign-in throttled after too many attempts', function () {
    event(new Lockout(Request::create('/login', 'POST', ['email' => 'Ana@Example.com'])));

    $lockout = AuthEvent::sole();
    expect($lockout->type)->toBe(AuthEventType::Lockout)
        ->and($lockout->email)->toBe('ana@example.com');
});

it('signs every device out when the password is reset', function () {
    $user = User::factory()->create();
    $cookies = keptCookies(signInFrom($this, $user, remember: true));
    unset($cookies[config('session.cookie')]);

    revisit($this);
    event(new PasswordReset($user));
    $response = revisit($this, $cookies)->get(route('account'));

    $response->assertRedirect(route('login'));
    expect(Device::sole()->isSignedOut())->toBeTrue()
        ->and(AuthEvent::where('type', AuthEventType::PasswordReset)->count())->toBe(1);
});
