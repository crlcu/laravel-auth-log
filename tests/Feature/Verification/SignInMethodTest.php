<?php

use Crlcu\AuthLog\Codes\OneTimeCodes;
use Crlcu\AuthLog\Enums\AuthEventType;
use Crlcu\AuthLog\Events\NewDeviceSignedIn;
use Crlcu\AuthLog\Events\VerificationCodeIssued;
use Crlcu\AuthLog\Models\AuthEvent;
use Crlcu\AuthLog\Models\Device;
use Crlcu\AuthLog\Models\OneTimeCode;
use Crlcu\AuthLog\Tests\Fixtures\User;
use Crlcu\AuthLog\Tests\TestCase;
use Illuminate\Support\Facades\Event;
use Illuminate\Testing\TestResponse;

/**
 * A sign-in the app names, as its passkey or social login would: it tells
 * the tracker how the next sign-in happens, then signs the user in.
 *
 * @param  array<string, string>  $cookies
 */
function signInVia(TestCase $test, User $user, string $method, bool $verified, array $cookies = []): TestResponse
{
    return revisit($test, $cookies)->post(route('login.via', $method), ['user' => $user->id, 'verified' => $verified]);
}

beforeEach(function () {
    Event::fake([VerificationCodeIssued::class, NewDeviceSignedIn::class]);
});

it('records how the sign-in happened', function () {
    $user = User::factory()->create();

    signInVia($this, $user, 'passkey', verified: true);

    expect(AuthEvent::where('type', AuthEventType::Login)->sole()->method)->toBe('passkey');
});

it('names only the next sign-in', function () {
    $user = User::factory()->create();
    $cookies = keptCookies(signInVia($this, $user, 'passkey', verified: true));
    revisit($this, $cookies)->post(route('logout'));

    signInFrom($this, $user, $cookies);

    expect(AuthEvent::where('type', AuthEventType::Login)->pluck('method')->all())->toBe(['passkey', null]);
});

it('flags a suspicious sign-in by a verified method without asking for a code', function () {
    $user = User::factory()->create();
    AuthEvent::factory()->failed()->count(5)->for($user, 'authenticatable')->create();

    signInVia($this, $user, 'passkey', verified: true);

    $signIn = AuthEvent::where('type', AuthEventType::Login)->sole();
    expect($signIn->is_suspicious)->toBeTrue()
        ->and($signIn->device->isAwaitingVerification())->toBeFalse();
    Event::assertNotDispatched(VerificationCodeIssued::class);
});

it('still asks for a code after a suspicious sign-in by a method that is not verified', function () {
    $user = User::factory()->create();
    AuthEvent::factory()->failed()->count(5)->for($user, 'authenticatable')->create();

    signInVia($this, $user, 'magic-link', verified: false);

    expect(Device::sole()->isAwaitingVerification())->toBeTrue()
        ->and(AuthEvent::where('type', AuthEventType::Login)->sole()->method)->toBe('magic-link');
    Event::assertDispatched(VerificationCodeIssued::class);
});

it('verifies a device waiting for its code and throws the code away', function () {
    $user = User::factory()->create();
    AuthEvent::factory()->failed()->count(5)->for($user, 'authenticatable')->create();
    $cookies = keptCookies(signInFrom($this, $user));
    $device = Device::sole();
    expect($device->isAwaitingVerification())->toBeTrue()
        ->and(OneTimeCode::where('purpose', OneTimeCodes::DEVICE_VERIFICATION)->count())->toBe(1);
    $cookies = keptCookies(revisit($this, $cookies)->post(route('logout')), $cookies);

    signInVia($this, $user, 'passkey', verified: true, cookies: $cookies);

    expect($device->refresh()->isAwaitingVerification())->toBeFalse()
        ->and(OneTimeCode::count())->toBe(0);
});

it('still announces a device the user never signed in from before', function () {
    $user = User::factory()->create();
    Device::factory()->for($user, 'authenticatable')->create();

    signInVia($this, $user, 'passkey', verified: true);

    Event::assertDispatched(NewDeviceSignedIn::class);
});
