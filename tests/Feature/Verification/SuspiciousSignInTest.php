<?php

use Crlcu\AuthLog\AuthLog;
use Crlcu\AuthLog\Enums\AuthEventType;
use Crlcu\AuthLog\Events\NewDeviceSignedIn;
use Crlcu\AuthLog\Events\VerificationCodeIssued;
use Crlcu\AuthLog\Models\AuthEvent;
use Crlcu\AuthLog\Models\Device;
use Crlcu\AuthLog\Tests\Fixtures\User;
use Crlcu\AuthLog\Tests\TestCase;
use Illuminate\Support\Facades\Event;

/**
 * Sign in right after five wrong passwords, so the device has to enter the
 * emailed code. Returns the browser's cookies and the code.
 *
 * @return array{0: array<string, string>, 1: string}
 */
function signInSuspiciously(TestCase $test, User $user): array
{
    AuthEvent::factory()->failed()->count(5)->for($user, 'authenticatable')->create();

    $cookies = keptCookies(signInFrom($test, $user));

    return [$cookies, latestSignInCode()];
}

/**
 * The code in the last VerificationCodeIssued event, which the app emails.
 */
function latestSignInCode(): string
{
    return Event::dispatched(VerificationCodeIssued::class)->last()[0]->code;
}

beforeEach(function () {
    Event::fake([VerificationCodeIssued::class, NewDeviceSignedIn::class]);
});

afterEach(function () {
    AuthLog::skipVerificationWhen(null);
});

it('asks for an emailed code after a sign-in that follows many wrong passwords', function () {
    $user = User::factory()->create();

    [$cookies] = signInSuspiciously($this, $user);
    $response = revisit($this, $cookies)->get(route('account'));

    $response->assertRedirect(route('device-verification.show'));
    $signIn = AuthEvent::where('type', AuthEventType::Login)->sole();
    expect($signIn->is_suspicious)->toBeTrue()
        ->and($signIn->suspicion_reasons)->toBe(['too_many_failed_attempts'])
        ->and(Device::sole()->isAwaitingVerification())->toBeTrue();
    Event::assertDispatched(VerificationCodeIssued::class, fn (VerificationCodeIssued $event) => $event->user->is($user) && $event->reasons === ['too_many_failed_attempts']);
});

it('asks for a code after a sign-in from a country the user has not signed in from', function () {
    $user = User::factory()->create();
    AuthEvent::factory()->fromCountry('RO')->for($user, 'authenticatable')->create(['created_at' => now()->subWeek()]);

    signInFrom($this, $user, headers: ['CF-IPCountry' => 'NG']);

    expect(Device::sole()->isAwaitingVerification())->toBeTrue()
        ->and(AuthEvent::where('type', AuthEventType::Login)->latest('id')->first()->suspicion_reasons)->toBe(['new_country']);
    Event::assertDispatched(VerificationCodeIssued::class);
    Event::assertNotDispatched(NewDeviceSignedIn::class);
});

it('does not ask users the app says already proved themselves, but flags the sign-in', function () {
    AuthLog::skipVerificationWhen(fn (User $user) => true);
    $user = User::factory()->create();
    AuthEvent::factory()->failed()->count(5)->for($user, 'authenticatable')->create();

    signInFrom($this, $user);

    expect(Device::sole()->isAwaitingVerification())->toBeFalse()
        ->and(AuthEvent::where('type', AuthEventType::Login)->sole()->is_suspicious)->toBeTrue();
    Event::assertNotDispatched(VerificationCodeIssued::class);
});

it('lets the device in with the right code', function () {
    $user = User::factory()->create();
    [$cookies, $code] = signInSuspiciously($this, $user);

    $response = revisit($this, $cookies)->post(route('device-verification.store'), ['code' => $code]);
    $next = revisit($this, $cookies)->get(route('account'));

    $response->assertJson(['result' => 'Verified']);
    $next->assertOk();
    expect(Device::sole()->isAwaitingVerification())->toBeFalse()
        ->and(AuthEvent::where('type', AuthEventType::Verified)->count())->toBe(1);
});

it('rejects a wrong code', function () {
    $user = User::factory()->create();
    [$cookies, $code] = signInSuspiciously($this, $user);

    $response = revisit($this, $cookies)->post(route('device-verification.store'), ['code' => wrongCodeFor($code)]);

    $response->assertJson(['result' => 'Invalid']);
    expect(Device::sole()->isAwaitingVerification())->toBeTrue();
});

it('signs the device out after five wrong codes', function () {
    $user = User::factory()->create();
    [$cookies, $code] = signInSuspiciously($this, $user);

    foreach (range(1, 4) as $attempt) {
        revisit($this, $cookies)->post(route('device-verification.store'), ['code' => wrongCodeFor($code)]);
    }
    $response = revisit($this, $cookies)->post(route('device-verification.store'), ['code' => wrongCodeFor($code)]);
    $afterwards = revisit($this, $cookies)->get(route('account'));

    $response->assertJson(['result' => 'TooManyAttempts']);
    $afterwards->assertRedirect(route('login'));
    expect(Device::sole()->isSignedOut())->toBeTrue();
});

it('keeps counting wrong codes across new codes and new sign-ins', function () {
    $user = User::factory()->create();
    [$cookies, $code] = signInSuspiciously($this, $user);
    foreach (range(1, 3) as $attempt) {
        revisit($this, $cookies)->post(route('device-verification.store'), ['code' => wrongCodeFor($code)]);
    }
    $this->travel(2)->minutes();
    revisit($this, $cookies)->post(route('device-verification.resend'));
    revisit($this, $cookies)->post(route('device-verification.store'), ['code' => wrongCodeFor(latestSignInCode())]);
    $cookies = keptCookies(signInFrom($this, $user, ['device_id' => $cookies['device_id']]), $cookies);

    $fifthWrongCode = revisit($this, $cookies)->post(route('device-verification.store'), ['code' => wrongCodeFor(latestSignInCode())]);

    $fifthWrongCode->assertJson(['result' => 'TooManyAttempts']);
    expect(Device::sole()->isSignedOut())->toBeTrue();
});

it('rejects a code that has expired', function () {
    $user = User::factory()->create();
    [$cookies, $code] = signInSuspiciously($this, $user);
    $this->travel(16)->minutes();

    $response = revisit($this, $cookies)->post(route('device-verification.store'), ['code' => $code]);

    $response->assertJson(['result' => 'Expired']);
});

it('sends a new code, but not twice within a minute', function () {
    $user = User::factory()->create();
    [$cookies] = signInSuspiciously($this, $user);
    $this->travel(2)->minutes();

    $first = revisit($this, $cookies)->post(route('device-verification.resend'));
    $second = revisit($this, $cookies)->post(route('device-verification.resend'));

    $first->assertJson(['sent' => true]);
    $second->assertJson(['sent' => false]);
    Event::assertDispatchedTimes(VerificationCodeIssued::class, 2);
});

it('leaves a device that has nothing to confirm alone', function () {
    $user = User::factory()->create();
    $cookies = keptCookies(signInFrom($this, $user));

    $response = revisit($this, $cookies)->post(route('device-verification.store'), ['code' => '123456']);

    $response->assertJson(['result' => 'Verified']);
    expect(AuthEvent::where('type', AuthEventType::VerificationFailed)->count())->toBe(0);
});
