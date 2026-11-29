<?php

use Crlcu\AuthLog\AuthLog;
use Crlcu\AuthLog\Events\NewDeviceSignedIn;
use Crlcu\AuthLog\Models\AuthEvent;
use Crlcu\AuthLog\Models\Device;
use Crlcu\AuthLog\Tests\Fixtures\User;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;

afterEach(function () {
    AuthLog::ignoreRequestsUsing(null);
});

it('signs a device out on its next request once it was signed out elsewhere', function () {
    $user = User::factory()->create();
    $cookies = keptCookies(signInFrom($this, $user, remember: true));
    Device::sole()->update(['signed_out_at' => now()]);

    $response = revisit($this, $cookies)->get(route('account'));

    $response->assertRedirect(route('login'))->assertSessionHas('status', 'You were signed out of this device.');
    $this->assertGuest();
});

it('keeps a device awaiting its code on the verification page, but lets it log out', function () {
    $user = User::factory()->create();
    $cookies = keptCookies(signInFrom($this, $user));
    Device::sole()->update(['verified_at' => null]);

    $account = revisit($this, $cookies)->get(route('account'));
    $codePage = revisit($this, $cookies)->get(route('device-verification.show'));
    $logout = revisit($this, $cookies)->post(route('logout'));

    $account->assertRedirect(route('device-verification.show'));
    $codePage->assertOk();
    $logout->assertRedirect('/');
});

it('takes on a session from before tracking quietly', function () {
    Event::fake([NewDeviceSignedIn::class]);
    $user = User::factory()->create();
    Device::factory()->for($user, 'authenticatable')->create();

    $response = $this->actingAs($user)->get(route('account'));

    $response->assertOk();
    expect($user->devices()->count())->toBe(2)
        ->and(AuthEvent::count())->toBe(0);
    Event::assertNotDispatched(NewDeviceSignedIn::class);
});

it('updates the last-seen time at most every five minutes', function () {
    $user = User::factory()->create();
    $this->travelTo('2026-10-26 10:00:00');
    $cookies = keptCookies(signInFrom($this, $user));
    revisit($this, $cookies)->get(route('account'));

    $this->travelTo('2026-10-26 10:04:00');
    revisit($this, $cookies)->get(route('account'));
    $afterFourMinutes = Device::sole()->last_seen_at->toDateTimeString();
    $this->travelTo('2026-10-26 10:06:00');
    revisit($this, $cookies)->get(route('account'));

    expect($afterFourMinutes)->toBe('2026-10-26 10:00:00')
        ->and(Device::sole()->last_seen_at->toDateTimeString())->toBe('2026-10-26 10:06:00');
});

it('gives the device the session the sign-in ends up with', function () {
    $user = User::factory()->create();

    signInFrom($this, $user);

    $sessionId = Device::sole()->session_id;
    expect(DB::table('sessions')->where('id', $sessionId)->value('user_id'))->toBe($user->id);
});

it('leaves requests the app ignores alone, such as an admin masquerading', function () {
    $user = User::factory()->create();
    $cookies = keptCookies(signInFrom($this, $user));
    Device::sole()->update(['signed_out_at' => now()]);
    AuthLog::ignoreRequestsUsing(fn (Request $request) => true);

    $response = revisit($this, $cookies)->get(route('account'));

    $response->assertOk();
});
