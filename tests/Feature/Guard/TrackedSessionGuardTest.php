<?php

use Crlcu\AuthLog\Enums\AuthEventType;
use Crlcu\AuthLog\Events\NewDeviceSignedIn;
use Crlcu\AuthLog\Models\AuthEvent;
use Crlcu\AuthLog\Models\Device;
use Crlcu\AuthLog\Tests\Fixtures\User;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Event;

it('records a sign-in against a new device with where it came from', function () {
    $user = User::factory()->create();

    $response = signInFrom($this, $user, headers: ['CF-IPCountry' => 'RO', 'cf-ipcity' => 'Cluj-Napoca']);

    $response->assertRedirect('/account')->assertCookie('device_id');
    $device = Device::sole();
    expect($device->authenticatable_id)->toBe($user->id)
        ->and($device->browser)->toBe('Chrome')
        ->and($device->platform)->toBe('Windows')
        ->and($device->country)->toBe('RO')
        ->and($device->city)->toBe('Cluj-Napoca')
        ->and($device->ip_address)->toBe('127.0.0.1')
        ->and($device->isAwaitingVerification())->toBeFalse();
    $event = AuthEvent::sole();
    expect($event->type)->toBe(AuthEventType::Login)
        ->and($event->device_id)->toBe($device->id)
        ->and($event->is_suspicious)->toBeFalse()
        ->and($event->method)->toBeNull();
});

it('recognises the browser on its next sign-in without announcing a new device', function () {
    Event::fake([NewDeviceSignedIn::class]);
    $user = User::factory()->create();
    $cookies = keptCookies(signInFrom($this, $user));

    signInFrom($this, $user, ['device_id' => $cookies['device_id']]);

    expect(Device::count())->toBe(1)
        ->and(AuthEvent::where('type', AuthEventType::Login)->count())->toBe(2);
    Event::assertNotDispatched(NewDeviceSignedIn::class);
});

it('announces a device the user never signed in from before', function () {
    Event::fake([NewDeviceSignedIn::class]);
    $user = User::factory()->create();
    Device::factory()->for($user, 'authenticatable')->create();

    signInFrom($this, $user, headers: ['CF-IPCountry' => 'RO']);

    $newDevice = Device::latest('id')->first();
    Event::assertDispatched(NewDeviceSignedIn::class, fn (NewDeviceSignedIn $event) => $event->device->is($newDevice) && $event->user->is($user));
});

it('does not announce new devices in the first day after the user first signed in', function () {
    $this->freezeTime();
    Event::fake([NewDeviceSignedIn::class]);
    $user = User::factory()->create();
    Device::factory()->for($user, 'authenticatable')->create(['first_seen_at' => now()->subHours(23)]);

    signInFrom($this, $user);

    Event::assertNotDispatched(NewDeviceSignedIn::class);
});

it('does not announce a new device on a network another of the user\'s devices signed in from lately', function (string $knownIpAddress, string $ipAddress) {
    $this->freezeTime();
    Event::fake([NewDeviceSignedIn::class]);
    $user = User::factory()->create();
    $device = Device::factory()->for($user, 'authenticatable')->create();
    AuthEvent::factory()->for($user, 'authenticatable')->for($device)->create(['ip_address' => $knownIpAddress, 'created_at' => now()->subDays(29)]);

    $this->withServerVariables(['REMOTE_ADDR' => $ipAddress]);
    signInFrom($this, $user);

    Event::assertNotDispatched(NewDeviceSignedIn::class);
})->with([
    'same IPv4 address' => ['203.0.113.7', '203.0.113.7'],
    'another address in the same IPv6 /64' => ['2a02:2f0e:3c01:1400::1', '2a02:2f0e:3c01:1400:4ddc:cfc0:44f1:e1e2'],
]);

it('announces a new device on a network the user has not signed in from lately', function (string $knownIpAddress, int $daysAgo) {
    $this->freezeTime();
    Event::fake([NewDeviceSignedIn::class]);
    $user = User::factory()->create();
    $device = Device::factory()->for($user, 'authenticatable')->create();
    AuthEvent::factory()->for($user, 'authenticatable')->for($device)->create(['ip_address' => $knownIpAddress, 'created_at' => now()->subDays($daysAgo)]);

    $this->withServerVariables(['REMOTE_ADDR' => '2a02:2f0e:3c01:1400::1']);
    signInFrom($this, $user);

    Event::assertDispatched(NewDeviceSignedIn::class);
})->with([
    'another IPv6 /64' => ['2a02:2f0e:3c01:1401::1', 1],
    'the same network over 30 days ago' => ['2a02:2f0e:3c01:1400::1', 31],
]);

it('announces every new device when both checks are turned off', function () {
    config(['auth-log.new_devices.settling_in_hours' => 0, 'auth-log.new_devices.known_network_days' => 0]);
    Event::fake([NewDeviceSignedIn::class]);
    $user = User::factory()->create();
    $device = Device::factory()->for($user, 'authenticatable')->create(['first_seen_at' => now()->subHour()]);
    AuthEvent::factory()->for($user, 'authenticatable')->for($device)->create(['ip_address' => '127.0.0.1']);

    signInFrom($this, $user);

    Event::assertDispatched(NewDeviceSignedIn::class);
});

it('does not announce the first device a user signs in from', function () {
    Event::fake([NewDeviceSignedIn::class]);
    $user = User::factory()->create();

    signInFrom($this, $user);

    Event::assertNotDispatched(NewDeviceSignedIn::class);
});

it('keeps a remembered browser signed in without recording another sign-in', function () {
    $user = User::factory()->create();
    $cookies = keptCookies(signInFrom($this, $user, remember: true));
    unset($cookies[config('session.cookie')]);

    $response = revisit($this, $cookies)->get(route('account'));

    $response->assertOk();
    expect(Auth::user()->is($user))->toBeTrue()
        ->and(AuthEvent::where('type', AuthEventType::Login)->count())->toBe(1);
});

it('signs out only the browser that logs out, leaving the user remembered on others', function () {
    $user = User::factory()->create();
    $laptop = keptCookies(signInFrom($this, $user, remember: true));
    $phone = keptCookies(signInFrom($this, $user, remember: true));

    $laptop = keptCookies(revisit($this, $laptop)->post(route('logout')), $laptop);
    $laptopVisit = revisit($this, $laptop)->get(route('account'));
    $phoneVisit = revisit($this, array_diff_key($phone, [config('session.cookie') => true]))->get(route('account'));

    $laptopVisit->assertRedirect(route('login'));
    $phoneVisit->assertOk();
    expect(AuthEvent::where('type', AuthEventType::Logout)->count())->toBe(1);
});

it('keeps a remember-me cookie made before devices had their own token working', function () {
    Event::fake([NewDeviceSignedIn::class]);
    $user = User::factory()->create(['remember_token' => 'legacy-remember-token']);
    $recallerName = Auth::guard()->getRecallerName();
    $legacyCookie = $user->id.'|legacy-remember-token|'.Auth::guard()->hashPasswordForCookie($user->password);

    $response = revisit($this, [$recallerName => $legacyCookie])->get(route('account'));

    $response->assertOk();
    expect($response->getCookie($recallerName)->getValue())->toStartWith($user->id.'|'.Device::sole()->id.':')
        ->and(AuthEvent::count())->toBe(0);
    Event::assertNotDispatched(NewDeviceSignedIn::class);
});

it('signs in quietly for impersonation, recording nothing', function () {
    $user = User::factory()->create();

    revisit($this);
    Auth::guard()->quietLogin($user);

    expect(Auth::user()->is($user))->toBeTrue()
        ->and(Device::count())->toBe(0)
        ->and(AuthEvent::count())->toBe(0);
});
