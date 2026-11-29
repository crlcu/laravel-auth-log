<?php

use Crlcu\AuthLog\Models\Device;
use Crlcu\AuthLog\Tests\Fixtures\User;

it('prunes devices not seen for over a year', function () {
    $user = User::factory()->create();
    $old = Device::factory()->for($user, 'authenticatable')->create(['last_seen_at' => now()->subDays(366)]);
    $recent = Device::factory()->for($user, 'authenticatable')->create(['last_seen_at' => now()->subDays(364)]);

    $this->artisan('model:prune', ['--model' => [Device::class]]);

    $this->assertModelMissing($old);
    $this->assertModelExists($recent);
});

it('counts a device as signed in while it is remembered or its session is fresh', function () {
    $user = User::factory()->create();
    $remembered = Device::factory()->for($user, 'authenticatable')->create(['remember_token_hash' => hash('sha256', 'token'), 'last_seen_at' => now()->subDays(30)]);
    $active = Device::factory()->for($user, 'authenticatable')->create(['last_seen_at' => now()->subMinutes(30)]);
    Device::factory()->for($user, 'authenticatable')->create(['last_seen_at' => now()->subHours(3)]);
    Device::factory()->signedOut()->for($user, 'authenticatable')->create();

    $signedIn = Device::query()->signedIn()->pluck('id')->sort()->values()->all();

    expect($signedIn)->toBe([$remembered->id, $active->id]);
});
