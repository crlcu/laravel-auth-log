<?php

use Crlcu\AuthLog\Models\AuthEvent;
use Crlcu\AuthLog\Tests\Fixtures\User;

it('prunes sign-in events older than a year', function () {
    $user = User::factory()->create();
    $old = AuthEvent::factory()->for($user, 'authenticatable')->create(['created_at' => now()->subDays(366)]);
    $recent = AuthEvent::factory()->for($user, 'authenticatable')->create(['created_at' => now()->subDays(364)]);

    $this->artisan('model:prune', ['--model' => [AuthEvent::class]]);

    $this->assertModelMissing($old);
    $this->assertModelExists($recent);
});
