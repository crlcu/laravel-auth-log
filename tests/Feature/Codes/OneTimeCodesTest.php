<?php

use Crlcu\AuthLog\Codes\OneTimeCodes;
use Crlcu\AuthLog\Enums\AuthEventType;
use Crlcu\AuthLog\Enums\VerificationResult;
use Crlcu\AuthLog\Models\AuthEvent;
use Crlcu\AuthLog\Models\Device;
use Crlcu\AuthLog\Models\OneTimeCode;
use Crlcu\AuthLog\Tests\Fixtures\User;

it('does not accept a login code as a device code', function () {
    $user = User::factory()->create();
    $device = Device::factory()->for($user, 'authenticatable')->create();
    $codes = app(OneTimeCodes::class);
    $loginCode = $codes->issue($user, OneTimeCodes::LOGIN)->code;

    $result = $codes->consume($user, OneTimeCodes::DEVICE_VERIFICATION, $loginCode, $device);

    expect($result)->toBe(VerificationResult::Expired)
        ->and($codes->consume($user, OneTimeCodes::LOGIN, $loginCode))->toBe(VerificationResult::Verified);
});

it('keeps a device code working when a login code is sent', function () {
    $user = User::factory()->create();
    $device = Device::factory()->for($user, 'authenticatable')->create();
    $codes = app(OneTimeCodes::class);
    $deviceCode = $codes->issue($user, OneTimeCodes::DEVICE_VERIFICATION, $device)->code;
    $codes->issue($user, OneTimeCodes::LOGIN);

    $result = $codes->consume($user, OneTimeCodes::DEVICE_VERIFICATION, $deviceCode, $device);

    expect($result)->toBe(VerificationResult::Verified);
});

it('expires login codes after two minutes and device codes after fifteen', function () {
    $user = User::factory()->create();
    $device = Device::factory()->for($user, 'authenticatable')->create();
    $codes = app(OneTimeCodes::class);
    $loginCode = $codes->issue($user, OneTimeCodes::LOGIN);
    $deviceCode = $codes->issue($user, OneTimeCodes::DEVICE_VERIFICATION, $device);
    $this->travel(3)->minutes();

    $loginResult = $codes->consume($user, OneTimeCodes::LOGIN, $loginCode->code);
    $deviceResult = $codes->consume($user, OneTimeCodes::DEVICE_VERIFICATION, $deviceCode->code, $device);

    expect($loginResult)->toBe(VerificationResult::Expired)
        ->and($deviceResult)->toBe(VerificationResult::Verified)
        ->and($loginCode->lifetimeInMinutes())->toBe(2);
});

it('allows ten wrong login codes an hour without touching the device code limit', function () {
    $user = User::factory()->create();
    $device = Device::factory()->for($user, 'authenticatable')->create();
    $codes = app(OneTimeCodes::class);
    $loginCode = $codes->issue($user, OneTimeCodes::LOGIN)->code;
    $deviceCode = $codes->issue($user, OneTimeCodes::DEVICE_VERIFICATION, $device)->code;
    foreach (range(1, 9) as $attempt) {
        $codes->consume($user, OneTimeCodes::LOGIN, wrongCodeFor($loginCode));
    }

    $tenthWrongCode = $codes->consume($user, OneTimeCodes::LOGIN, wrongCodeFor($loginCode));
    $rightCodeAfterwards = $codes->consume($user, OneTimeCodes::LOGIN, $loginCode);

    expect($tenthWrongCode)->toBe(VerificationResult::TooManyAttempts)
        ->and($rightCodeAfterwards)->toBe(VerificationResult::TooManyAttempts)
        ->and($codes->consume($user, OneTimeCodes::DEVICE_VERIFICATION, $deviceCode, $device))->toBe(VerificationResult::Verified)
        ->and(AuthEvent::where('type', AuthEventType::VerificationFailed)->where('code_purpose', OneTimeCodes::LOGIN)->count())->toBe(10);
});

it('counts wrong codes across new codes until the hour is over', function () {
    $user = User::factory()->create();
    $codes = app(OneTimeCodes::class);
    foreach (range(1, 10) as $attempt) {
        $code = $codes->issue($user, OneTimeCodes::LOGIN, ignoreCooldown: true)->code;
        $codes->consume($user, OneTimeCodes::LOGIN, wrongCodeFor($code));
    }
    $code = $codes->issue($user, OneTimeCodes::LOGIN, ignoreCooldown: true)->code;

    $withinTheHour = $codes->consume($user, OneTimeCodes::LOGIN, $code);
    $this->travel(61)->minutes();
    $code = $codes->issue($user, OneTimeCodes::LOGIN)->code;
    $afterTheHour = $codes->consume($user, OneTimeCodes::LOGIN, $code);

    expect($withinTheHour)->toBe(VerificationResult::TooManyAttempts)
        ->and($afterTheHour)->toBe(VerificationResult::Verified);
});

it('accepts a login code only in the browser that asked for it', function () {
    $user = User::factory()->create();
    $code = fromBrowser(str_repeat('a', 40))->issue($user, OneTimeCodes::LOGIN)->code;

    $otherBrowser = fromBrowser(str_repeat('b', 40))->consume($user, OneTimeCodes::LOGIN, $code);
    $sameBrowser = fromBrowser(str_repeat('a', 40))->consume($user, OneTimeCodes::LOGIN, $code);

    expect($otherBrowser)->toBe(VerificationResult::Invalid)
        ->and($sameBrowser)->toBe(VerificationResult::Verified);
});

it('accepts a code only once', function () {
    $user = User::factory()->create();
    $codes = app(OneTimeCodes::class);
    $code = $codes->issue($user, OneTimeCodes::LOGIN)->code;
    $codes->consume($user, OneTimeCodes::LOGIN, $code);

    $result = $codes->consume($user, OneTimeCodes::LOGIN, $code);

    expect($result)->toBe(VerificationResult::Expired)
        ->and(OneTimeCode::count())->toBe(0);
});

it('does not send another code within a minute, and a new one replaces the old', function () {
    $user = User::factory()->create();
    $codes = app(OneTimeCodes::class);
    $first = $codes->issue($user, OneTimeCodes::LOGIN);

    $tooSoon = $codes->issue($user, OneTimeCodes::LOGIN);
    $this->travel(61)->seconds();
    $second = $codes->issue($user, OneTimeCodes::LOGIN);

    expect($tooSoon)->toBeNull()
        ->and($second)->not->toBeNull()
        ->and($second->expiresAt->gt($first->expiresAt))->toBeTrue();
    expect(OneTimeCode::sole()->expires_at->timestamp)->toBe($second->expiresAt->timestamp);
});

it('keeps only a hash of the code', function () {
    $user = User::factory()->create();

    $code = app(OneTimeCodes::class)->issue($user, OneTimeCodes::LOGIN)->code;

    expect(OneTimeCode::sole()->code_hash)->toHaveLength(64)->not->toContain($code);
});

it('follows the rules configured for a purpose the app adds', function () {
    config(['auth-log.codes.purposes.email_change' => ['length' => 8, 'lifetime_minutes' => 30, 'max_attempts' => 3]]);
    $user = User::factory()->create();

    $issued = app(OneTimeCodes::class)->issue($user, 'email_change');

    expect($issued->code)->toMatch('/^\d{8}$/')
        ->and($issued->lifetimeInMinutes())->toBe(30);
});

it('refuses a purpose with no rules', function () {
    $user = User::factory()->create();

    app(OneTimeCodes::class)->issue($user, 'unknown');
})->throws(InvalidArgumentException::class);

it('prunes codes that expired over a day ago', function () {
    $user = User::factory()->create();
    $codes = app(OneTimeCodes::class);
    $codes->issue($user, OneTimeCodes::LOGIN);
    $this->travel(2)->days();
    $codes->issue($user, OneTimeCodes::DEVICE_VERIFICATION, Device::factory()->for($user, 'authenticatable')->create());

    $this->artisan('model:prune', ['--model' => [OneTimeCode::class]]);

    expect(OneTimeCode::pluck('purpose')->all())->toBe([OneTimeCodes::DEVICE_VERIFICATION]);
});

it('accepts a confirm code only in the browser that asked for it, and not as a login code', function () {
    $user = User::factory()->create();
    $code = fromBrowser(str_repeat('a', 40))->issue($user, OneTimeCodes::CONFIRM)->code;

    $otherBrowser = fromBrowser(str_repeat('b', 40))->consume($user, OneTimeCodes::CONFIRM, $code);
    $asLoginCode = fromBrowser(str_repeat('a', 40))->consume($user, OneTimeCodes::LOGIN, $code);
    $sameBrowser = fromBrowser(str_repeat('a', 40))->consume($user, OneTimeCodes::CONFIRM, $code);

    expect($otherBrowser)->toBe(VerificationResult::Invalid)
        ->and($asLoginCode)->toBe(VerificationResult::Expired)
        ->and($sameBrowser)->toBe(VerificationResult::Verified);
});

it('expires confirm codes after ten minutes and allows five wrong ones an hour', function () {
    $user = User::factory()->create();
    $codes = app(OneTimeCodes::class);
    $issued = $codes->issue($user, OneTimeCodes::CONFIRM);
    foreach (range(1, 4) as $attempt) {
        $codes->consume($user, OneTimeCodes::CONFIRM, wrongCodeFor($issued->code));
    }

    $fifthWrongCode = $codes->consume($user, OneTimeCodes::CONFIRM, wrongCodeFor($issued->code));

    expect($issued->lifetimeInMinutes())->toBe(10)
        ->and($fifthWrongCode)->toBe(VerificationResult::TooManyAttempts);
});
