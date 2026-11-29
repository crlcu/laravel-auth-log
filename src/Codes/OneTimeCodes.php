<?php

namespace Crlcu\AuthLog\Codes;

use Crlcu\AuthLog\Enums\AuthEventType;
use Crlcu\AuthLog\Enums\VerificationResult;
use Crlcu\AuthLog\Models\AuthEvent;
use Crlcu\AuthLog\Models\Device;
use Crlcu\AuthLog\Models\OneTimeCode;
use Crlcu\AuthLog\Tracker;
use Illuminate\Contracts\Cache\Repository as CacheRepository;
use Illuminate\Contracts\Container\Container;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;

/**
 * Codes emailed to a user, each for one purpose with its own rules from
 * `auth-log.codes.purposes`: length, lifetime, wrong codes allowed per time
 * window, how soon another can be sent and whether it only works in the
 * browser that asked for it.
 *
 * A code of one purpose never passes for another, and making one replaces
 * only the earlier codes of its own purpose. Wrong codes are counted per user
 * and purpose from the sign-in history, so neither a new code nor signing in
 * again resets them.
 */
class OneTimeCodes
{
    /**
     * The code a device enters after a suspicious sign-in.
     */
    public const DEVICE_VERIFICATION = 'device_verification';

    /**
     * A code that signs the user in instead of their password.
     */
    public const LOGIN = 'login';

    /**
     * A code a signed-in user enters to prove it is still them before a
     * sensitive change, when they have no password to type.
     */
    public const CONFIRM = 'confirm';

    public function __construct(private Container $container) {}

    /**
     * Make a new code, replacing the user's earlier codes of the purpose (for
     * that device, when one is given). Returns null when one was sent within
     * the resend cooldown, unless told to ignore it.
     */
    public function issue(Model $user, string $purpose, ?Device $device = null, bool $ignoreCooldown = false): ?IssuedCode
    {
        $rules = CodeRules::for($purpose);

        if (! $ignoreCooldown && $this->wasRecentlyIssued($user, $purpose, $device)) {
            return null;
        }

        $this->codesQuery($user, $purpose, $device)->delete();

        $code = $this->generate($rules->length);

        $oneTimeCode = new OneTimeCode([
            'purpose' => $purpose,
            'code_hash' => $this->hash($code),
            'browser_token_hash' => $rules->sameBrowser ? $this->tracker()->browserTokenHash(issue: true) : null,
            'expires_at' => now()->addMinutes($rules->lifetimeMinutes),
        ]);
        $oneTimeCode->authenticatable()->associate($user);
        $oneTimeCode->device()->associate($device);
        $oneTimeCode->save();

        $this->tracker()->record(AuthEventType::VerificationSent, $user, $device ?? $this->tracker()->deviceOnThisBrowser($user), codePurpose: $purpose);

        return new IssuedCode($purpose, $code, $oneTimeCode->expires_at);
    }

    /**
     * Whether a code of the purpose went out within its resend cooldown.
     */
    public function wasRecentlyIssued(Model $user, string $purpose, ?Device $device = null): bool
    {
        $rules = CodeRules::for($purpose);

        return $this->codesQuery($user, $purpose, $device)
            ->where('created_at', '>', now()->subSeconds($rules->resendCooldownSeconds))
            ->exists();
    }

    /**
     * Check a typed code and use it up when it is right. A code of the
     * purpose made for a device only passes on that device. A lock per user
     * and purpose keeps parallel requests from guessing past the limit.
     */
    public function consume(Model $user, string $purpose, #[\SensitiveParameter] string $code, ?Device $device = null): VerificationResult
    {
        $rules = CodeRules::for($purpose);

        $lock = $this->container->make(CacheRepository::class)
            ->lock("auth-log:code:{$purpose}:{$user->getMorphClass()}:{$user->getKey()}", 10);

        return $lock->block(5, function () use ($user, $rules, $code, $device) {
            if ($this->hasTooManyWrongCodes($user, $rules->purpose)) {
                return VerificationResult::TooManyAttempts;
            }

            $oneTimeCode = $this->codesQuery($user, $rules->purpose, $device)->latest('id')->first();

            if ($oneTimeCode === null || $oneTimeCode->hasExpired()) {
                return VerificationResult::Expired;
            }

            $eventDevice = $device ?? $this->tracker()->deviceOnThisBrowser($user);

            if (hash_equals($oneTimeCode->code_hash, $this->hash($code)) && $this->isFromTheRightBrowser($oneTimeCode)) {
                $this->codesQuery($user, $rules->purpose, $device)->delete();

                $this->tracker()->record(AuthEventType::Verified, $user, $eventDevice, codePurpose: $rules->purpose);

                return VerificationResult::Verified;
            }

            $this->tracker()->record(AuthEventType::VerificationFailed, $user, $eventDevice, codePurpose: $rules->purpose);

            return $this->hasTooManyWrongCodes($user, $rules->purpose)
                ? VerificationResult::TooManyAttempts
                : VerificationResult::Invalid;
        });
    }

    /**
     * Whether the user reached the purpose's limit of wrong codes in its window.
     */
    public function hasTooManyWrongCodes(Model $user, string $purpose): bool
    {
        $rules = CodeRules::for($purpose);

        $wrongCodes = AuthEvent::query()
            ->forAuthenticatable($user)
            ->where('type', AuthEventType::VerificationFailed)
            ->where('code_purpose', $purpose)
            ->where('created_at', '>=', now()->subMinutes($rules->attemptsWindowMinutes))
            ->count();

        return $wrongCodes >= $rules->maxAttempts;
    }

    /**
     * Throw away the user's codes of the purpose, e.g. once the device they
     * were for is signed out.
     */
    public function forget(Model $user, string $purpose, ?Device $device = null): void
    {
        $this->codesQuery($user, $purpose, $device)->delete();
    }

    /**
     * @return Builder<OneTimeCode>
     */
    private function codesQuery(Model $user, string $purpose, ?Device $device): Builder
    {
        return OneTimeCode::query()
            ->forAuthenticatable($user)
            ->where('purpose', $purpose)
            ->when(
                $device !== null,
                fn (Builder $query) => $query->where('device_id', $device->getKey()),
                fn (Builder $query) => $query->whereNull('device_id'),
            );
    }

    private function isFromTheRightBrowser(OneTimeCode $oneTimeCode): bool
    {
        if ($oneTimeCode->browser_token_hash === null) {
            return true;
        }

        $browserTokenHash = $this->tracker()->browserTokenHash(issue: false);

        return $browserTokenHash !== null && hash_equals($oneTimeCode->browser_token_hash, $browserTokenHash);
    }

    private function generate(int $length): string
    {
        return str_pad((string) random_int(0, (10 ** $length) - 1), $length, '0', STR_PAD_LEFT);
    }

    private function hash(#[\SensitiveParameter] string $code): string
    {
        return hash_hmac('sha256', $code, (string) config('app.key'));
    }

    private function tracker(): Tracker
    {
        return $this->container->make(Tracker::class);
    }
}
