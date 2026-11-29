<?php

namespace Crlcu\AuthLog\Codes;

use Carbon\CarbonInterface;

/**
 * A code just made, for the app to send. The plain code exists only here.
 */
final readonly class IssuedCode
{
    public function __construct(
        public string $purpose,
        #[\SensitiveParameter] public string $code,
        public CarbonInterface $expiresAt,
    ) {}

    /**
     * Whole minutes the code lasts, for the email.
     */
    public function lifetimeInMinutes(): int
    {
        return (int) ceil(now()->diffInSeconds($this->expiresAt, absolute: true) / 60);
    }
}
