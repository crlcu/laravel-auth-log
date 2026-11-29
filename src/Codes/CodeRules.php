<?php

namespace Crlcu\AuthLog\Codes;

use InvalidArgumentException;

/**
 * The rules one purpose's codes follow, from `auth-log.codes.purposes`.
 */
final readonly class CodeRules
{
    public function __construct(
        public string $purpose,
        public int $length,
        public int $lifetimeMinutes,
        public int $maxAttempts,
        public int $attemptsWindowMinutes,
        public int $resendCooldownSeconds,
        public bool $sameBrowser,
    ) {}

    public static function for(string $purpose): self
    {
        $rules = config("auth-log.codes.purposes.{$purpose}");

        if (! is_array($rules)) {
            throw new InvalidArgumentException("No one-time code rules are configured for the [{$purpose}] purpose.");
        }

        $length = (int) ($rules['length'] ?? 6);

        if ($length < 4 || $length > 12) {
            throw new InvalidArgumentException("One-time codes for the [{$purpose}] purpose must be 4 to 12 digits long.");
        }

        return new self(
            purpose: $purpose,
            length: $length,
            lifetimeMinutes: (int) ($rules['lifetime_minutes'] ?? 15),
            maxAttempts: (int) ($rules['max_attempts'] ?? 5),
            attemptsWindowMinutes: (int) ($rules['attempts_window_minutes'] ?? 60),
            resendCooldownSeconds: (int) ($rules['resend_cooldown_seconds'] ?? 60),
            sameBrowser: (bool) ($rules['same_browser'] ?? false),
        );
    }
}
