<?php

namespace Crlcu\AuthLog\Events;

use Carbon\CarbonInterface;
use Crlcu\AuthLog\Models\Device;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Foundation\Events\Dispatchable;

/**
 * A device needs the code before it can be used. The app sends the code;
 * only its hash is stored.
 */
class VerificationCodeIssued
{
    use Dispatchable;

    /**
     * @param  list<string>  $reasons  why the sign-in was flagged
     */
    public function __construct(
        public Model $user,
        public Device $device,
        #[\SensitiveParameter] public string $code,
        public array $reasons,
        public CarbonInterface $expiresAt,
    ) {}
}
