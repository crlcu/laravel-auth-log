<?php

namespace Crlcu\AuthLog\Device;

use Crlcu\AuthLog\Enums\AuthEventType;
use Crlcu\AuthLog\Models\AuthEvent;
use Crlcu\AuthLog\Models\Device;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Carbon;

/**
 * Whether a sign-in from a new device is worth announcing to the user.
 *
 * Every browser with its own cookies is a new device: an app's built-in
 * browser, private browsing, a web app added to the home screen. People hop
 * between those while they set up their account, and on networks they
 * already use, so those sign-ins are not announced. See `new_devices` in
 * the config.
 */
final class NewDeviceAnnouncement
{
    public function isWorthIt(Model $user, AuthEvent $signIn): bool
    {
        return ! $this->isSettlingIn($user, $signIn) && ! $this->isOnKnownNetwork($user, $signIn);
    }

    /**
     * Within the first hours after the user's first device signed in.
     */
    private function isSettlingIn(Model $user, AuthEvent $signIn): bool
    {
        $hours = (int) config('auth-log.new_devices.settling_in_hours');
        $firstSeenAt = Device::query()->forAuthenticatable($user)->min('first_seen_at');

        return $hours > 0
            && $firstSeenAt !== null
            && $signIn->created_at->lt(Carbon::parse($firstSeenAt)->addHours($hours));
    }

    /**
     * Another of the user's devices signed in from the same network lately:
     * the same IPv4 address, or the same /64 for IPv6, which a home or mobile
     * connection keeps while the address within it changes.
     */
    private function isOnKnownNetwork(Model $user, AuthEvent $signIn): bool
    {
        $days = (int) config('auth-log.new_devices.known_network_days');
        $network = self::network($signIn->ip_address);

        if ($days <= 0 || $network === null) {
            return false;
        }

        return AuthEvent::query()
            ->forAuthenticatable($user)
            ->where('type', AuthEventType::Login)
            ->whereKeyNot($signIn->getKey())
            ->where(fn ($query) => $query->whereNull('device_id')->orWhere('device_id', '!=', $signIn->device_id))
            ->where('created_at', '>=', $signIn->created_at->copy()->subDays($days))
            ->whereNotNull('ip_address')
            ->distinct()
            ->pluck('ip_address')
            ->contains(fn (string $ipAddress) => self::network($ipAddress) === $network);
    }

    private static function network(?string $ipAddress): ?string
    {
        if (filter_var($ipAddress, FILTER_VALIDATE_IP) === false) {
            return null;
        }

        $packed = (string) inet_pton($ipAddress);

        return strlen($packed) === 16 ? substr($packed, 0, 8) : $packed;
    }
}
