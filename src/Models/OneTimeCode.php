<?php

namespace Crlcu\AuthLog\Models;

use Carbon\CarbonInterface;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\MassPrunable;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Relations\MorphTo;

/**
 * A code emailed to a user for one purpose, such as confirming a device or
 * signing in without a password. Only an HMAC of the code is kept. A code
 * for a device can only be used on that device; one with a browser token
 * hash only in the browser that asked for it.
 *
 * @property string $purpose
 * @property int|null $device_id
 * @property string $code_hash
 * @property string|null $browser_token_hash
 * @property CarbonInterface $expires_at
 * @property CarbonInterface $created_at
 */
class OneTimeCode extends Model
{
    use MassPrunable;

    protected $table = 'auth_one_time_codes';

    protected $guarded = ['id'];

    protected $hidden = [
        'code_hash',
        'browser_token_hash',
    ];

    protected function casts(): array
    {
        return [
            'expires_at' => 'datetime',
        ];
    }

    /**
     * @return MorphTo<Model, $this>
     */
    public function authenticatable(): MorphTo
    {
        return $this->morphTo();
    }

    /**
     * @return BelongsTo<Device, $this>
     */
    public function device(): BelongsTo
    {
        return $this->belongsTo(Device::class);
    }

    /**
     * @param  Builder<self>  $query
     */
    public function scopeForAuthenticatable(Builder $query, Model $authenticatable): void
    {
        $query->where('authenticatable_type', $authenticatable->getMorphClass())
            ->where('authenticatable_id', $authenticatable->getKey());
    }

    public function hasExpired(): bool
    {
        return $this->expires_at->lte(now());
    }

    /**
     * Codes that expired more than a day ago.
     *
     * @return Builder<self>
     */
    public function prunable(): Builder
    {
        return static::query()->where('expires_at', '<', now()->subDay());
    }
}
