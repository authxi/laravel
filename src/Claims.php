<?php

namespace Authxi\Laravel;

use Illuminate\Support\Carbon;

final class Claims
{
    /** Whether the claims show a two-step verification check (`mfa_time`) in the last `$seconds`. */
    public static function verifiedWithin(?array $claims, int $seconds): bool
    {
        $at = $claims['mfa_time'] ?? null;
        if (! is_int($at)) {
            return false;
        }
        $now = Carbon::now()->getTimestamp();

        // A check dated more than a minute ahead of our clock is not trusted.
        return $now - $at <= $seconds && $at - $now <= 60;
    }
}
