<?php

namespace Authxi\Laravel;

/** Keeps the page a user returns to after sign-in on this site, so the callback can't be used as an open redirect. */
final class ReturnTo
{
    /** Returns `$value` if it is a path on this site ("/billing?tab=due"), else null. */
    public static function safe(mixed $value): ?string
    {
        if (! is_string($value) || $value === '' || strlen($value) > 2048) {
            return null;
        }
        if ($value[0] !== '/' || str_starts_with($value, '//') || str_starts_with($value, '/\\')) {
            return null;
        }
        // Browsers may drop control characters or read a backslash as a slash, turning "/\t/evil" into "//evil".
        if (preg_match('/[\x00-\x1f\x7f\\\\]/', $value) === 1) {
            return null;
        }
        $parts = parse_url('https://app.invalid'.$value);
        if ($parts === false || ($parts['host'] ?? null) !== 'app.invalid' || isset($parts['user']) || isset($parts['port'])) {
            return null;
        }

        return $value;
    }

    /**
     * Makes Laravel's intended URL safe. Laravel's `auth` middleware stores an absolute URL on this site; that becomes
     * its path. Paths are checked with `safe()`, and anything on another origin gives null.
     */
    public static function fromIntended(mixed $value, string $root): ?string
    {
        if (! is_string($value) || $value === '') {
            return null;
        }
        if ($value[0] === '/') {
            return self::safe($value);
        }
        $root = rtrim($root, '/');
        if ($value === $root) {
            return '/';
        }
        if ($root !== '' && str_starts_with($value, $root.'/')) {
            return self::safe(substr($value, strlen($root)));
        }

        return null;
    }
}
