<?php

declare(strict_types=1);

namespace Modules\Core\Support\Setup;

/**
 * Writes KEY=value lines of the setup wizard into `.env` (docs/16 C20). On read-only roots (containers) nothing is
 * written and the caller shows the lines for the operator; with a config cache, values apply after a restart.
 */
final class EnvWriter
{
    /**
     * @param  array<string, string|int|bool|null>  $values
     * @return list<string> the KEY=value lines (for display)
     */
    public static function lines(array $values): array
    {
        $lines = [];
        foreach ($values as $key => $value) {
            $lines[] = $key.'='.self::quote($value);
        }

        return $lines;
    }

    /**
     * @param  array<string, string|int|bool|null>  $values
     * @return bool false when `.env` is not writable
     */
    public static function write(array $values, ?string $path = null): bool
    {
        $path ??= app()->environmentFilePath();
        $exists = is_file($path);
        if (($exists && ! is_writable($path)) || (! $exists && ! is_writable(dirname($path)))) {
            return false;
        }

        $contents = $exists ? (string) file_get_contents($path) : '';
        foreach ($values as $key => $value) {
            $line = $key.'='.self::quote($value);
            $pattern = '/^'.preg_quote($key, '/').'=.*$/m';
            $contents = preg_match($pattern, $contents) === 1
                ? (string) preg_replace($pattern, str_replace(['\\', '$'], ['\\\\', '\\$'], $line), $contents)
                : rtrim($contents, "\n").($contents === '' ? '' : "\n").$line."\n";
        }

        return file_put_contents($path, $contents) !== false;
    }

    private static function quote(string|int|bool|null $value): string
    {
        $value = match (true) {
            $value === null => '',
            is_bool($value) => $value ? 'true' : 'false',
            default => (string) $value,
        };

        return preg_match('/^[A-Za-z0-9_.\/:@-]*$/', $value) === 1
            ? $value
            : '"'.str_replace(['\\', '"', "\n"], ['\\\\', '\\"', ''], $value).'"';
    }
}
