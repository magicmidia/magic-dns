<?php

declare(strict_types=1);

namespace Modules\Filtering\Support;

/**
 * CIDR parsing/matching for policy targets (docs/10 §1.1). Works on packed addresses (inet_pton).
 */
final class IpNetwork
{
    /**
     * "192.168.10.7/24" → "192.168.10.0/24"; a bare address gets /32 or /128. Null when invalid or of another family.
     */
    public static function normalize(string $cidr, int $family): ?string
    {
        [$address, $prefix] = array_pad(explode('/', trim($cidr), 2), 2, null);
        $max = $family === 4 ? 32 : 128;
        $flag = $family === 4 ? FILTER_FLAG_IPV4 : FILTER_FLAG_IPV6;

        if (filter_var($address, FILTER_VALIDATE_IP, $flag) === false
            || ($prefix !== null && (! ctype_digit($prefix) || (int) $prefix > $max))) {
            return null;
        }

        $bits = $prefix === null ? $max : (int) $prefix;
        $network = inet_ntop(self::mask((string) inet_pton((string) $address), $bits));

        return $network === false ? null : $network.'/'.$bits;
    }

    /**
     * IPv4-mapped IPv6 (`::ffff:a.b.c.d`) counts as IPv4.
     */
    public static function contains(string $cidr, string $ip): bool
    {
        [$network, $bits] = explode('/', $cidr, 2);
        $packedIp = self::pack($ip);
        $packedNetwork = self::pack($network);

        return $packedIp !== null && $packedNetwork !== null && strlen($packedIp) === strlen($packedNetwork)
            && self::mask($packedIp, (int) $bits) === $packedNetwork;
    }

    private static function pack(string $ip): ?string
    {
        $packed = @inet_pton($ip);
        if ($packed === false) {
            return null;
        }

        return strlen($packed) === 16 && str_starts_with($packed, str_repeat("\0", 10)."\xff\xff") ? substr($packed, 12) : $packed;
    }

    private static function mask(string $packed, int $bits): string
    {
        $out = '';
        foreach (str_split($packed) as $i => $byte) {
            $keep = max(0, min(8, $bits - $i * 8));
            $out .= chr(ord($byte) & (0xFF << (8 - $keep)) & 0xFF);
        }

        return $out;
    }
}
