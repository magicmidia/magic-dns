<?php

declare(strict_types=1);

namespace Modules\Zones\Validators;

use Illuminate\Validation\ValidationException;
use Modules\Zones\Enums\ZoneType;
use Modules\Zones\Support\DomainName;

/**
 * Upstream destinations of forward/stub zones (docs/09): 1–8 entries of
 * IP, IP:port, [IPv6]:port, tcp://IP[:port], tls://IP[:port]@sni, quic://IP[:port]@sni, https://host/path or
 * h3://host/path. Stub accepts only IP and IP:port; slave also tls://IP[:port]@sni (XoT).
 */
final class DestinationValidator
{
    public const MAX = 8;

    /**
     * @return list<string> trimmed destinations
     *
     * @throws ValidationException
     */
    public function validate(ZoneType $type, mixed $destinations, string $field): array
    {
        $entries = is_array($destinations) ? array_values($destinations) : [];

        if ($entries === [] || count($entries) > self::MAX) {
            throw ValidationException::withMessages([$field => __('Provide between 1 and :max destinations.', ['max' => self::MAX])]);
        }

        $errors = [];
        $valid = [];

        foreach ($entries as $i => $entry) {
            $entry = $this->normalize(is_string($entry) ? trim($entry) : '');

            if ($this->isValid($type, $entry)) {
                $valid[] = $entry;

                continue;
            }

            $errors["{$field}.{$i}"] = $type === ZoneType::Stub || $type === ZoneType::Slave
                ? __('Destination :n (:value): stub zones accept only IP or IP:port.', ['n' => $i + 1, 'value' => $entry])
                : __('Destination :n (:value) is invalid. Use IP, IP:port, tcp://IP, tls://IP@hostname, quic://IP@hostname, https://host/path or h3://host/path.', ['n' => $i + 1, 'value' => $entry]);
        }

        if ($errors !== []) {
            throw ValidationException::withMessages($errors);
        }

        return $valid;
    }

    /**
     * Lowercases the scheme (`TLS://` → `tls://`): the nodes match schemes case-sensitively.
     */
    private function normalize(string $entry): string
    {
        $pos = strpos($entry, '://');

        return $pos === false ? $entry : strtolower(substr($entry, 0, $pos)).substr($entry, $pos);
    }

    private function isValid(ZoneType $type, string $entry): bool
    {
        $scheme = strtolower((string) strstr($entry, '://', true));

        if ($type === ZoneType::Stub || $type === ZoneType::Slave) {
            // docs/16 C16: slave masters may use XoT (RFC 9103), `tls://IP[:port]@name`.
            return $this->isEndpoint($entry) || ($type === ZoneType::Slave && $scheme === 'tls' && $this->isTls(substr($entry, 6)));
        }

        return match ($scheme) {
            '' => $this->isEndpoint($entry),
            'tcp' => $this->isEndpoint(substr($entry, 6)),
            // DoT and DoQ (docs/16 A6): IP[:port]@hostname.
            'tls', 'quic' => $this->isTls(substr($entry, strlen($scheme) + 3)),
            // DoH over HTTP/2 or HTTP/3 (docs/16 A6).
            'https', 'h3' => $this->isHttps($entry, $scheme),
            default => false,
        };
    }

    /**
     * IPv4, IPv4:port, IPv6 or [IPv6]:port.
     */
    private function isEndpoint(string $value): bool
    {
        if (preg_match('/^\[([^\]]+)\]:(\d{1,5})$/', $value, $m) === 1) {
            return $this->isIp($m[1], FILTER_FLAG_IPV6) && $this->isPort($m[2]);
        }

        if (preg_match('/^([0-9.]+):(\d{1,5})$/', $value, $m) === 1) {
            return $this->isIp($m[1], FILTER_FLAG_IPV4) && $this->isPort($m[2]);
        }

        return $this->isIp($value, FILTER_FLAG_IPV4 | FILTER_FLAG_IPV6);
    }

    private function isTls(string $value): bool
    {
        $at = strrpos($value, '@');
        if ($at === false) {
            return false;
        }

        $sni = substr($value, $at + 1);

        // Hostnames are LDH only (no underscore, unlike DNS owner names).
        return $this->isEndpoint(substr($value, 0, $at)) && ! str_contains($sni, '_') && DomainName::absolute($sni) !== null;
    }

    private function isHttps(string $value, string $scheme = 'https'): bool
    {
        $url = parse_url($value);

        return filter_var($scheme === 'https' ? $value : 'https'.substr($value, strlen($scheme)), FILTER_VALIDATE_URL) !== false
            && is_array($url)
            && strtolower($url['scheme'] ?? '') === $scheme
            && ($url['host'] ?? '') !== '';
    }

    private function isIp(string $value, int $flags): bool
    {
        return filter_var($value, FILTER_VALIDATE_IP, $flags) !== false;
    }

    private function isPort(string $value): bool
    {
        return (int) $value >= 1 && (int) $value <= 65535;
    }
}
