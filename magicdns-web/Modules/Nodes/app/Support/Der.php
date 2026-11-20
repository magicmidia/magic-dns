<?php

declare(strict_types=1);

namespace Modules\Nodes\Support;

use DateTimeInterface;
use InvalidArgumentException;

/**
 * The few ASN.1 DER pieces X.509 issuance needs. ext-openssl cannot override a CSR's subject,
 * so CertificateAuthority builds the TBSCertificate itself and signs it with openssl_sign().
 */
final class Der
{
    public static function tlv(int $tag, string $content): string
    {
        $length = strlen($content);
        if ($length < 0x80) {
            return chr($tag).chr($length).$content;
        }
        $bytes = ltrim(pack('N', $length), "\0");

        return chr($tag).chr(0x80 | strlen($bytes)).$bytes.$content;
    }

    public static function sequence(string ...$items): string
    {
        return self::tlv(0x30, implode('', $items));
    }

    public static function set(string ...$items): string
    {
        return self::tlv(0x31, implode('', $items));
    }

    public static function integer(int $value): string
    {
        $bytes = ltrim(pack('J', $value), "\0");
        if ($bytes === '' || ord($bytes[0]) & 0x80) {
            $bytes = "\0".$bytes;
        }

        return self::tlv(0x02, $bytes);
    }

    public static function boolean(bool $value): string
    {
        return self::tlv(0x01, $value ? "\xFF" : "\0");
    }

    public static function oid(string $dotted): string
    {
        $arcs = array_map('intval', explode('.', $dotted));
        $bytes = chr(40 * $arcs[0] + $arcs[1]);
        foreach (array_slice($arcs, 2) as $arc) {
            $chunk = chr($arc & 0x7F);
            while ($arc >>= 7) {
                $chunk = chr(0x80 | ($arc & 0x7F)).$chunk;
            }
            $bytes .= $chunk;
        }

        return self::tlv(0x06, $bytes);
    }

    public static function utf8(string $value): string
    {
        return self::tlv(0x0C, $value);
    }

    public static function octetString(string $value): string
    {
        return self::tlv(0x04, $value);
    }

    public static function bitString(string $value, int $unusedBits = 0): string
    {
        return self::tlv(0x03, chr($unusedBits).$value);
    }

    /**
     * RFC 5280 §4.1.2.5: UTCTime through 2049, GeneralizedTime afterwards.
     */
    public static function time(DateTimeInterface $at): string
    {
        $utc = \DateTimeImmutable::createFromInterface($at)->setTimezone(new \DateTimeZone('UTC'));

        return (int) $utc->format('Y') < 2050
            ? self::tlv(0x17, $utc->format('ymdHis').'Z')
            : self::tlv(0x18, $utc->format('YmdHis').'Z');
    }

    /**
     * Reads one TLV at $offset.
     *
     * @return array{tag: int, content: string, raw: string, next: int}
     */
    public static function read(string $der, int $offset = 0): array
    {
        $total = strlen($der);
        if ($offset + 2 > $total) {
            throw new InvalidArgumentException('Truncated DER.');
        }
        $tag = ord($der[$offset]);
        $length = ord($der[$offset + 1]);
        $header = 2;
        if ($length & 0x80) {
            $count = $length & 0x7F;
            if ($count === 0 || $count > 4 || $offset + 2 + $count > $total) {
                throw new InvalidArgumentException('Invalid DER length.');
            }
            $length = (int) hexdec(bin2hex(substr($der, $offset + 2, $count)));
            $header += $count;
        }
        if ($offset + $header + $length > $total) {
            throw new InvalidArgumentException('Truncated DER.');
        }

        return [
            'tag' => $tag,
            'content' => substr($der, $offset + $header, $length),
            'raw' => substr($der, $offset, $header + $length),
            'next' => $offset + $header + $length,
        ];
    }

    public static function fromPem(string $pem): string
    {
        if (preg_match('/-----BEGIN ([A-Z ]+)-----(.+?)-----END \1-----/s', $pem, $m) !== 1) {
            throw new InvalidArgumentException('Invalid PEM.');
        }
        $der = base64_decode(preg_replace('/\s+/', '', $m[2]) ?? '', true);
        if ($der === false || $der === '') {
            throw new InvalidArgumentException('Invalid PEM.');
        }

        return $der;
    }

    public static function toPem(string $der, string $label): string
    {
        return "-----BEGIN {$label}-----\n".chunk_split(base64_encode($der), 64, "\n")."-----END {$label}-----\n";
    }
}
