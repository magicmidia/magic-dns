<?php

declare(strict_types=1);

namespace Modules\Zones\Enums;

/**
 * DNSSEC signing algorithms (docs/12 §2.1).
 */
enum DnssecAlgorithm: int
{
    case RsaSha256 = 8;
    case EcdsaP256Sha256 = 13;
    case EcdsaP384Sha384 = 14;
    case Ed25519 = 15;

    public function label(): string
    {
        return match ($this) {
            self::RsaSha256 => 'RSASHA256',
            self::EcdsaP256Sha256 => 'ECDSAP256SHA256',
            self::EcdsaP384Sha384 => 'ECDSAP384SHA384',
            self::Ed25519 => 'ED25519',
        };
    }
}
