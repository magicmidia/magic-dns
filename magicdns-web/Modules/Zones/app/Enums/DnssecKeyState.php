<?php

declare(strict_types=1);

namespace Modules\Zones\Enums;

/**
 * `published` = in the DNSKEY RRset without signing (pre-publish, or post-rollover until caches expire);
 * `active` = signing; `retired` = gone from the zone (docs/12 §2.1).
 */
enum DnssecKeyState: string
{
    case Published = 'published';
    case Active = 'active';
    case Retired = 'retired';
}
