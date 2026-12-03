<?php

declare(strict_types=1);

namespace Modules\Zones\Enums;

/**
 * `published` = in the DNSKEY RRset without signing (pre-publish, or post-rollover until caches expire);
 * `active` = signing; `retired` = gone from the zone (docs/12 §2.1);
 * `ds_only` = KSK whose DS is at the parent but which is not in the DNSKEY RRset (Double-DS, RFC 7583 §3.3.2): the
 * incoming key before the swap (`published_at` = DS seen at the parent, null until then) or the outgoing one after
 * it (`inactive_at` set) until its DS is withdrawn.
 */
enum DnssecKeyState: string
{
    case Published = 'published';
    case Active = 'active';
    case DsOnly = 'ds_only';
    case Retired = 'retired';
}
