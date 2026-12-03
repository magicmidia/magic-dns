<?php

declare(strict_types=1);

namespace Modules\Zones\Support\Epp;

use RuntimeException;

/**
 * EPP connection failure or a result code outside 1xxx.
 */
final class EppException extends RuntimeException {}
