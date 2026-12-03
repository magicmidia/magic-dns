<?php

declare(strict_types=1);

namespace Modules\Filtering\Listeners;

use Modules\Filtering\Actions\CompileFilterBundleAction;
use Modules\Zones\Events\TsigKeyRotatedEvent;

/**
 * The RPZ export carries its TSIG secret in the bundle (docs/16 C8): a rotated key needs a new bundle revision.
 */
final readonly class RecompileOnTsigRotation
{
    public function __construct(private CompileFilterBundleAction $compile) {}

    public function rotated(TsigKeyRotatedEvent $event): void
    {
        if ($event->name === CompileFilterBundleAction::RPZ_KEY) {
            $this->compile->handle();
        }
    }
}
