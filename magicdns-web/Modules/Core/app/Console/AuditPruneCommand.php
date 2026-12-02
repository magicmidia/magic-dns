<?php

declare(strict_types=1);

namespace Modules\Core\Console;

use Illuminate\Console\Command;
use Modules\Core\Support\AuditChain;

/**
 * Audit retention (LogSettings.audit_retention_days): the only path allowed to delete activity_log rows.
 */
class AuditPruneCommand extends Command
{
    protected $signature = 'magicdns:audit:prune';

    protected $description = 'Delete audit rows older than the configured retention';

    public function handle(): int
    {
        $this->info(sprintf('%d linha(s) de auditoria removida(s).', AuditChain::prune()));

        return self::SUCCESS;
    }
}
