<?php

declare(strict_types=1);

namespace Modules\Core\Console;

use Illuminate\Console\Command;
use Modules\Core\Support\AuditChain;

/**
 * Checks the activity_log hash chain (docs/16 C12). Exit 1 lists every broken link.
 */
class AuditVerifyCommand extends Command
{
    protected $signature = 'magicdns:audit:verify';

    protected $description = 'Verify the immutable audit hash chain';

    public function handle(): int
    {
        $broken = AuditChain::verify();
        AuditChain::remember($broken);
        if ($broken === []) {
            $this->info('Cadeia de auditoria íntegra.');

            return self::SUCCESS;
        }

        $this->error(sprintf('Cadeia de auditoria quebrada em %d linha(s).', count($broken)));
        $this->table(['id', 'chain_seq', 'problem'], $broken);

        return self::FAILURE;
    }
}
