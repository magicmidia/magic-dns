<?php

declare(strict_types=1);

namespace Modules\Nodes\Actions;

use Modules\Nodes\Models\Node;
use Modules\Nodes\States\Isolated;
use Modules\Nodes\Support\CertificateAuthority;

/**
 * Issues the node's mTLS client certificate (docs/07 §1): CN = node ULID, SAN DNS = node name, clientAuth, 30 days.
 */
final readonly class RenewNodeCertificateAction
{
    public function __construct(private CertificateAuthority $ca) {}

    public function handle(Node $node, string $csrPem): string
    {
        abort_if($node->status instanceof Isolated, 409, 'Node is isolated.');

        return $this->ca->signCsr($csrPem, $node->id, [$node->name], [], 30, ['clientAuth']);
    }
}
