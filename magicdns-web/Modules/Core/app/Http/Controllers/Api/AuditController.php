<?php

declare(strict_types=1);

namespace Modules\Core\Http\Controllers\Api;

use Dedoc\Scramble\Attributes\QueryParameter;
use Illuminate\Http\Request;
use Illuminate\Http\Resources\Json\AnonymousResourceCollection;
use Modules\Core\Http\Resources\ActivityResource;
use Modules\Core\Support\AuditLog;

/**
 * GET /api/v1/audit (docs/08): the activity log, newest first.
 */
final class AuditController
{
    /**
     * List audit entries.
     */
    #[QueryParameter('filter[causer]', description: 'User ULID who performed the action.', type: 'string')]
    #[QueryParameter('filter[subject_type]', description: 'Object type (model basename): Zone, Record, Node, User…', type: 'string')]
    #[QueryParameter('filter[event]', description: 'created | updated | deleted (model events).', type: 'string')]
    #[QueryParameter('filter[description]', description: 'Partial match on the action description.', type: 'string')]
    #[QueryParameter('filter[from]', description: 'ISO-8601, inclusive.', type: 'string', format: 'date-time')]
    #[QueryParameter('filter[to]', description: 'ISO-8601, inclusive.', type: 'string', format: 'date-time')]
    #[QueryParameter('sort', description: '`created_at` or `-created_at` (default).', type: 'string')]
    #[QueryParameter('page', type: 'integer')]
    #[QueryParameter('per_page', description: '1–200, default 50.', type: 'integer')]
    public function index(Request $request): AnonymousResourceCollection
    {
        return ActivityResource::collection(AuditLog::paginate($request, 50));
    }
}
