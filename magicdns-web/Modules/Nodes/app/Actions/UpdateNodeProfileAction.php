<?php

declare(strict_types=1);

namespace Modules\Nodes\Actions;

use Illuminate\Support\Facades\Validator;
use Illuminate\Validation\ValidationException;
use Modules\Nodes\Jobs\MonitorNodesJob;
use Modules\Nodes\Models\Node;

/**
 * Identification and monitoring of a server (docs/16 C32, steps "Identificação" and "Monitoramento" of the form).
 * Turning `withdraw_ns` off while NS records are withdrawn puts them back on the next good check.
 */
final class UpdateNodeProfileAction
{
    public const array ENVIRONMENTS = ['production', 'staging', 'development', 'lab'];

    /**
     * @param  array<string, mixed>  $input
     *
     * @throws ValidationException
     */
    public function handle(Node $node, array $input): Node
    {
        $data = Validator::make($input, [
            'label' => ['sometimes', 'nullable', 'string', 'max:120'],
            'location' => ['sometimes', 'nullable', 'string', 'max:120'],
            'environment' => ['sometimes', 'nullable', 'in:'.implode(',', self::ENVIRONMENTS)],
            'ipv4' => ['sometimes', 'nullable', 'ipv4'],
            'ipv6' => ['sometimes', 'nullable', 'ipv6'],
            'monitoring' => ['sometimes', 'nullable', 'array'],
            'monitoring.interval_seconds' => ['required_with:monitoring', 'integer', 'between:10,3600'],
            'monitoring.timeout_ms' => ['required_with:monitoring', 'integer', 'between:100,30000'],
            'monitoring.test_query' => ['nullable', 'string', 'max:255', 'regex:/^([A-Za-z0-9_*-]+\.)*[A-Za-z0-9_-]*\.?$/'],
            'monitoring.lag_threshold_seconds' => ['required_with:monitoring', 'integer', 'between:1,86400'],
            'monitoring.alert' => ['required_with:monitoring', 'boolean'],
            'monitoring.withdraw_ns' => ['required_with:monitoring', 'boolean'],
        ])->validate();

        if (array_key_exists('monitoring', $data) && $data['monitoring'] !== null) {
            $data['monitoring'] = array_intersect_key([...MonitorNodesJob::defaults(), ...$data['monitoring']], MonitorNodesJob::defaults());
        }

        $node->fill($data)->save();

        return $node;
    }
}
