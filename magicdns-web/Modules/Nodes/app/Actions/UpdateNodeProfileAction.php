<?php

declare(strict_types=1);

namespace Modules\Nodes\Actions;

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Validator;
use Illuminate\Validation\Rule;
use Illuminate\Validation\ValidationException;
use Modules\Nodes\Events\NodeConfigSavedEvent;
use Modules\Nodes\Jobs\MonitorNodesJob;
use Modules\Nodes\Models\Node;
use Modules\Nodes\Models\NodeSetting;
use Modules\Nodes\Support\NodeConfigSchema;
use Modules\Nodes\Support\NodeDetail;

/**
 * Server profile of the add-server form (docs/16 C32 / M-SRV): identification, declared roles, the steps
 * Transferência / Resolução / Protocolos (`service`, kept as declared) and monitoring. On magic-dnsd, `config` carries
 * the node-config sections those steps change (transfer, recursion, listen; whole sections), written at the node scope
 * like PUT settings/node-config/{section}?scope=node:{id} so they reach the node.
 * Turning `withdraw_ns` off while NS records are withdrawn puts them back on the next good check.
 */
final readonly class UpdateNodeProfileAction
{
    public const array ENVIRONMENTS = ['production', 'staging', 'development', 'lab'];

    /** Request keys this action reads (Web and API). */
    public const array FIELDS = ['label', 'location', 'environment', 'ipv4', 'ipv6', 'server_roles', 'service', 'config', 'monitoring'];

    /** Node-config sections the form may write (magic-dnsd only). */
    public const array CONFIG_SECTIONS = ['transfer', 'recursion', 'listen'];

    public function __construct(private ResolveNodeConfigAction $resolve) {}

    /**
     * @param  array<string, mixed>  $input
     *
     * @throws ValidationException
     */
    public function handle(Node $node, array $input, ?string $userId = null): Node
    {
        $list = fn (int $max): array => ['sometimes', 'array', "max:{$max}"];
        $serviceRules = [
            // shortcut: reads Zones' table directly (like FilteringController), no Zones TSIG read contract yet.
            'service.transfer.tsig_key' => ['sometimes', 'nullable', 'string', 'max:255', Rule::exists('tsig_keys', 'name')],
            'service.transfer.ixfr' => ['sometimes', 'boolean'],
            'service.transfer.allow_transfer' => $list(100),
            'service.transfer.allow_transfer.*' => ['string', 'max:100', NodeConfigSchema::cidrOrAcl()],
            'service.transfer.also_notify' => $list(16),
            'service.transfer.also_notify.*' => ['string', 'max:64', NodeConfigSchema::notifyTarget()],
            'service.transfer.notify' => ['sometimes', 'boolean'],
            'service.transfer.xot' => ['sometimes', 'boolean'],
            'service.resolution.internal_zones' => $list(500),
            'service.resolution.internal_zones.*' => ['string', 'max:253', 'regex:/^([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.?$/i'],
            'service.resolution.upstreams' => $list(32),
            'service.resolution.upstreams.*' => ['string', 'max:255', 'regex:#^((tls|https|quic|h3)://)?[^\s/][^\s]*$#i'],
            'service.resolution.allow' => $list(500),
            'service.resolution.allow.*' => ['string', 'max:100', NodeConfigSchema::cidrOrAcl()],
            'service.resolution.dnssec_validation' => ['sometimes', 'boolean'],
            'service.resolution.qname_minimization' => ['sometimes', 'boolean'],
            'service.protocols.dns' => ['sometimes', 'boolean'],
            'service.protocols.dot' => $list(16),
            'service.protocols.dot.*' => ['string', 'max:64', NodeConfigSchema::endpoint()],
            'service.protocols.doh' => $list(16),
            'service.protocols.doh.*' => ['string', 'max:64', NodeConfigSchema::endpoint()],
            'service.protocols.doq' => $list(16),
            'service.protocols.doq.*' => ['string', 'max:64', NodeConfigSchema::endpoint()],
        ];
        $data = Validator::make($input, [
            'label' => ['sometimes', 'nullable', 'string', 'max:120'],
            'location' => ['sometimes', 'nullable', 'string', 'max:120'],
            'environment' => ['sometimes', 'nullable', 'in:'.implode(',', self::ENVIRONMENTS)],
            'ipv4' => ['sometimes', 'nullable', 'ipv4'],
            'ipv6' => ['sometimes', 'nullable', 'ipv6'],
            'server_roles' => ['sometimes', 'nullable', 'array'],
            'server_roles.*' => ['distinct', 'in:'.implode(',', Node::SERVER_ROLES)],
            'service' => ['sometimes', 'nullable', 'array:transfer,resolution,protocols'],
            ...$serviceRules,
            'config' => ['sometimes', 'array:'.implode(',', self::CONFIG_SECTIONS)],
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
        if (isset($data['server_roles'])) {
            $data['server_roles'] = array_values($data['server_roles']);
        }
        if (isset($data['service'])) {
            // Only the known keys (an `array` rule lets nested unknown keys through).
            $service = [];
            foreach (array_keys($serviceRules) as $key) {
                if (! str_ends_with($key, '.*') && data_get($data, $key) !== null) {
                    data_set($service, substr($key, 8), data_get($data, $key));
                }
            }
            $data['service'] = $service;
        }

        $config = $data['config'] ?? [];
        // User decision (docs/06, Onda 12): on magic-dnsd, adding/removing the `recursive` role turns recursion on/off
        // at the node scope, from the section the form sent or else the stored one (named ACLs intact).
        if (! $node->isExternal() && array_key_exists('server_roles', $data)) {
            $recursive = in_array('recursive', $data['server_roles'] ?? [], true);
            if (in_array('recursive', $node->server_roles ?? [], true) !== $recursive) {
                $recursion = $config['recursion'] ?? NodeDetail::rawSections($node)['recursion'];
                if (! is_array($recursion)) {
                    throw ValidationException::withMessages(['config.recursion' => __('Send the whole recursion section: none is stored for this node yet.')]);
                }
                $config['recursion'] = [...$recursion, 'enabled' => $recursive];
            }
        }

        $sections = [];
        foreach ($config as $section => $sectionConfig) {
            if ($node->isExternal()) {
                throw ValidationException::withMessages(['config' => __('Node configuration only applies to magic-dnsd nodes.')]);
            }
            try {
                $sections[$section] = NodeConfigSchema::validate($section, $sectionConfig);
            } catch (ValidationException $e) {
                throw ValidationException::withMessages(collect($e->errors())->mapWithKeys(fn (array $m, string $k): array => ["config.{$section}.{$k}" => $m])->all());
            }
        }
        unset($data['config']);

        DB::transaction(function () use ($node, $data, $sections, $userId): void {
            $node->fill($data)->save();
            foreach ($sections as $section => $config) {
                NodeSetting::query()->updateOrCreate(
                    ['scope_type' => 'node', 'scope_id' => $node->id, 'section' => $section],
                    ['config' => $config, 'updated_by' => $userId],
                );
            }
        });
        // The monitoring probe name reaches the node's logging section ("ignore monitoring").
        if ($sections !== [] || $node->wasChanged('monitoring')) {
            $this->resolve->handle([$node->id]);
        }
        foreach (array_keys($sections) as $section) {
            event(new NodeConfigSavedEvent($section, 'node', $node->id));
        }

        return $node;
    }
}
