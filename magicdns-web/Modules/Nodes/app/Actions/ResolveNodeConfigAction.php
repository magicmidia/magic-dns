<?php

declare(strict_types=1);

namespace Modules\Nodes\Actions;

use Illuminate\Support\Facades\DB;
use Modules\Core\Support\Dialect;
use Modules\Drivers\Support\DriverManager;
use Modules\Nodes\Http\Controllers\TlsCertificateController;
use Modules\Nodes\Models\NamedAcl;
use Modules\Nodes\Models\Node;
use Modules\Nodes\Models\NodeConfig;
use Modules\Nodes\Models\NodeSetting;
use Modules\Nodes\Models\TlsCertificate;
use Modules\Nodes\Support\NodeConfigSchema;

/**
 * Resolves the NodeConfig of magic-dnsd nodes (docs/16 C6): per section node > cluster > global (the whole section,
 * no deep merge), `acl:<name>` expanded; a section set at no scope stays absent (the node keeps its TOML). A node gets
 * a new revision only when its result changed; changed nodes are announced on magicdns_node_config_changed.
 */
final class ResolveNodeConfigAction
{
    /**
     * @param  list<string>|null  $nodeIds  null = every magic-dnsd node
     * @return list<string> ids of the nodes whose configuration changed
     */
    public function handle(?array $nodeIds = null): array
    {
        return DB::transaction(function () use ($nodeIds): array {
            $nodes = Node::query()->where('driver_type', DriverManager::NATIVE)
                ->when($nodeIds !== null, fn ($q) => $q->whereIn('id', $nodeIds))
                ->get(['id', 'cluster_id', 'monitoring']);
            if ($nodes->isEmpty()) {
                return [];
            }

            $settings = NodeSetting::query()->get()->groupBy(fn (NodeSetting $s): string => $s->scope_type.':'.$s->scope_id);
            $acls = NamedAcl::query()->pluck('cidrs', 'name')->all();
            // Servable certificates only (the gw_v1_tls_certificates rows).
            $certificates = TlsCertificate::query()->whereNotNull('cert_pem')->whereNotNull('private_key')
                ->get(['id', 'cluster_id', 'usage', 'not_after'])->all();
            $current = NodeConfig::query()->whereIn('node_id', $nodes->modelKeys())->lockForUpdate()->get()->keyBy('node_id');
            // Global max + 1 instead of a sequence (portable): two concurrent runs may hand out the same number to
            // different nodes, but per node the revision only ever grows, which is all the node compares.
            $revision = (int) NodeConfig::query()->max('revision');
            $changed = [];

            foreach ($nodes as $node) {
                $config = self::resolve($node, $settings->all(), $acls);
                // M-CFG-LOGS "ignore monitoring": the node drops its own monitoring probe (C32) from the query log.
                $probe = $node->monitoring['test_query'] ?? null;
                if (($config['logging']['ignore_monitoring'] ?? false) === true && is_string($probe) && $probe !== '') {
                    $config['logging']['monitoring_names'] = [$probe];
                }
                $tls = self::certificates($node, $certificates);
                if ($tls !== []) {
                    $config['tls_certificates'] = $tls;
                }
                $existing = $current->get($node->id);
                if ($existing === null ? $config === [] : $existing->config == $config) {
                    continue;
                }

                NodeConfig::query()->updateOrCreate(['node_id' => $node->id], ['revision' => ++$revision, 'config' => $config]);
                $changed[] = $node->id;
            }

            if ($changed !== []) {
                Dialect::notify('magicdns_node_config_changed', [
                    'node_ids' => $nodeIds === null && count($changed) === $nodes->count() ? null : $changed,
                    'revision' => $revision,
                ]);
            }

            return $changed;
        });
    }

    /**
     * Effective configuration of one node plus where each section comes from (node, cluster, global; absent = toml).
     *
     * @param  array<string, iterable<NodeSetting>>  $settings  grouped by "scope_type:scope_id"
     * @param  array<string, list<string>>  $acls
     * @param  array<string, string>  $sources  filled with the origin of each section
     * @return array<string, array<string, mixed>>
     */
    public static function resolve(Node $node, array $settings, array $acls, array &$sources = []): array
    {
        $bySection = function (string $key) use ($settings): array {
            $out = [];
            foreach ($settings[$key] ?? [] as $setting) {
                $out[$setting->section] = $setting->config;
            }

            return $out;
        };
        $layers = [
            'node' => $bySection('node:'.$node->id),
            'cluster' => $node->cluster_id === null ? [] : $bySection('cluster:'.$node->cluster_id),
            'global' => $bySection('global:'),
        ];

        $config = [];
        $sources = [];
        foreach (NodeConfigSchema::SECTIONS as $section) {
            $sources[$section] = 'toml';
            foreach ($layers as $scope => $sections) {
                if (isset($sections[$section])) {
                    $config[$section] = self::expandAcls($section, $sections[$section], $acls);
                    $sources[$section] = $scope;
                    break;
                }
            }
        }

        return $config;
    }

    /**
     * Certificate each transport of the node serves (docs/16 C36): among the certificates marked for that transport
     * (`usage`) and not expired, the node's cluster beats global, then the latest expiry. A transport no certificate is marked for is
     * left out: the node serves its default (the cluster's, else the global one, chosen by the gateway).
     *
     * @param  list<TlsCertificate>  $certificates
     * @return array<string, string> transport (dot|doh|doq|xot) => certificate id
     */
    public static function certificates(Node $node, array $certificates): array
    {
        $out = [];
        foreach (TlsCertificateController::USAGES as $transport) {
            $best = null;
            foreach ($certificates as $c) {
                if (! in_array($transport, $c->usage ?? [], true) || ($c->cluster_id !== null && $c->cluster_id !== $node->cluster_id)
                    || ($c->not_after !== null && $c->not_after->isPast())) {
                    continue;
                }
                $rank = [$c->cluster_id !== null, $c->not_after?->getTimestamp() ?? 0, $c->id];
                if ($best === null || $rank > $best[0]) {
                    $best = [$rank, $c->id];
                }
            }
            if ($best !== null) {
                $out[$transport] = $best[1];
            }
        }

        return $out;
    }

    /**
     * @param  array<string, mixed>  $section
     * @param  array<string, list<string>>  $acls
     * @return array<string, mixed>
     */
    private static function expandAcls(string $name, array $section, array $acls): array
    {
        foreach (NodeConfigSchema::CIDR_LISTS[$name] ?? [] as $field) {
            $expanded = [];
            foreach ((array) ($section[$field] ?? []) as $entry) {
                // A deleted ACL cannot be referenced (DELETE /acls is refused while in use); unknown = nothing.
                $expanded = [...$expanded, ...(str_starts_with((string) $entry, 'acl:') ? ($acls[substr((string) $entry, 4)] ?? []) : [(string) $entry])];
            }
            $section[$field] = array_values(array_unique($expanded));
        }

        return $section;
    }
}
