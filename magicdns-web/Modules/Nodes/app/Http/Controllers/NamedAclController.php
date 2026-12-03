<?php

declare(strict_types=1);

namespace Modules\Nodes\Http\Controllers;

use Illuminate\Http\JsonResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Validation\Rule;
use Illuminate\Validation\ValidationException;
use Modules\Filtering\Support\IpNetwork;
use Modules\Nodes\Actions\ResolveNodeConfigAction;
use Modules\Nodes\Models\NamedAcl;
use Modules\Nodes\Models\NodeSetting;

/**
 * Named ACLs (docs/16 C6), Web and API v1 (settings.manage). Referenced as `acl:<name>`; the name is fixed after
 * creation and an ACL in use cannot be deleted (validation error listing where).
 */
final class NamedAclController
{
    public function index(): JsonResponse
    {
        $usage = self::usage();

        return response()->json(['data' => NamedAcl::query()->orderBy('name')->get()->map(fn (NamedAcl $acl): array => [
            ...self::present($acl),
            'used_by' => $usage[$acl->name] ?? [],
        ])->values()]);
    }

    public function store(Request $request): JsonResponse|RedirectResponse
    {
        $data = $request->validate([
            'name' => ['required', 'string', 'max:80', 'regex:'.NamedAcl::NAME_PATTERN, Rule::unique('named_acls', 'name')],
            ...self::rules(),
        ]);
        $acl = NamedAcl::query()->create(['name' => $data['name'], 'cidrs' => self::cidrs($data['cidrs']), 'description' => $data['description'] ?? null]);

        return $request->is('api/*')
            ? response()->json(['data' => self::present($acl)], 201)
            : back()->with('success', __('ACL :name created.', ['name' => $acl->name]));
    }

    public function update(Request $request, NamedAcl $acl, ResolveNodeConfigAction $resolve): JsonResponse|RedirectResponse
    {
        $data = $request->validate(self::rules());
        $acl->update(['cidrs' => self::cidrs($data['cidrs']), 'description' => $data['description'] ?? null]);
        // Every node using it (directly or through any scope) gets a new revision if its result changed.
        $resolve->handle();

        return $request->is('api/*')
            ? response()->json(['data' => self::present($acl)])
            : back()->with('success', __('ACL :name saved.', ['name' => $acl->name]));
    }

    public function destroy(Request $request, NamedAcl $acl): JsonResponse|RedirectResponse
    {
        $usedBy = self::usage()[$acl->name] ?? [];
        if ($usedBy !== []) {
            // Web: back with the message next to the ACL; API: 422 with the same error.
            throw ValidationException::withMessages(['acl' => __('ACL in use by: :where', ['where' => implode(', ', $usedBy)])]);
        }
        $acl->delete();

        return $request->is('api/*') ? response()->json(null, 204) : back()->with('success', __('ACL removed.'));
    }

    /**
     * @return array<string, mixed>
     */
    private static function rules(): array
    {
        return [
            'cidrs' => ['required', 'array', 'min:1', 'max:500'],
            'cidrs.*' => ['string', 'max:64', function (string $attribute, mixed $value, \Closure $fail): void {
                if (IpNetwork::normalize((string) $value, 4) === null && IpNetwork::normalize((string) $value, 6) === null) {
                    $fail(__('Use an IPv4/IPv6 address or CIDR.'));
                }
            }],
            'description' => ['nullable', 'string', 'max:255'],
        ];
    }

    /**
     * @param  array<int, string>  $cidrs
     * @return list<string>
     */
    private static function cidrs(array $cidrs): array
    {
        return array_values(array_unique(array_map(
            fn (string $c): string => (string) (IpNetwork::normalize($c, 4) ?? IpNetwork::normalize($c, 6)),
            $cidrs,
        )));
    }

    /**
     * @return array{id: string, name: string, cidrs: list<string>, description: string|null}
     */
    private static function present(NamedAcl $acl): array
    {
        return ['id' => $acl->id, 'name' => $acl->name, 'cidrs' => $acl->cidrs, 'description' => $acl->description];
    }

    /**
     * ACL name => settings referencing it ("<scope>/<section>"); also shown on Settings › Security (M-CFG-SEG).
     *
     * @return array<string, list<string>>
     */
    public static function usage(): array
    {
        $usage = [];
        foreach (NodeSetting::query()->get() as $setting) {
            $config = $setting->config;
            array_walk_recursive($config, function (mixed $value) use (&$usage, $setting): void {
                if (is_string($value) && str_starts_with($value, 'acl:')) {
                    $where = ($setting->scope_type === 'global' ? 'global' : $setting->scope_type.':'.$setting->scope_id).'/'.$setting->section;
                    $usage[substr($value, 4)][] = $where;
                }
            });
        }

        return array_map(fn (array $w): array => array_values(array_unique($w)), $usage);
    }
}
