<?php

declare(strict_types=1);

namespace Modules\Zones\Http\Controllers;

use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Validation\Rule;
use Illuminate\Validation\ValidationException;
use Modules\Zones\Models\EppRegistry;
use Modules\Zones\Support\DomainName;

/**
 * EPP registries for DS submission (docs/16 C35, M-CFG-INTEG "Registro de domínios EPP"). An empty password on
 * update keeps the stored one; the password never comes back in props.
 */
final class EppRegistryController
{
    public function store(Request $request): RedirectResponse
    {
        EppRegistry::query()->create(self::input($request, null));

        return back()->with('success', __('Registry saved.'));
    }

    public function update(EppRegistry $eppRegistry, Request $request): RedirectResponse
    {
        $eppRegistry->update(self::input($request, $eppRegistry));

        return back()->with('success', __('Registry saved.'));
    }

    public function destroy(EppRegistry $eppRegistry): RedirectResponse
    {
        $eppRegistry->delete();

        return back()->with('success', __('Registry deleted.'));
    }

    /**
     * @return array<string, mixed>
     */
    private static function input(Request $request, ?EppRegistry $registry): array
    {
        $data = $request->validate([
            'name' => ['required', 'string', 'max:120', Rule::unique('epp_registries', 'name')->ignore($registry?->id)],
            'host' => ['required', 'string', 'max:255'],
            'port' => ['required', 'integer', 'between:1,65535'],
            'username' => ['required', 'string', 'max:120'],
            'password' => [$registry === null ? 'required' : 'nullable', 'string', 'max:255'],
            'suffixes' => ['required', 'array', 'min:1', 'max:50'],
            'suffixes.*' => ['string', 'max:253'],
        ]);
        if (filter_var($data['host'], FILTER_VALIDATE_IP) === false && DomainName::absolute($data['host']) === null) {
            throw ValidationException::withMessages(['host' => __('Invalid host.')]);
        }
        $suffixes = [];
        foreach ($data['suffixes'] as $i => $suffix) {
            $suffixes[] = DomainName::absolute((string) $suffix) ?? throw ValidationException::withMessages(["suffixes.{$i}" => __('Invalid zone name.')]);
        }

        return [
            'name' => trim($data['name']), 'host' => $data['host'], 'port' => (int) $data['port'], 'username' => $data['username'],
            ...((string) ($data['password'] ?? '') === '' ? [] : ['password' => $data['password']]),
            'suffixes' => array_values(array_unique($suffixes)),
        ];
    }
}
