<?php

declare(strict_types=1);

namespace Modules\Zones\Http\Controllers;

use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Validation\Rule;
use Inertia\Inertia;
use Inertia\Response;
use Modules\Zones\Actions\CreateTsigKeyAction;
use Modules\Zones\Actions\DeleteTsigKeyAction;
use Modules\Zones\Enums\TsigAlgorithm;
use Modules\Zones\Models\TsigKey;
use Modules\Zones\Models\Zone;

/**
 * Security → TSIG keys (docs/12 §4); `security.manage`. The secret is flashed once, on creation.
 */
final class TsigKeyController
{
    public function index(): Response
    {
        $usage = [];
        foreach (Zone::query()->whereNotNull('transfer_tsig_key_id')->orWhereNotNull('tsig_key_id')->orderBy('name')->get(['name', 'transfer_tsig_key_id', 'tsig_key_id']) as $zone) {
            $usage[(string) ($zone->transfer_tsig_key_id ?? $zone->tsig_key_id)][] = $zone->name;
        }

        return Inertia::render('Zones::TsigKeys', [
            'keys' => TsigKey::query()->orderBy('name')->get()->map(fn (TsigKey $k): array => [
                'id' => $k->id,
                'name' => $k->name,
                'algorithm' => $k->algorithm->value,
                'zones' => $usage[$k->id] ?? [],
                'created_at' => $k->created_at?->toIso8601String(),
            ]),
            'algorithms' => array_column(TsigAlgorithm::cases(), 'value'),
        ]);
    }

    public function store(Request $request, CreateTsigKeyAction $create): RedirectResponse
    {
        ['key' => $key, 'secret' => $secret] = self::create($request, $create);
        Inertia::flash('tsigSecret', ['name' => $key->name, 'algorithm' => $key->algorithm->value, 'secret' => $secret]);

        return back()->with('success', __('TSIG key created.'));
    }

    /**
     * Shared with the API: `{name, algorithm?, secret?}`.
     *
     * @return array{key: TsigKey, secret: string}
     */
    public static function create(Request $request, CreateTsigKeyAction $create): array
    {
        $data = $request->validate([
            'name' => ['required', 'string', 'max:253'],
            'algorithm' => ['sometimes', 'string', Rule::enum(TsigAlgorithm::class)],
            'secret' => ['nullable', 'string', 'max:1024'],
        ]);

        return $create->handle($data['name'], TsigAlgorithm::tryFrom($data['algorithm'] ?? '') ?? TsigAlgorithm::HmacSha256, $data['secret'] ?? null);
    }

    public function destroy(TsigKey $tsigKey, DeleteTsigKeyAction $delete): RedirectResponse
    {
        $delete->handle($tsigKey);

        return back()->with('success', __('TSIG key deleted.'));
    }
}
