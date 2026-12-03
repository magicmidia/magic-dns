<?php

declare(strict_types=1);

namespace Modules\Zones\Http\Controllers;

use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Arr;
use Illuminate\Support\Facades\DB;
use Illuminate\Validation\Rule;
use Illuminate\Validation\ValidationException;
use Inertia\Inertia;
use Inertia\Response;
use Modules\Core\Settings\GeneralSettings;
use Modules\Core\Settings\SecuritySettings;
use Modules\Filtering\Contracts\RpzConsumers;
use Modules\Nodes\Http\Controllers\NamedAclController;
use Modules\Zones\Actions\CompileCatalogZoneAction;
use Modules\Zones\Actions\PublishZoneAction;
use Modules\Zones\Actions\RotateTsigKeyAction;
use Modules\Zones\Actions\UpdateZoneTransferAction;
use Modules\Zones\Enums\DnssecKeyRole;
use Modules\Zones\Enums\RecordType;
use Modules\Zones\Enums\ZoneType;
use Modules\Zones\Models\DnssecKey;
use Modules\Zones\Models\EppRegistry;
use Modules\Zones\Models\TsigKey;
use Modules\Zones\Models\Zone;
use Modules\Zones\Models\ZoneUpdateGrant;
use Modules\Zones\Settings\DnssecSettings;
use Modules\Zones\Settings\TransferSettings;
use Modules\Zones\Settings\ZoneDefaultsSettings;
use Modules\Zones\Support\DnssecPolicy;
use Modules\Zones\Support\DomainName;

/**
 * Settings screens of the mock (docs/16 §6.3) backed by Zones: M-CFG-ZONAS (C34/C26), M-CFG-DNSSEC (C35),
 * M-CFG-XFR (C31/C7) and M-CFG-SEG (C37). Node-side keys (transfer, hardening, RRL, recursion, logging) are the
 * global node-config sections of C6, shown here read-only and saved through `PUT settings/node-config/{section}`.
 */
final class ZoneSettingsController
{
    // ---- M-CFG-ZONAS -------------------------------------------------------------------------------------------

    public function zones(): Response
    {
        return Inertia::render('Zones::Settings/Zones', [
            'settings' => [...app(ZoneDefaultsSettings::class)->toArray(), 'default_ttl' => app(GeneralSettings::class)->default_ttl],
            'templates' => RecordTemplateController::list(),
            'recordTypes' => array_column(RecordType::cases(), 'value'),
            'zoneClasses' => ['external', 'internal', 'reverse'],
        ]);
    }

    public function updateZones(Request $request): RedirectResponse
    {
        $ns = ['present', 'array', 'max:13'];
        $data = $request->validate([
            'default_ttl' => ['required', 'integer', 'between:0,2147483647'],
            'soa_refresh' => ['required', 'integer', 'between:1,2147483647'],
            'soa_retry' => ['required', 'integer', 'between:1,2147483647'],
            'soa_expire' => ['required', 'integer', 'between:1,2147483647'],
            'soa_minimum' => ['required', 'integer', 'between:0,2147483647'],
            'soa_admin_email' => ['present', 'nullable', 'email', 'max:255'],
            'ns_ttl' => ['required', 'integer', 'between:0,2147483647'],
            'serial_format' => ['required', Rule::in(['date', 'epoch', 'increment'])],
            'default_ns' => ['required', 'array'],
            'default_ns.external' => $ns, 'default_ns.internal' => $ns, 'default_ns.reverse' => $ns,
            'default_ns.*.*' => ['string', 'max:253'],
            'validate_targets' => ['required', 'boolean'],
            'validate_cname_apex' => ['required', 'boolean'],
            'warn_low_ttl' => ['required', 'boolean'],
            'two_step_publish' => ['required', 'boolean'],
            'require_approval' => ['required', 'boolean'],
        ]);

        $defaultNs = [];
        foreach (['external', 'internal', 'reverse'] as $class) {
            foreach ($data['default_ns'][$class] as $i => $name) {
                $defaultNs[$class][] = DomainName::absolute((string) $name)
                    ?? throw ValidationException::withMessages(["default_ns.{$class}.{$i}" => __('Invalid primary name server.')]);
            }
            $defaultNs[$class] ??= [];
        }

        $general = app(GeneralSettings::class);
        $general->default_ttl = (int) $data['default_ttl'];
        $general->save();
        app(ZoneDefaultsSettings::class)->fill([
            ...Arr::except($data, ['default_ttl', 'default_ns']),
            'soa_admin_email' => (string) ($data['soa_admin_email'] ?? ''),
            'default_ns' => $defaultNs,
        ])->save();
        activity()->log('settings zone defaults updated');

        return back()->with('success', __('Settings saved.'));
    }

    // ---- M-CFG-DNSSEC ------------------------------------------------------------------------------------------

    public function dnssec(): Response
    {
        $settings = app(DnssecSettings::class);
        $sections = self::globalSections(['recursion', 'logging']);

        return Inertia::render('Zones::Settings/Dnssec', [
            'settings' => $settings->toArray(),
            'algorithms' => [8, 13, 14, 15],
            'keys' => DnssecKey::query()->with('zone:id,name')
                ->whereIn('state', ['published', 'active', 'ds_only'])
                ->whereHas('zone', fn ($q) => $q->where('dnssec_enabled', true))
                ->orderBy('zone_id')->orderBy('role')->get()
                ->map(fn (DnssecKey $k): array => [
                    ...ZoneDnssecController::key($k),
                    'zone' => $k->zone->name,
                    'age_days' => (int) $k->created_at?->diffInDays(now()),
                    'next_rotation_at' => $k->activated_at?->copy()->addDays($k->role === DnssecKeyRole::Ksk ? $settings->ksk_rotation_days : $settings->zsk_rotation_days)->toIso8601String(),
                ])->values()->all(),
            // HSM module/token/PIN are gateway env vars (MAGICDNS_GATEWAY_PKCS11_*): the screen only shows labels.
            'storages' => DnssecPolicy::STORAGES,
            'resolverValidation' => [
                'recursion' => $sections['recursion'],
                'log_dnssec_failures' => $sections['logging']['log_dnssec_failures'] ?? null,
            ],
            'eppRegistries' => EppRegistry::query()->orderBy('name')->get()->map(fn (EppRegistry $r): array => $r->summary())->values()->all(),
        ]);
    }

    public function updateDnssec(Request $request): RedirectResponse
    {
        $data = $request->validate([
            ...DnssecPolicy::rules(),
            'ds_digest' => ['required', Rule::in([2, 4])],
            'zsk_rotation_days' => ['required', 'integer', 'between:1,3650'],
            'ksk_rotation_days' => ['required', 'integer', 'between:1,3650'],
            'zsk_method' => ['required', Rule::in(['pre_publish', 'double_signature'])],
            'ksk_method' => ['required', Rule::in(['double_ds', 'double_signature'])],
            'auto_rotate' => ['required', 'boolean'],
            'wait_for_ds' => ['required', 'boolean'],
            'sign_new_zones' => ['required', 'boolean'],
        ]);
        $ints = ['algorithm', 'nsec3_iterations', 'ds_digest', 'signature_validity_days', 'resign_before_days', 'dnskey_ttl', 'zsk_rotation_days', 'ksk_rotation_days'];
        $bools = ['publish_cds', 'auto_rotate', 'wait_for_ds', 'sign_new_zones'];
        $values = [];
        foreach ($data as $k => $v) {
            $values[$k] = match (true) {
                in_array($k, $ints, true) => (int) $v,
                in_array($k, $bools, true) => (bool) $v,
                default => (string) $v,
            };
        }
        app(DnssecSettings::class)->fill($values)->save();
        activity()->log('settings dnssec updated');

        return back()->with('success', __('Settings saved.'));
    }

    // ---- M-CFG-XFR ---------------------------------------------------------------------------------------------

    public function transfers(RpzConsumers $rpz): Response
    {
        $settings = app(TransferSettings::class);
        $catalog = Zone::query()->where('type', ZoneType::Catalog)->first();

        return Inertia::render('Zones::Settings/Transfers', [
            'settings' => $settings->toArray(),
            'tsigKeys' => TsigKey::query()->orderBy('name')->get(['id', 'name']),
            'nodeSections' => self::globalSections(['transfer', 'hardening']),
            'catalog' => [
                'zone_id' => $catalog?->id,
                'serial' => $catalog?->serial,
                'members' => $catalog === null ? [] : $catalog->records()->where('type', RecordType::PTR)->orderBy('content')->pluck('content')->all(),
            ],
            'rpzConsumers' => $rpz->addresses(),
        ]);
    }

    public function updateTransfers(Request $request, CompileCatalogZoneAction $catalog): RedirectResponse
    {
        $data = $request->validate([
            'catalog_enabled' => ['required', 'boolean'],
            'catalog_zone_name' => ['required', 'string', 'max:253'],
            'default_allow' => ['present', 'array', 'max:64'],
            'default_allow.*' => ['string', 'max:64'],
            'default_tsig_key_id' => ['nullable', 'string', 'exists:tsig_keys,id'],
        ]);
        $name = DomainName::absolute($data['catalog_zone_name'])
            ?? throw ValidationException::withMessages(['catalog_zone_name' => __('Invalid zone name.')]);
        $errors = [];
        $allow = app(UpdateZoneTransferAction::class)->cidrs($data['default_allow'], $errors);
        if ($errors !== []) {
            throw ValidationException::withMessages(array_filter($errors));
        }

        $settings = app(TransferSettings::class);
        $allowChanged = $settings->default_allow !== $allow;
        $keyChanged = $settings->default_tsig_key_id !== ($data['default_tsig_key_id'] ?? null);
        $settings->fill([
            'catalog_enabled' => (bool) $data['catalog_enabled'], 'catalog_zone_name' => $name,
            'default_allow' => $allow,
            'default_tsig_key_id' => $data['default_tsig_key_id'] ?? null,
        ])->save();
        if ($allowChanged || $keyChanged) {
            // Zones without their own ACL/key carry the defaults in their revisions (C31): republish them.
            // shortcut: synchronous, one revision per zone; move to a queued job if installations grow to many zones.
            Zone::query()->where('type', ZoneType::Native)
                ->where(fn ($q) => $q->when($allowChanged, fn ($q) => $q->orWhereJsonLength('transfer_allow', 0))->when($keyChanged, fn ($q) => $q->orWhereNull('transfer_tsig_key_id')))
                ->each(fn (Zone $zone) => app(PublishZoneAction::class)->handle($zone, $request->user()?->getKey()));
        }
        $catalog->handle();
        activity()->log('settings transfers updated');

        return back()->with('success', __('Settings saved.'));
    }

    /**
     * "Publicar agora" of the catalog zone.
     */
    public function publishCatalog(CompileCatalogZoneAction $catalog): RedirectResponse
    {
        $catalog->handle();

        return back()->with('success', __('Catalog zone published.'));
    }

    // ---- M-CFG-SEG ---------------------------------------------------------------------------------------------

    public function security(): Response
    {
        $usage = [];
        foreach (Zone::query()->listed()->where(fn ($q) => $q->whereNotNull('transfer_tsig_key_id')->orWhereNotNull('tsig_key_id'))->get(['name', 'transfer_tsig_key_id', 'tsig_key_id']) as $zone) {
            $usage[(string) ($zone->transfer_tsig_key_id ?? $zone->tsig_key_id)]['zones'][] = $zone->name;
        }
        foreach (ZoneUpdateGrant::query()->join('zones', 'zones.id', '=', 'zone_update_grants.zone_id')->get(['zone_update_grants.tsig_key_id', 'zones.name']) as $grant) {
            $usage[(string) $grant->tsig_key_id]['grants'][] = (string) $grant->getAttribute('name');
        }
        $rotationDays = app(SecuritySettings::class)->tsig_rotation_days;
        $sections = self::globalSections(['rrl', 'hardening']);
        $aclUsage = NamedAclController::usage();

        return Inertia::render('Zones::Settings/Security', [
            'tsigKeys' => TsigKey::query()->orderBy('name')->get()->map(fn (TsigKey $k): array => [
                'id' => $k->id,
                'name' => $k->name,
                'algorithm' => $k->algorithm->value,
                'zones' => array_values(array_unique($usage[$k->id]['zones'] ?? [])),
                'grants' => array_values(array_unique($usage[$k->id]['grants'] ?? [])),
                'created_at' => $k->created_at?->toIso8601String(),
                'rotated_at' => $k->rotated_at?->toIso8601String(),
                'rotation_due_at' => ($k->rotated_at ?? $k->created_at)?->copy()->addDays($rotationDays)->toIso8601String(),
            ])->values()->all(),
            'tsigRotationDays' => $rotationDays,
            // shortcut: reads Nodes' named_acls (and their usage) directly (no Nodes read contract yet); CRUD stays on /acls (C6).
            'acls' => DB::table('named_acls')->orderBy('name')->get(['id', 'name', 'cidrs', 'description'])
                ->map(fn (object $a): array => [
                    'id' => (string) $a->id, 'name' => (string) $a->name, 'cidrs' => json_decode((string) $a->cidrs, true), 'description' => $a->description,
                    'used_by' => $aclUsage[(string) $a->name] ?? [],
                ])->all(),
            'nodeSections' => $sections,
            // shortcut: reads Filtering's blocklists directly; RPZ lists are edited on the filtering screens (C37). Listed in
            // the order the filter bundle (and so the RPZ zone) carries them; reordered through PUT /filtering/blocklists/order.
            'rpzLists' => DB::table('blocklists')->orderBy('priority')->orderBy('id')->get(['id', 'name', 'source', 'source_url', 'axfr_server', 'axfr_zone', 'action', 'enabled', 'rules_count', 'last_fetched_at', 'last_error'])
                ->map(fn (object $b): array => (array) $b)->all(),
            'dynamicUpdate' => [
                'enabled' => app(SecuritySettings::class)->dynamic_update_enabled,
                'zones' => Zone::query()->whereHas('updateGrants')->orderBy('name')->get(['id', 'name', 'publish_mode', 'critical'])
                    ->map(fn (Zone $z): array => ['id' => $z->id, 'name' => $z->name, 'manual' => $z->publishesManually()])->values()->all(),
            ],
        ]);
    }

    /**
     * General RFC 2136 switch (docs/16 C3/C37).
     */
    public function updateDynamicUpdate(Request $request): RedirectResponse
    {
        $settings = app(SecuritySettings::class);
        $settings->dynamic_update_enabled = (bool) $request->validate(['enabled' => ['required', 'boolean']])['enabled'];
        $settings->save();
        activity()->withProperties(['enabled' => $settings->dynamic_update_enabled])->log('dynamic updates switched');

        return back()->with('success', __('Settings saved.'));
    }

    /**
     * TSIG key age after which rotation is due (M-CFG-SEG; tsig_rotation_due detector).
     */
    public function updateTsigRotation(Request $request): RedirectResponse
    {
        $settings = app(SecuritySettings::class);
        $settings->tsig_rotation_days = (int) $request->validate(['days' => ['required', 'integer', 'between:1,3650']])['days'];
        $settings->save();
        activity()->withProperties(['days' => $settings->tsig_rotation_days])->log('tsig rotation period updated');

        return back()->with('success', __('Settings saved.'));
    }

    public function rotateTsig(TsigKey $tsigKey, Request $request, RotateTsigKeyAction $rotate): RedirectResponse
    {
        $result = $rotate->handle($tsigKey, $request->user()?->getKey());
        Inertia::flash('tsigSecret', ['name' => $tsigKey->name, 'algorithm' => $tsigKey->algorithm->value, 'secret' => $result['secret'], 'zones' => $result['zones']]);

        return back()->with('success', __('TSIG key rotated.'));
    }

    /**
     * Global node-config sections (C6); null = not set globally (nodes keep their TOML or a narrower scope).
     *
     * @param  list<string>  $names
     * @return array<string, array<string, mixed>|null>
     */
    public static function globalSections(array $names): array
    {
        // shortcut: reads Nodes' node_settings directly (no Nodes read contract yet), like the zone list's sync column.
        $rows = DB::table('node_settings')->where('scope_type', 'global')->whereIn('section', $names)->pluck('config', 'section');

        return collect($names)->mapWithKeys(fn (string $s): array => [$s => isset($rows[$s]) ? json_decode((string) $rows[$s], true) : null])->all();
    }
}
