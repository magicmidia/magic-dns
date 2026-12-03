<?php

declare(strict_types=1);

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Modules\Nodes\Actions\ResolveNodeConfigAction;
use Spatie\LaravelSettings\Migrations\SettingsMigration;

/**
 * One default also-notify (Onda 12 decision): `TransferSettings.also_notify` moves into the global `transfer`
 * node-config section (C6), which the nodes apply to every zone and the catalog zone reads. A global section that does
 * not exist yet is created with the magic-dnsd defaults (magicdns-server/src/config.rs).
 */
return new class extends SettingsMigration
{
    private const array TRANSFER_DEFAULTS = [
        'ixfr' => true, 'max_concurrent' => 10, 'timeout_secs' => 120, 'soa_check_secs' => 60, 'weekly_full_axfr' => false,
        'notify' => true, 'also_notify' => [],
    ];

    public function up(): void
    {
        $moved = [];
        $this->migrator->update('transfer.also_notify', function (mixed $value) use (&$moved): mixed {
            $moved = array_values(array_map('strval', (array) $value));

            return $value;
        });
        $this->migrator->delete('transfer.also_notify');
        if ($moved === []) {
            return;
        }

        $row = DB::table('node_settings')->where(['scope_type' => 'global', 'scope_id' => '', 'section' => 'transfer'])->first();
        $config = [...self::TRANSFER_DEFAULTS, ...($row === null ? [] : (array) json_decode((string) $row->config, true))];
        $config['also_notify'] = array_values(array_unique([...(array) $config['also_notify'], ...$moved]));

        if ($row === null) {
            DB::table('node_settings')->insert([
                'id' => strtolower((string) Str::ulid()), 'scope_type' => 'global', 'scope_id' => '', 'section' => 'transfer',
                'config' => json_encode($config), 'created_at' => now(), 'updated_at' => now(),
            ]);
        } else {
            DB::table('node_settings')->where('id', $row->id)->update(['config' => json_encode($config), 'updated_at' => now()]);
        }
        app(ResolveNodeConfigAction::class)->handle();
    }

    public function down(): void
    {
        $this->migrator->add('transfer.also_notify', []);
    }
};
