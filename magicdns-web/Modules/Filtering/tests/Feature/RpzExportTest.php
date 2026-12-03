<?php

declare(strict_types=1);

use Modules\Filtering\Actions\CompileFilterBundleAction;
use Modules\Filtering\Contracts\RpzConsumers;

it('exports the bundle as RPZ only while an external node consumes it', function () {
    expect(app(CompileFilterBundleAction::class)->build())->not->toHaveKey('rpz_export');

    app()->instance(RpzConsumers::class, new class implements RpzConsumers
    {
        public function addresses(): array
        {
            return ['192.0.2.10', '2001:db8::10'];
        }
    });
    $rpz = app(CompileFilterBundleAction::class)->build()['rpz_export'];

    expect($rpz)->toMatchArray([
        'zone' => 'rpz.magicdns.',
        'allow' => ['192.0.2.10/32', '2001:db8::10/128'],
        'also_notify' => ['192.0.2.10:53', '[2001:db8::10]:53'],
    ])->and($rpz['tsig']['name'])->toBe('rpz-magicdns.')
        ->and(base64_decode($rpz['tsig']['secret'], true))->not->toBeFalse()
        // The key is created once and reused.
        ->and(app(CompileFilterBundleAction::class)->build()['rpz_export']['tsig']['secret'])->toBe($rpz['tsig']['secret']);
});
