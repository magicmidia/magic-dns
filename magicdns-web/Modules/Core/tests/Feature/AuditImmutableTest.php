<?php

declare(strict_types=1);

use Illuminate\Database\QueryException;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Modules\Core\Support\AuditChain;
use Modules\Core\Support\Dialect;

/**
 * Runs $write in a savepoint so the refused statement does not abort the test transaction (PostgreSQL).
 */
function auditWrite(Closure $write): Closure
{
    return fn () => DB::transaction($write);
}

it('refuses direct UPDATE and DELETE on activity_log', function () {
    activity()->log('first');

    expect(auditWrite(fn () => DB::table('activity_log')->update(['description' => 'forged'])))->toThrow(QueryException::class)
        ->and(auditWrite(fn () => DB::table('activity_log')->delete()))->toThrow(QueryException::class)
        ->and(DB::table('activity_log')->value('description'))->toBe('first');
});

it('chains new rows and verify flags a row tampered with the trigger off', function () {
    foreach (['a', 'b', 'c'] as $description) {
        activity()->withProperties(['z' => 1, 'a' => ['x' => '1/2']])->log($description);
    }

    $rows = DB::table('activity_log')->orderBy('chain_seq')->get();
    expect($rows->pluck('chain_seq')->map(fn ($seq) => (int) $seq)->all())->toBe([1, 2, 3])
        ->and($rows[1]->prev_hash)->toBe($rows[0]->hash)
        ->and(AuditChain::verify())->toBe([]);

    match (Dialect::driver()) {
        'pgsql' => DB::statement('ALTER TABLE activity_log DISABLE TRIGGER activity_log_immutable'),
        'sqlite' => DB::statement('DROP TRIGGER activity_log_no_update'),
        default => $this->markTestSkipped('MySQL DDL commits the test transaction.'),
    };
    DB::table('activity_log')->where('chain_seq', 2)->update(['description' => 'forged']);

    expect(AuditChain::verify())->toBe([['id' => $rows[1]->id, 'chain_seq' => 2, 'problem' => 'hash']]);
    // The Audit badge reads a cached result (intact before the forgery) until the command refreshes it.
    expect(AuditChain::status()['ok'])->toBeFalse();
    Cache::put(AuditChain::STATUS_CACHE, ['ok' => true, 'broken' => 0, 'checked_at' => now()->toIso8601String()]);
    expect(AuditChain::status()['ok'])->toBeTrue();
    $this->artisan('magicdns:audit:verify')->assertFailed();
    expect(AuditChain::status())->toMatchArray(['ok' => false, 'broken' => 1]);
});

it('prunes past the retention only through the retention routine and keeps the chain verifiable', function () {
    Carbon::setTestNow(now()->subDays(400));
    activity()->log('old');
    Carbon::setTestNow();
    activity()->log('recent');

    $this->artisan('magicdns:audit:prune')->assertSuccessful();

    expect(DB::table('activity_log')->pluck('description')->all())->toBe(['recent'])
        ->and(AuditChain::verify())->toBe([])
        ->and(auditWrite(fn () => DB::table('activity_log')->delete()))->toThrow(QueryException::class);
});
