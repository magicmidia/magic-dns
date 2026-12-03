<?php

declare(strict_types=1);

namespace Modules\Filtering\Actions;

use Illuminate\Support\Facades\DB;
use Illuminate\Validation\Rule;
use Illuminate\Validation\ValidationException;
use Modules\Filtering\Models\FilterRewrite;
use Modules\Filtering\Support\FilterDomain;

/**
 * Creates/updates/deletes an internal-DNS rewrite (docs/16 C40) and recompiles the bundle in the same transaction.
 */
final readonly class SaveRewriteAction
{
    public function __construct(private CompileFilterBundleAction $compile) {}

    /**
     * @return array<string, mixed>
     */
    public static function rules(): array
    {
        return [
            'domain' => ['required', 'string', 'max:253'],
            'answer' => ['required', 'string', 'max:253'],
            'policy_id' => ['nullable', 'string', Rule::exists('filter_policies', 'id')],
            'node_ids' => ['present', 'array', 'max:500'],
            'node_ids.*' => ['string', 'size:26'],
            'enabled' => ['sometimes', 'boolean'],
            'comment' => ['nullable', 'string', 'max:255'],
        ];
    }

    /**
     * @param  array<string, mixed>  $input  validated by rules()
     *
     * @throws ValidationException
     */
    public function handle(array $input, ?FilterRewrite $rewrite = null): FilterRewrite
    {
        $raw = strtolower(trim((string) $input['domain']));
        $wildcard = str_starts_with($raw, '*.');
        $domain = FilterDomain::normalize($wildcard ? substr($raw, 2) : $raw);
        $answer = trim((string) $input['answer']);
        $answer = filter_var($answer, FILTER_VALIDATE_IP) !== false ? $answer : FilterDomain::normalize($answer);
        $nodeIds = array_values(array_unique(array_map('strtolower', (array) $input['node_ids'])));
        // shortcut: reads Nodes' nodes table directly (existence only).
        $unknown = array_diff($nodeIds, DB::table('nodes')->whereIn('id', $nodeIds)->pluck('id')->all());

        $errors = array_filter([
            'domain' => $domain === null ? __('Invalid domain.') : null,
            'answer' => $answer === null ? __('Use an IPv4/IPv6 address or a host name.') : null,
            'node_ids' => $unknown !== [] ? __('Unknown server.') : null,
        ]);
        if ($errors !== []) {
            throw ValidationException::withMessages($errors);
        }

        $rewrite ??= new FilterRewrite;
        $rewrite->fill([
            'domain' => ($wildcard ? '*.' : '').$domain,
            'answer' => $answer,
            'policy_id' => $input['policy_id'] ?? null,
            'node_ids' => $nodeIds,
            'enabled' => (bool) ($input['enabled'] ?? true),
            'comment' => $input['comment'] ?? null,
        ]);

        return DB::transaction(function () use ($rewrite): FilterRewrite {
            $rewrite->save();
            $this->compile->handle();

            return $rewrite;
        });
    }

    public function delete(FilterRewrite $rewrite): void
    {
        DB::transaction(function () use ($rewrite): void {
            $rewrite->delete();
            $this->compile->handle();
        });
    }
}
