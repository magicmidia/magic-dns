<?php

declare(strict_types=1);

namespace Modules\Filtering\Actions;

use Illuminate\Database\UniqueConstraintViolationException;
use Illuminate\Support\Facades\DB;
use Illuminate\Validation\ValidationException;
use Modules\Filtering\Data\PolicyData;
use Modules\Filtering\Models\FilterPolicy;
use Modules\Filtering\Validators\FilterValidator;

/**
 * Validates/normalizes, saves the policy and recompiles the bundle. New policies go last (max priority + 10).
 */
final readonly class SavePolicyAction
{
    public function __construct(
        private FilterValidator $validator,
        private CompileFilterBundleAction $compile,
    ) {}

    public function handle(PolicyData $data, ?FilterPolicy $policy = null): FilterPolicy
    {
        $name = trim($data->name);
        $attributes = $this->validator->policy($data);

        $taken = FilterPolicy::query()->where('name', $name)->when($policy !== null, fn ($q) => $q->whereKeyNot($policy?->id))->exists();
        if ($name === '' || $taken) {
            throw ValidationException::withMessages(['name' => $name === '' ? __('Name is required.') : __('A policy with this name already exists.')]);
        }

        $policy ??= new FilterPolicy;

        try {
            return DB::transaction(function () use ($policy, $data, $name, $attributes): FilterPolicy {
                $priority = $data->priority ?? ($policy->exists ? $policy->priority : (int) FilterPolicy::query()->max('priority') + 10);
                $policy->fill([...$attributes, 'name' => $name, 'priority' => $priority, 'enabled' => $data->enabled])->save();
                $this->compile->handle();

                return $policy;
            });
        } catch (UniqueConstraintViolationException) {
            throw ValidationException::withMessages(['name' => __('A policy with this name already exists.')]);
        }
    }
}
