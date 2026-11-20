<?php

declare(strict_types=1);

namespace Modules\Core\Data;

use Illuminate\Validation\Rule;
use Modules\Core\Enums\Role;
use Modules\Core\Enums\ScopeType;
use Spatie\LaravelData\Data;
use Spatie\LaravelData\Support\Validation\ValidationContext;

class TeamData extends Data
{
    /**
     * @param  list<array{user_id: string, role: string}>  $members
     * @param  list<array{type: string, id: string}>  $scopes
     */
    public function __construct(
        public string $name,
        public ?string $description,
        public array $members,
        public array $scopes,
    ) {}

    /**
     * @return array<string, array<int, mixed>>
     */
    public static function rules(ValidationContext $context): array
    {
        return [
            'name' => ['required', 'string', 'max:100', Rule::unique('teams', 'name')->ignore(request()->route('team'))],
            'description' => ['nullable', 'string', 'max:1000'],
            'members' => ['present', 'array', 'max:1000'],
            'members.*.user_id' => ['required', 'string', 'distinct', 'exists:users,id'],
            'members.*.role' => ['required', 'string', Rule::enum(Role::class)],
            // At least one scope: a team without scope would grant nothing.
            'scopes' => ['required', 'array', 'min:1', 'max:1000'],
            'scopes.*.type' => ['required', 'string', Rule::enum(ScopeType::class)],
            'scopes.*.id' => ['required', 'string', 'size:26'],
        ];
    }
}
