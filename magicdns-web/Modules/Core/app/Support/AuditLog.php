<?php

declare(strict_types=1);

namespace Modules\Core\Support;

use Illuminate\Database\Eloquent\Builder;
use Illuminate\Http\Request;
use Illuminate\Pagination\LengthAwarePaginator;
use Modules\Core\Models\Activity;
use Spatie\QueryBuilder\AllowedFilter;
use Spatie\QueryBuilder\QueryBuilder;

/**
 * Activity log browser (Audit page and GET /api/v1/audit, docs/14 §5): same filters on both.
 */
final class AuditLog
{
    /**
     * `filter[causer]` user ULID · `filter[subject_type]` model basename (Zone, Node…) · `filter[event]` created|updated|deleted ·
     * `filter[description]` partial · `filter[from]`/`filter[to]` ISO-8601 · `sort` created_at|-created_at (default newest first).
     *
     * @return LengthAwarePaginator<int, Activity>
     */
    public static function paginate(Request $request, int $defaultPerPage): LengthAwarePaginator
    {
        $validated = $request->validate(['per_page' => ['nullable', 'integer', 'between:1,200']]);

        return self::query($request)
            ->paginate((int) ($validated['per_page'] ?? $defaultPerPage))
            ->withQueryString();
    }

    /**
     * The filtered, sorted query behind the list and the CSV export.
     *
     * @return QueryBuilder<Activity>
     */
    public static function query(Request $request): QueryBuilder
    {
        $request->validate(['filter.from' => ['nullable', 'date'], 'filter.to' => ['nullable', 'date']]);

        return QueryBuilder::for(Activity::query()->with('causer:id,name'))
            ->allowedFilters(
                AllowedFilter::exact('causer', 'causer_id'),
                AllowedFilter::callback('subject_type', fn (Builder $query, mixed $value) => $query->whereIn(
                    'subject_type',
                    array_values(array_filter(self::subjectTypes(), fn (string $type): bool => in_array(class_basename($type), (array) $value, true))),
                )),
                AllowedFilter::exact('event'),
                AllowedFilter::partial('description'),
                AllowedFilter::callback('from', fn (Builder $query, mixed $value) => $query->where('created_at', '>=', $value)),
                AllowedFilter::callback('to', fn (Builder $query, mixed $value) => $query->where('created_at', '<=', $value)),
            )
            ->allowedSorts('created_at')
            ->defaultSort('-created_at');
    }

    /**
     * Distinct subject classes present in the log (FQCN).
     *
     * @return list<string>
     */
    public static function subjectTypes(): array
    {
        return Activity::query()->whereNotNull('subject_type')->distinct()->orderBy('subject_type')->pluck('subject_type')
            ->map(fn (mixed $type): string => (string) $type)->values()->all();
    }

    /**
     * Old → new per field: model attribute changes (LogsActivity) plus explicit `old`/`new` properties (field null).
     *
     * @return list<array{field: string|null, old: mixed, new: mixed}>
     */
    public static function changes(Activity $activity): array
    {
        $old = (array) ($activity->attribute_changes?->get('old') ?? []);
        $new = (array) ($activity->attribute_changes?->get('attributes') ?? []);

        $changes = [];
        foreach (array_unique([...array_keys($new), ...array_keys($old)]) as $field) {
            $changes[] = ['field' => (string) $field, 'old' => $old[$field] ?? null, 'new' => $new[$field] ?? null];
        }

        $properties = $activity->properties;
        if ($properties !== null && ($properties->has('old') || $properties->has('new'))) {
            $changes[] = ['field' => null, 'old' => $properties->get('old'), 'new' => $properties->get('new')];
        }

        return $changes;
    }
}
