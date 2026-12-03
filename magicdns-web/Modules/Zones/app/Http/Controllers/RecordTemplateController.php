<?php

declare(strict_types=1);

namespace Modules\Zones\Http\Controllers;

use Illuminate\Http\JsonResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Illuminate\Validation\Rule;
use Illuminate\Validation\ValidationException;
use Modules\Zones\Enums\RecordType;
use Modules\Zones\Models\RecordTemplate;
use Modules\Zones\Support\DomainName;
use Modules\Zones\Validators\RfcRecordValidator;

/**
 * Record templates (docs/16 C26), Web (Settings → Zones) and API v1 `/record-templates`.
 */
final class RecordTemplateController
{
    private const int MAX_RECORDS = 100;

    /**
     * @return list<array<string, mixed>>
     */
    public static function list(): array
    {
        return RecordTemplate::query()->withCount('zones')->orderBy('name')->get()
            ->map(fn (RecordTemplate $t): array => self::item($t))->values()->all();
    }

    /**
     * @return array<string, mixed>
     */
    public static function item(RecordTemplate $template): array
    {
        return [
            'id' => $template->id,
            'name' => $template->name,
            'description' => $template->description,
            'records' => $template->records,
            'usage' => (int) ($template->zones_count ?? $template->zones()->count()),
        ];
    }

    public function store(Request $request): RedirectResponse
    {
        RecordTemplate::query()->create(self::input($request));

        return back()->with('success', __('Template saved.'));
    }

    public function update(RecordTemplate $recordTemplate, Request $request): RedirectResponse
    {
        $recordTemplate->update(self::input($request, $recordTemplate));

        return back()->with('success', __('Template saved.'));
    }

    public function destroy(RecordTemplate $recordTemplate): RedirectResponse
    {
        $recordTemplate->delete();

        return back()->with('success', __('Template deleted.'));
    }

    public function apiIndex(): JsonResponse
    {
        return response()->json(['data' => self::list()]);
    }

    public function apiShow(RecordTemplate $recordTemplate): JsonResponse
    {
        return response()->json(['data' => self::item($recordTemplate)]);
    }

    public function apiStore(Request $request): JsonResponse
    {
        return response()->json(['data' => self::item(RecordTemplate::query()->create(self::input($request)))], 201);
    }

    public function apiUpdate(RecordTemplate $recordTemplate, Request $request): JsonResponse
    {
        $recordTemplate->update(self::input($request, $recordTemplate));

        return response()->json(['data' => self::item($recordTemplate)]);
    }

    public function apiDestroy(RecordTemplate $recordTemplate): Response
    {
        $recordTemplate->delete();

        return response()->noContent();
    }

    /**
     * Each record is checked against a sample zone (`{zone}` = example.com.) with the RFC validator's content rules.
     *
     * @return array{name: string, description: string|null, records: list<array<string, mixed>>}
     *
     * @throws ValidationException
     */
    private static function input(Request $request, ?RecordTemplate $template = null): array
    {
        $data = $request->validate([
            'name' => ['required', 'string', 'max:120', Rule::unique('record_templates', 'name')->ignore($template?->id)],
            'description' => ['nullable', 'string', 'max:500'],
            'records' => ['present', 'array', 'max:'.self::MAX_RECORDS],
            'records.*.name' => ['required', 'string', 'max:255'],
            'records.*.type' => ['required', Rule::enum(RecordType::class)],
            'records.*.content' => ['required', 'string', 'max:4096'],
            'records.*.ttl' => ['nullable', 'integer', 'between:0,2147483647'],
            'records.*.priority' => ['nullable', 'integer', 'between:0,65535'],
        ]);

        $validator = app(RfcRecordValidator::class);
        $records = [];
        foreach ($data['records'] as $i => $record) {
            $sample = fn (string $v): string => str_replace('{zone}', 'example.com.', $v);
            $type = RecordType::from($record['type']);
            $errors = array_filter([
                "records.{$i}.name" => DomainName::owner($sample($record['name']), 'example.com.') === null ? __('Invalid name or outside the zone.') : null,
                "records.{$i}.content" => $validator->canonicalContent($type, $sample($record['content'])) === null
                    ? __('Invalid content for :type record.', ['type' => $type->value]) : null,
                "records.{$i}.priority" => $type->requiresPriority() && ! isset($record['priority']) ? __('Priority must be between 0 and 65535.') : null,
            ]);
            if ($errors !== []) {
                throw ValidationException::withMessages($errors);
            }
            $records[] = array_filter([
                'name' => $record['name'], 'type' => $type->value, 'content' => $record['content'],
                'ttl' => $record['ttl'] ?? null, 'priority' => $record['priority'] ?? null,
            ], fn (mixed $v): bool => $v !== null);
        }

        return ['name' => trim($data['name']), 'description' => $data['description'] ?? null, 'records' => $records];
    }
}
