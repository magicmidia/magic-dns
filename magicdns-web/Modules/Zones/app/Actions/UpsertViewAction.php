<?php

declare(strict_types=1);

namespace Modules\Zones\Actions;

use Illuminate\Database\UniqueConstraintViolationException;
use Illuminate\Validation\ValidationException;
use Modules\Filtering\Support\IpNetwork;
use Modules\Zones\Data\ViewData;
use Modules\Zones\Models\View;

/**
 * Creates or updates a split-horizon view (docs/14 §1). The "default" view keeps its name and has no CIDRs;
 * every other view needs at least one. A trigger on `views` notifies the gateway (magicdns_views_changed).
 */
final class UpsertViewAction
{
    private const MAX_CIDRS = 256;

    public function handle(ViewData $data, ?View $view = null): View
    {
        $name = strtolower(trim($data->name));
        $errors = [];

        if (! preg_match('/^[a-z0-9][a-z0-9_-]{0,79}$/', $name)) {
            $errors['name'] = __('Use letters, digits, "-" or "_" (up to 80).');
        } elseif ($name === View::DEFAULT && ! $view?->isDefault()) {
            $errors['name'] = __('The default view already exists.');
        } elseif ($view?->isDefault() && $name !== View::DEFAULT) {
            $errors['name'] = __('The default view cannot be renamed.');
        }

        $cidrs = [];
        foreach (array_values($data->match_cidrs ?? []) as $i => $value) {
            $value = trim(is_string($value) ? $value : '');
            $cidr = IpNetwork::normalize($value, str_contains($value, ':') ? 6 : 4);
            if ($cidr === null) {
                $errors["match_cidrs.{$i}"] ??= __('Invalid CIDR: :value', ['value' => $value]);
            }
            $cidrs[(string) $cidr] = true;
        }
        $cidrs = array_map(strval(...), array_keys($cidrs));

        if (($view?->isDefault() ?? false) && $cidrs !== []) {
            $errors['match_cidrs'] = __('The default view matches every other client and has no CIDRs.');
        } elseif (! ($view?->isDefault() ?? false) && $cidrs === []) {
            $errors['match_cidrs'] = __('Give at least one CIDR.');
        } elseif (count($cidrs) > self::MAX_CIDRS) {
            $errors['match_cidrs'] = __('At most :max entries.', ['max' => (string) self::MAX_CIDRS]);
        }

        if ($errors !== []) {
            throw ValidationException::withMessages($errors);
        }

        $view ??= new View;
        try {
            $view->fill(['name' => $name, 'match_cidrs' => $cidrs, 'priority' => $data->priority, 'inherit_default' => $view->isDefault() || $name === View::DEFAULT || $data->inherit_default])->save();
        } catch (UniqueConstraintViolationException) {
            throw ValidationException::withMessages(['name' => __('This view already exists.')]);
        }

        return $view;
    }
}
