<?php

declare(strict_types=1);

namespace Modules\Core\Models;

use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Spatie\LaravelSettings\Models\SettingsProperty as SpatieSettingsProperty;

class SettingsProperty extends SpatieSettingsProperty
{
    use HasUlids;
}
