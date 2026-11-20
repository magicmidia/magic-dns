<?php

declare(strict_types=1);

namespace Modules\Core\Http\Controllers;

use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Inertia\Inertia;
use Inertia\Response;
use Modules\Core\Settings\GeneralSettings;

final class SettingsController
{
    public function edit(GeneralSettings $settings): Response
    {
        return Inertia::render('Core::Settings', ['settings' => $settings->toArray()]);
    }

    public function update(Request $request, GeneralSettings $settings): RedirectResponse
    {
        $validated = $request->validate([
            'organization_name' => ['required', 'string', 'max:120'],
            'default_ttl' => ['required', 'integer', 'between:0,2147483647'],
        ]);

        $settings->fill($validated)->save();

        return back()->with('success', __('Settings saved.'));
    }
}
