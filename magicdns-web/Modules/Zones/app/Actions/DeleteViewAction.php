<?php

declare(strict_types=1);

namespace Modules\Zones\Actions;

use Illuminate\Validation\ValidationException;
use Modules\Zones\Models\View;

/**
 * A view with zones (or the default view) cannot be deleted (docs/14 §1): its zones would vanish from the nodes.
 */
final class DeleteViewAction
{
    public function handle(View $view): void
    {
        if ($view->isDefault()) {
            throw ValidationException::withMessages(['view' => __('The default view cannot be deleted.')]);
        }
        if ($view->zones()->exists()) {
            throw ValidationException::withMessages(['view' => __('This view still has zones. Delete them first.')]);
        }

        $view->delete();
    }
}
