<?php

declare(strict_types=1);

namespace Modules\Nodes\Settings;

use Spatie\LaravelSettings\Settings;

class NodeSettings extends Settings
{
    /** Base URL of the release tarballs and SHA256SUMS used by install-node.sh: `<base>/v<version>/<file>` (docs/16 C19). */
    public string $release_base_url;

    public static function group(): string
    {
        return 'nodes';
    }
}
