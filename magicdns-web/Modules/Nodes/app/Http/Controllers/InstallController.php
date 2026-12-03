<?php

declare(strict_types=1);

namespace Modules\Nodes\Http\Controllers;

use Illuminate\Http\Response;
use Modules\Nodes\Settings\NodeSettings;
use Modules\Nodes\Support\CertificateAuthority;

/**
 * Public node bootstrap (docs/16 C19): the install script with this panel's URL, release base URL and version filled
 * in (never a token), and the internal CA certificate the node pins. Both are public by design: the registration
 * token is what authorizes a node.
 */
final class InstallController
{
    public function script(NodeSettings $settings): Response
    {
        $path = (string) config('nodes.install_script');
        abort_unless(is_file($path), 404);

        $script = strtr((string) file_get_contents($path), [
            '__MAGICDNS_PANEL_URL__' => rtrim((string) config('app.url'), '/'),
            '__MAGICDNS_RELEASE_BASE_URL__' => rtrim($settings->release_base_url, '/'),
            '__MAGICDNS_VERSION__' => ltrim((string) config('app.version'), 'v'),
        ]);

        return response($script, 200, ['Content-Type' => 'text/x-shellscript; charset=utf-8', 'Cache-Control' => 'no-store']);
    }

    public function ca(CertificateAuthority $ca): Response
    {
        return response($ca->certificatePem(), 200, ['Content-Type' => 'application/x-pem-file']);
    }

    /**
     * One-liner shown by the "add node" wizard; the UI substitutes the token it just received (shown once).
     */
    public static function command(string $token = '<TOKEN>', ?string $name = null): string
    {
        $gateway = (string) (config('nodes.gateway_address') ?: '<gateway:50051>');

        return sprintf(
            'curl -fsSL %s/install/node.sh | sudo sh -s -- --token %s --gateway %s --name %s',
            rtrim((string) config('app.url'), '/'), $token, $gateway, $name ?? '<nome>',
        );
    }
}
