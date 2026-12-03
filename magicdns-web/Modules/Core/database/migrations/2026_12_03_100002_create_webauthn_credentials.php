<?php

declare(strict_types=1);

use Laragear\WebAuthn\Models\WebAuthnCredential;

/**
 * Security keys as a second factor (docs/16 C28, decision 8-3); users have ULID keys.
 */
return WebAuthnCredential::migration()->morphUlid;
