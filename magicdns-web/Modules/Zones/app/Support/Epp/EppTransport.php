<?php

declare(strict_types=1);

namespace Modules\Zones\Support\Epp;

/**
 * One EPP session (RFC 5730/5734): the server greeting on connect, then request/response frames.
 */
interface EppTransport
{
    /**
     * The `<greeting>` sent by the server when the session opened.
     */
    public function greeting(): string;

    /**
     * Sends one command frame and returns the response frame.
     *
     * @throws EppException connection or framing error
     */
    public function exchange(string $xml): string;

    public function close(): void;
}
