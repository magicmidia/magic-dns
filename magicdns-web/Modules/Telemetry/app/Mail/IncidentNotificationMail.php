<?php

declare(strict_types=1);

namespace Modules\Telemetry\Mail;

use Illuminate\Mail\Mailable;
use Illuminate\Mail\Mailables\Content;
use Illuminate\Mail\Mailables\Envelope;
use Modules\Telemetry\Support\IncidentPayload;

/**
 * E-mail channel (docs/11 §6). Sent by SendIncidentNotificationJob, which is already queued.
 *
 * @phpstan-import-type Payload from IncidentPayload
 */
final class IncidentNotificationMail extends Mailable
{
    /**
     * @param  Payload  $incident
     */
    public function __construct(public string $event, public array $incident) {}

    public function envelope(): Envelope
    {
        return new Envelope(subject: sprintf('[MagicDNS][%s] %s — %s', strtoupper($this->incident['severity']),
            $this->incident['title'], IncidentPayload::eventLabel($this->event)));
    }

    public function content(): Content
    {
        $i = $this->incident;
        $rows = [
            __('Severity') => strtoupper($i['severity']),
            __('Category') => $i['category'],
            __('Status') => $i['status'],
            __('Node') => $i['node'] ?? '—',
            __('Zone') => $i['zone'] ?? '—',
            __('Opened at') => $i['created_at'],
        ];
        $table = implode('', array_map(fn (string $k, string $v): string => '<tr><th align="left">'.e($k).'</th><td>'.e($v).'</td></tr>',
            array_keys($rows), $rows));

        return new Content(htmlString: '<h2>'.e($i['title']).'</h2><table cellpadding="4">'.$table.'</table>'
            .'<p><a href="'.e($i['url']).'">'.e(__('Open in the Incident Center')).'</a></p>');
    }
}
