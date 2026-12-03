<?php

declare(strict_types=1);

namespace Modules\Core\Notifications;

use Illuminate\Bus\Queueable;
use Illuminate\Notifications\AnonymousNotifiable;
use Illuminate\Notifications\Messages\BroadcastMessage;
use Illuminate\Notifications\Messages\MailMessage;
use Illuminate\Notifications\Notification;

/**
 * One entry of the notification center (docs/16 C39): stored per user and pushed on the user's private channel;
 * sent by e-mail when routed to NotificationSettings.alert_email.
 */
final class SystemNotification extends Notification
{
    use Queueable;

    /**
     * @param  'info'|'warn'|'crit'  $severity
     */
    public function __construct(
        public readonly string $event,
        public readonly string $title,
        public readonly string $body,
        public readonly ?string $url = null,
        public readonly string $severity = 'info',
    ) {}

    /**
     * @return list<string>
     */
    public function via(object $notifiable): array
    {
        return $notifiable instanceof AnonymousNotifiable ? ['mail'] : ['database', 'broadcast'];
    }

    /**
     * @return array{event: string, title: string, body: string, url: string|null, severity: string}
     */
    public function toArray(object $notifiable): array
    {
        return ['event' => $this->event, 'title' => $this->title, 'body' => $this->body, 'url' => $this->url, 'severity' => $this->severity];
    }

    public function toBroadcast(object $notifiable): BroadcastMessage
    {
        return new BroadcastMessage($this->toArray($notifiable));
    }

    public function toMail(object $notifiable): MailMessage
    {
        $mail = (new MailMessage)->subject('[MagicDNS] '.$this->title)->line($this->body);

        return $this->url === null ? $mail : $mail->action(__('Open'), $this->url);
    }
}
