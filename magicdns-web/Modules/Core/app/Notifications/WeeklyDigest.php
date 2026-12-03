<?php

declare(strict_types=1);

namespace Modules\Core\Notifications;

use Illuminate\Bus\Queueable;
use Illuminate\Notifications\Messages\MailMessage;
use Illuminate\Notifications\Notification;

/**
 * Weekly e-mail digest (docs/16 C28 `notify_weekly_digest`): the DigestSection parts, already in the user's language.
 */
final class WeeklyDigest extends Notification
{
    use Queueable;

    /**
     * @param  list<array{title: string, lines: list<string>, url: string}>  $sections
     */
    public function __construct(public readonly string $subject, public readonly array $sections) {}

    /**
     * @return list<string>
     */
    public function via(object $notifiable): array
    {
        return ['mail'];
    }

    public function toMail(object $notifiable): MailMessage
    {
        $mail = (new MailMessage)->subject('[MagicDNS] '.$this->subject);
        foreach ($this->sections as $section) {
            $mail->line('**'.$section['title'].'** · ['.__('Open').']('.$section['url'].')');
            foreach ($section['lines'] as $line) {
                $mail->line('- '.$line);
            }
        }

        return $mail->action(__('Open MagicDNS'), url('/'));
    }
}
