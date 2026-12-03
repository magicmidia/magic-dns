<?php

declare(strict_types=1);

namespace Modules\Core\Notifications;

use App\Models\User;
use Illuminate\Bus\Queueable;
use Illuminate\Notifications\Messages\MailMessage;
use Illuminate\Notifications\Notification;
use Illuminate\Support\Facades\URL;

/**
 * Account invitation (docs/16 C27): a signed link valid for 72 h to choose the password.
 */
final class InvitationNotification extends Notification
{
    use Queueable;

    public const int HOURS = 72;

    /**
     * @return list<string>
     */
    public function via(object $notifiable): array
    {
        return ['mail'];
    }

    public function toMail(User $notifiable): MailMessage
    {
        return (new MailMessage)
            ->subject(__('You were invited to MagicDNS'))
            ->line(__('An account was created for you. Choose your password to activate it.'))
            ->action(__('Accept invitation'), self::url($notifiable))
            ->line(__('This link expires in :hours hours.', ['hours' => (string) self::HOURS]));
    }

    public static function url(User $user): string
    {
        // Bound to invited_at: re-sending the invitation invalidates older links.
        return URL::temporarySignedRoute('invitations.show', now()->addHours(self::HOURS), [
            'user' => $user->getKey(), 'stamp' => $user->invited_at?->getTimestamp(),
        ]);
    }
}
