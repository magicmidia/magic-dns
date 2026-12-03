<?php

declare(strict_types=1);

namespace Modules\Core\Notifications;

use Illuminate\Bus\Queueable;
use Illuminate\Notifications\Messages\MailMessage;
use Illuminate\Notifications\Notification;

/**
 * Security e-mail to the account owner (docs/16 C28): new sign-in, password or 2FA changed, API token created or
 * revoked. Turned off with the `security_alerts` preference.
 */
final class SecurityAlert extends Notification
{
    use Queueable;

    public const array KINDS = ['new_login', 'password_changed', 'two_factor_enabled', 'two_factor_disabled', 'token_created', 'token_revoked'];

    /**
     * @param  array<string, string>  $details  shown as "key: value" lines (IP, browser, token name…)
     */
    public function __construct(public readonly string $kind, public readonly array $details = []) {}

    /**
     * @return list<string>
     */
    public function via(object $notifiable): array
    {
        return ['mail'];
    }

    public function toMail(object $notifiable): MailMessage
    {
        [$subject, $body] = match ($this->kind) {
            'new_login' => [__('New sign-in to your account'), __('Your account was used to sign in from a new device or network.')],
            'password_changed' => [__('Your password was changed'), __('The password of your account was changed.')],
            'two_factor_enabled' => [__('Two-factor authentication enabled'), __('A second factor (authenticator app or security key) was added to your account.')],
            'two_factor_disabled' => [__('Two-factor authentication removed'), __('A second factor (authenticator app or security key) was removed from your account.')],
            'token_created' => [__('API token created'), __('An API token was created for your account.')],
            default => [__('API token revoked'), __('An API token of your account was revoked.')],
        };
        $mail = (new MailMessage)->subject('[MagicDNS] '.$subject)->line($body);
        foreach ($this->details as $key => $value) {
            $mail->line(ucfirst($key).': '.$value);
        }

        return $mail->line(__('If this was not you, change your password and contact an administrator.'));
    }
}
