<?php

declare(strict_types=1);

namespace App\Models;

use Database\Factories\UserFactory;
use Illuminate\Database\Eloquent\Attributes\Fillable;
use Illuminate\Database\Eloquent\Attributes\Hidden;
use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Database\Eloquent\Relations\BelongsToMany;
use Illuminate\Foundation\Auth\User as Authenticatable;
use Illuminate\Notifications\Notifiable;
use Illuminate\Support\Carbon;
use Laragear\WebAuthn\Contracts\WebAuthnAuthenticatable;
use Laragear\WebAuthn\WebAuthnAuthentication;
use Laravel\Fortify\TwoFactorAuthenticatable;
use Laravel\Sanctum\HasApiTokens;
use Modules\Core\Enums\AuthMethod;
use Modules\Core\Enums\UserStatus;
use Modules\Core\Models\Team;
use Modules\Core\Support\PasswordPolicy;
use Spatie\Activitylog\Models\Concerns\LogsActivity;
use Spatie\Activitylog\Support\LogOptions;
use Spatie\Permission\Traits\HasRoles;

/**
 * @property array<string, mixed>|null $preferences UI preferences (docs/16 C14, C28): cluster_id, theme, density…
 * @property UserStatus $status
 * @property AuthMethod $auth_method
 * @property Carbon|null $access_expires_at
 * @property Carbon|null $password_changed_at
 * @property Carbon|null $invited_at
 * @property Carbon|null $last_login_at
 * @property Carbon|null $two_factor_confirmed_at
 * @property bool $require_two_factor
 * @property bool $allow_api_tokens
 * @property bool $restrict_to_networks
 * @property bool $restrict_zones
 * @property bool $emergency_access
 */
#[Fillable(['name', 'email', 'password', 'phone', 'job_title', 'alternate_email'])]
#[Hidden(['password', 'remember_token', 'two_factor_secret', 'two_factor_recovery_codes'])]
class User extends Authenticatable implements WebAuthnAuthenticatable
{
    /** @use HasFactory<UserFactory> */
    use HasApiTokens, HasFactory, HasRoles, HasUlids, LogsActivity, Notifiable, TwoFactorAuthenticatable, WebAuthnAuthentication;

    /** Set while saving: the password hash changed and goes to the history. */
    public bool $passwordChanged = false;

    /** Same as the column defaults, so a model fresh from create() has them too. */
    protected $attributes = [
        'status' => 'active',
        'auth_method' => 'password',
        'require_two_factor' => false,
        'allow_api_tokens' => true,
        'restrict_to_networks' => false,
        'restrict_zones' => false,
        'emergency_access' => false,
    ];

    protected static function booted(): void
    {
        // Password age and history (docs/16 C23).
        static::saving(function (User $user): void {
            $user->passwordChanged = $user->isDirty('password');
            if ($user->passwordChanged) {
                $user->password_changed_at = now();
            }
        });
        static::saved(function (User $user): void {
            if ($user->passwordChanged) {
                $user->passwordChanged = false;
                PasswordPolicy::remember($user);
            }
        });
    }

    /**
     * @return BelongsToMany<Team, $this>
     */
    public function teams(): BelongsToMany
    {
        return $this->belongsToMany(Team::class)->withPivot('role');
    }

    /**
     * Active and not past its access expiry: the only accounts that may sign in or use tokens (docs/16 C27).
     */
    public function canAccess(): bool
    {
        return $this->status === UserStatus::Active && ($this->access_expires_at === null || $this->access_expires_at->isFuture());
    }

    public function hasTwoFactor(): bool
    {
        return $this->two_factor_confirmed_at !== null || $this->webAuthnCredentials()->whereEnabled()->exists();
    }

    public function getActivitylogOptions(): LogOptions
    {
        return LogOptions::defaults()
            ->logOnly(['name', 'email', 'status', 'auth_method', 'access_expires_at', 'require_two_factor', 'allow_api_tokens', 'restrict_to_networks', 'restrict_zones'])
            ->logOnlyDirty();
    }

    /**
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return [
            'email_verified_at' => 'datetime',
            'password' => 'hashed',
            'two_factor_confirmed_at' => 'datetime',
            'preferences' => 'array',
            'status' => UserStatus::class,
            'auth_method' => AuthMethod::class,
            'access_expires_at' => 'datetime',
            'invited_at' => 'datetime',
            'password_changed_at' => 'datetime',
            'last_login_at' => 'datetime',
            'require_two_factor' => 'boolean',
            'allow_api_tokens' => 'boolean',
            'restrict_to_networks' => 'boolean',
            'restrict_zones' => 'boolean',
            'emergency_access' => 'boolean',
        ];
    }
}
