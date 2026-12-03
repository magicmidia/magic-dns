<?php

namespace Modules\Core\Providers;

use Illuminate\Foundation\Support\Providers\EventServiceProvider as ServiceProvider;
use Modules\Core\Listeners\AuthActivitySubscriber;
use Modules\Core\Listeners\NotifyZoneChanged;
use Modules\Zones\Events\ZoneUpdatedEvent;
use SocialiteProviders\Manager\SocialiteWasCalled;
use SocialiteProviders\Saml2\Saml2ExtendSocialite;

class EventServiceProvider extends ServiceProvider
{
    /**
     * The event handler mappings for the application.
     *
     * @var array<string, array<int, string>>
     */
    protected $listen = [
        ZoneUpdatedEvent::class => [NotifyZoneChanged::class],
        SocialiteWasCalled::class => [Saml2ExtendSocialite::class.'@handle'],
    ];

    /**
     * @var array<int, class-string>
     */
    protected $subscribe = [AuthActivitySubscriber::class];

    /**
     * Indicates if events should be discovered.
     *
     * @var bool
     */
    protected static $shouldDiscoverEvents = true;

    /**
     * Configure the proper event listeners for email verification.
     */
    protected function configureEmailVerification(): void {}
}
