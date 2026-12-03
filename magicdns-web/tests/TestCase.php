<?php

declare(strict_types=1);

namespace Tests;

use Illuminate\Foundation\Testing\TestCase as BaseTestCase;

abstract class TestCase extends BaseTestCase
{
    /** gw_v1_* views: PostgreSQL drops them with CASCADE, MySQL/SQLite only with --drop-views (docs/16 §8.2). */
    protected bool $dropViews = true;
}
