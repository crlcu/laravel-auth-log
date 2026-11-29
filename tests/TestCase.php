<?php

namespace Crlcu\AuthLog\Tests;

use Crlcu\AuthLog\AuthLogServiceProvider;
use Crlcu\AuthLog\Tests\Fixtures\TestRoutes;
use Crlcu\AuthLog\Tests\Fixtures\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Orchestra\Testbench\Attributes\WithMigration;
use Orchestra\Testbench\TestCase as Orchestra;

/**
 * An app with the package installed: its users sign in through the
 * "tracked-session" guard, and Laravel's own migrations give it the users
 * and sessions tables.
 */
#[WithMigration]
abstract class TestCase extends Orchestra
{
    use RefreshDatabase;

    protected function getPackageProviders($app): array
    {
        return [AuthLogServiceProvider::class];
    }

    protected function defineEnvironment($app): void
    {
        $app['config']->set('app.key', 'base64:'.base64_encode(str_repeat('k', 32)));
        $app['config']->set('database.default', 'testing');
        $app['config']->set('auth.guards.web', ['driver' => 'tracked-session', 'provider' => 'users']);
        $app['config']->set('auth.providers.users', ['driver' => 'eloquent', 'model' => User::class]);
        $app['config']->set('session.driver', 'array');
    }

    protected function defineRoutes($router): void
    {
        TestRoutes::register();
    }
}
