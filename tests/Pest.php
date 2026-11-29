<?php

use Crlcu\AuthLog\Codes\OneTimeCodes;
use Crlcu\AuthLog\Tests\Fixtures\User;
use Crlcu\AuthLog\Tests\TestCase;
use Illuminate\Support\Facades\Facade;
use Illuminate\Testing\TestResponse;

pest()->extend(TestCase::class)->in('Feature');

/**
 * Prepare the next request as a separate visit from a browser that kept the
 * given cookies. Nothing from earlier requests in the test stays in memory
 * (signed-in user, session, queued cookies, per-request services), and
 * sessions are kept in the database so they outlive the visit, as in production.
 *
 * @param  array<string, string>  $cookies
 * @param  array<string, string>  $headers
 */
function revisit(TestCase $test, array $cookies = [], array $headers = []): TestCase
{
    config(['session.driver' => 'database']);

    app('auth')->forgetGuards();
    app('session')->forgetDrivers();
    app()->forgetInstance('session.store');
    app()->forgetInstance('redirect');
    Facade::clearResolvedInstance('redirect');
    app('cookie')->flushQueuedCookies();
    app()->forgetScopedInstances();

    (function () {
        $this->defaultCookies = [];
        $this->defaultHeaders = [];
    })->call($test);

    return $test->withCookies($cookies)->withHeaders([
        'User-Agent' => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36',
        ...$headers,
    ]);
}

/**
 * The cookies a browser holds after the response: the ones it set added or
 * replaced, the ones it cleared removed.
 *
 * @param  array<string, string>  $cookies  what the browser held before
 * @return array<string, string>
 */
function keptCookies(TestResponse $response, array $cookies = []): array
{
    foreach ($response->headers->getCookies() as $cookie) {
        // Not $cookie->isCleared(): it compares with the real clock, not the test's
        if ($cookie->getExpiresTime() !== 0 && $cookie->getExpiresTime() < now()->getTimestamp()) {
            unset($cookies[$cookie->getName()]);

            continue;
        }

        $cookies[$cookie->getName()] = $response->getCookie($cookie->getName())->getValue();
    }

    return $cookies;
}

/**
 * Sign in through the login form from a browser holding the given cookies.
 *
 * @param  array<string, string>  $cookies
 * @param  array<string, string>  $headers
 */
function signInFrom(TestCase $test, User $user, array $cookies = [], array $headers = [], bool $remember = false): TestResponse
{
    return revisit($test, $cookies, $headers)->post(route('login.store'), [
        'email' => $user->email,
        'password' => 'password',
        'remember' => $remember ? 'on' : '',
    ]);
}

/**
 * Make the following calls come from the browser holding this device cookie.
 */
function fromBrowser(string $deviceToken): OneTimeCodes
{
    app()->forgetScopedInstances();
    request()->cookies->set(config('auth-log.cookie.name'), $deviceToken);

    return app(OneTimeCodes::class);
}

/**
 * A code of the same length that is not the given one.
 */
function wrongCodeFor(string $code): string
{
    return $code === str_repeat('0', strlen($code)) ? str_repeat('1', strlen($code)) : str_repeat('0', strlen($code));
}
