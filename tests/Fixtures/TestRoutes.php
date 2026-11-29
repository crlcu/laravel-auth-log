<?php

namespace Crlcu\AuthLog\Tests\Fixtures;

use Crlcu\AuthLog\AuthLog;
use Crlcu\AuthLog\Http\Middleware\TrackDevice;
use Crlcu\AuthLog\KnownAccounts\KnownAccount;
use Crlcu\AuthLog\KnownAccounts\Picker;
use Crlcu\AuthLog\Tracker;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Route;

/**
 * The routes an app using the package has: its login form, logout, a page
 * behind sign-in, the code page TrackDevice sends a device to and the known
 * accounts' routes. TrackDevice runs on every web request, as in an app that
 * appends it to the web group.
 */
class TestRoutes
{
    public static function register(): void
    {
        Route::middleware(['web', TrackDevice::class])->group(function () {
            Route::get('/', fn () => 'home')->name('home');

            // The login page as data: the accounts it lists and the one chosen
            Route::get('login', function (Picker $picker) {
                $page = $picker->forLoginPage();

                return [
                    'accounts' => $page->accounts->map(fn (KnownAccount $account) => $account->maskedEmail())->values()->all(),
                    'chosen' => $page->chosen?->email(),
                    'has_other_accounts' => $page->hasOtherAccounts,
                    'shows_form' => $page->showsForm(),
                ];
            })->name('login');

            Route::post('login', function (Request $request) {
                if (! Auth::attempt($request->only('email', 'password'), $request->boolean('remember'))) {
                    return back()->withInput()->withErrors(['email' => 'These credentials do not match our records.']);
                }

                $request->session()->regenerate();

                return redirect('/account');
            })->name('login.store');

            // A sign-in the app names, as its passkey or social login does
            Route::post('login/via/{method}', function (Request $request, Tracker $tracker, string $method) {
                $tracker->signInVia($method, verified: $request->boolean('verified'));

                Auth::login(User::query()->findOrFail($request->input('user')));

                $request->session()->regenerate();

                return redirect('/account');
            })->name('login.via');

            Route::post('logout', function (Request $request) {
                Auth::logout();

                $request->session()->invalidate();
                $request->session()->regenerateToken();

                return redirect('/');
            })->name('logout');

            Route::middleware('auth')->group(function () {
                Route::get('account', fn () => 'account')->name('account');

                Route::get('device-verification', fn () => 'enter your code')->name('device-verification.show');

                Route::post('device-verification', function (Request $request, Tracker $tracker) {
                    $device = $tracker->currentDevice($request->user());

                    return ['result' => $tracker->verify($request->user(), $device, (string) $request->input('code'))->name];
                })->name('device-verification.store');

                Route::post('device-verification/resend', function (Request $request, Tracker $tracker) {
                    return ['sent' => $tracker->resendVerificationCode($request->user(), $tracker->currentDevice($request->user()))];
                })->name('device-verification.resend');
            });

            AuthLog::knownAccountRoutes();
        });
    }
}
