<?php

use Crlcu\AuthLog\Location\CloudflareLocationResolver;
use Illuminate\Http\Request;

test('reads the country and city from the Cloudflare headers', function (array $headers, ?string $country, ?string $city) {
    $request = Request::create('/');
    $request->headers->add($headers);

    $location = (new CloudflareLocationResolver)->resolve($request);

    expect([$location->country, $location->city])->toBe([$country, $city]);
})->with([
    'country and city' => [['CF-IPCountry' => 'RO', 'cf-ipcity' => 'Cluj-Napoca'], 'RO', 'Cluj-Napoca'],
    'country only' => [['CF-IPCountry' => 'de'], 'DE', null],
    'unknown country' => [['CF-IPCountry' => 'XX'], null, null],
    'tor' => [['CF-IPCountry' => 'T1'], null, null],
    'not a country code' => [['CF-IPCountry' => '<script>'], null, null],
    'no headers' => [[], null, null],
]);
