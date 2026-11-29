<?php

use Illuminate\Support\Facades\Schema;

/**
 * The tests run on SQLite, which takes any index name. MySQL refuses names
 * over 64 characters, as the generated name of a morphs() index on a long
 * table name can be, so the package's own tables are checked here.
 */
it('names every index within MySQL\'s 64 characters', function () {
    $packageTables = ['auth_devices', 'auth_events', 'auth_one_time_codes'];

    $names = collect($packageTables)
        ->flatMap(fn (string $table) => [
            ...array_column(Schema::getIndexes($table), 'name'),
            ...array_filter(array_column(Schema::getForeignKeys($table), 'name')),
        ]);

    expect($names)->not->toBeEmpty()
        ->and($names->filter(fn (string $name) => strlen($name) > 64)->values()->all())->toBe([]);
});
