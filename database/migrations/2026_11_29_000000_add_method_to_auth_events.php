<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    /**
     * How a sign-in happened, e.g. "passkey", when the app names it. Earlier
     * sign-ins stay blank.
     */
    public function up(): void
    {
        Schema::table('auth_events', function (Blueprint $table) {
            $table->string('method', 50)->nullable()->after('code_purpose');
        });
    }

    public function down(): void
    {
        Schema::table('auth_events', function (Blueprint $table) {
            $table->dropColumn('method');
        });
    }
};
