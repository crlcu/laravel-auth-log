<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    /**
     * Codes move off the device into a table of their own, one row per code,
     * each with the purpose it was sent for. The codes devices were waiting
     * on are dropped: those devices ask for a new one.
     */
    public function up(): void
    {
        Schema::create('auth_one_time_codes', function (Blueprint $table) {
            $table->id();
            // Named, as the generated name is longer than MySQL's 64 characters
            $table->morphs('authenticatable', 'auth_one_time_codes_authenticatable_index');
            $table->string('purpose', 50);
            $table->foreignId('device_id')->nullable()->constrained('auth_devices')->cascadeOnDelete();
            $table->string('code_hash', 64);
            $table->string('browser_token_hash', 64)->nullable();
            $table->timestamp('expires_at')->index();
            $table->timestamps();

            $table->index(['authenticatable_type', 'authenticatable_id', 'purpose'], 'auth_one_time_codes_owner_purpose_index');
        });

        Schema::table('auth_events', function (Blueprint $table) {
            $table->string('code_purpose', 50)->nullable()->after('type');
        });

        DB::table('auth_events')
            ->whereIn('type', ['verification_sent', 'verified', 'verification_failed'])
            ->update(['code_purpose' => 'device_verification']);

        Schema::table('auth_devices', function (Blueprint $table) {
            $table->dropColumn(['verification_code_hash', 'verification_sent_at']);
        });
    }

    public function down(): void
    {
        Schema::table('auth_devices', function (Blueprint $table) {
            $table->string('verification_code_hash', 64)->nullable()->after('verified_at');
            $table->timestamp('verification_sent_at')->nullable()->after('verification_code_hash');
        });

        Schema::table('auth_events', function (Blueprint $table) {
            $table->dropColumn('code_purpose');
        });

        Schema::dropIfExists('auth_one_time_codes');
    }
};
