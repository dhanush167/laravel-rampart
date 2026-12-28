<?php

namespace Dhanush167\ThreatDetection\Tests\Feature;

use Dhanush167\ThreatDetection\Firewall\BanStore;
use Dhanush167\ThreatDetection\Tests\FirewallTestCase;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use PHPUnit\Framework\Attributes\Test;

class BanSnapshotCacheTest extends FirewallTestCase
{
    #[Test]
    public function a_cache_that_cannot_store_the_ban_list_is_reported_and_bans_still_work(): void
    {
        // A file store in a directory that cannot be created: every write fails.
        config(['cache.stores.unwritable' => ['driver' => 'file', 'path' => '/proc/threat-detection-cannot-write-here'], 'cache.default' => 'unwritable']);
        Log::spy();

        $this->app->make(BanStore::class)->ban('198.51.100.9', now()->addHour(), 'x');
        BanStore::flushCaches();

        $this->assertNotNull($this->app->make(BanStore::class)->find('198.51.100.9'), 'a ban was missed because the cache could not hold the list');

        Log::shouldHaveReceived('warning')->withArgs(fn (string $m) => str_contains($m, 'could not be saved to the cache'))->once();
    }

    #[Test]
    public function a_cache_that_works_is_read_instead_of_the_database(): void
    {
        $bans = $this->app->make(BanStore::class);
        $bans->ban('198.51.100.9', now()->addHour(), 'x');
        BanStore::flushCaches();

        $bans->find('198.51.100.9');
        BanStore::flushCaches();

        DB::enableQueryLog();
        $this->assertNotNull($bans->find('198.51.100.9'));

        $this->assertSame([], DB::getQueryLog(), 'the ban table was read although the list was in the cache');
    }
}
