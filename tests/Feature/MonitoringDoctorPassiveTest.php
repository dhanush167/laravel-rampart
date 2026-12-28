<?php

namespace Dhanush167\ThreatDetection\Tests\Feature;

use Dhanush167\ThreatDetection\Http\Middleware\ThreatDetectionMiddleware;
use Dhanush167\ThreatDetection\Tests\FirewallTestCase;
use Illuminate\Contracts\Http\Kernel;
use PHPUnit\Framework\Attributes\Test;

class MonitoringDoctorPassiveTest extends FirewallTestCase
{
    #[Test]
    public function nothing_is_said_about_statistics_when_only_the_passive_middleware_is_in_use(): void
    {
        config(['threat-detection.firewall.mode' => 'monitor']);
        $this->app->make(Kernel::class)->pushMiddleware(ThreatDetectionMiddleware::class);

        $this->artisan('threat-detection:doctor')
            ->doesntExpectOutputToContain('threat_stats_minute')
            ->doesntExpectOutputToContain('Traffic statistics')
            ->assertExitCode(0);
    }
}
