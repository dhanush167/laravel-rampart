<?php

namespace Dhanush167\ThreatDetection\Tests\Feature;

use Dhanush167\ThreatDetection\Tests\FirewallTestCase;
use PHPUnit\Framework\Attributes\Test;

class MetricsDisabledTest extends FirewallTestCase
{
    #[Test]
    public function the_endpoint_does_not_exist_by_default(): void
    {
        $this->assertFalse(config('threat-detection.metrics.enabled'));
        $this->assertFalse($this->app->make('router')->getRoutes()->hasNamedRoute('threat-detection.metrics'));

        $this->call('GET', '/threat-detection/metrics', [], [], [], ['HTTP_AUTHORIZATION' => 'Bearer anything'])->assertNotFound();
    }

    #[Test]
    public function a_token_alone_does_not_turn_it_on(): void
    {
        config(['threat-detection.metrics.token' => str_repeat('a', 40)]);

        $this->call('GET', '/threat-detection/metrics', [], [], [], ['HTTP_AUTHORIZATION' => 'Bearer ' . str_repeat('a', 40)])->assertNotFound();
    }
}
