<?php

namespace Dhanush167\ThreatDetection\Tests\Feature;

use Dhanush167\ThreatDetection\Detection\ThreatRecorder;
use Dhanush167\ThreatDetection\Jobs\StoreThreatLog;
use Dhanush167\ThreatDetection\Tests\TestCase;
use Illuminate\Support\Facades\DB;
use PHPUnit\Framework\Attributes\Test;

/**
 * Rows now carry the rule columns until the moment they are written, so the
 * queued job, which writes later and elsewhere, has to leave them out itself
 * when the table has not been migrated.
 */
class QueuedWriteColumnsTest extends TestCase
{
    private function row(): array
    {
        return [
            'ip_address' => '198.51.100.9', 'url' => 'https://example.test/', 'user_agent' => 'x', 'type' => '[query] SQL Injection UNION',
            'payload' => 'p', 'threat_level' => 'high', 'action_taken' => 'logged',
            'rule_ids' => '110001', 'anomaly_score' => 5, 'request_id' => '01HX',
            'created_at' => now(), 'updated_at' => now(),
        ];
    }

    #[Test]
    public function the_job_writes_to_a_table_without_the_rule_columns(): void
    {
        $this->createThreatLogsTable();
        ThreatRecorder::flushCaches();

        (new StoreThreatLog([$this->row()]))->handle();

        $this->assertSame(1, DB::table('threat_logs')->count());
    }

    #[Test]
    public function the_job_keeps_the_rule_columns_when_the_table_has_them(): void
    {
        $this->createThreatLogsTable();
        $this->addRuleColumns();
        ThreatRecorder::flushCaches();

        (new StoreThreatLog([$this->row()]))->handle();

        $this->assertSame('110001', DB::table('threat_logs')->value('rule_ids'));
    }
}
