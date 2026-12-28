<?php

namespace Dhanush167\ThreatDetection\Tests\Feature;

use Dhanush167\ThreatDetection\Alerts\Alert;
use Dhanush167\ThreatDetection\Alerts\AlertDispatcher;
use Dhanush167\ThreatDetection\Alerts\MailChannel;
use Dhanush167\ThreatDetection\Alerts\SlackChannel;
use Dhanush167\ThreatDetection\Alerts\WebhookChannel;
use Dhanush167\ThreatDetection\Events\IpBanned;
use Dhanush167\ThreatDetection\Events\LoginAbuseDetected;
use Dhanush167\ThreatDetection\Events\ThreatDetected;
use Dhanush167\ThreatDetection\Firewall\Ban;
use Dhanush167\ThreatDetection\Jobs\SendAlert;
use Dhanush167\ThreatDetection\Tests\FirewallTestCase;
use Illuminate\Console\Scheduling\Schedule;
use Illuminate\Contracts\Bus\Dispatcher;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Queue;
use PHPUnit\Framework\Attributes\Test;

class AlertsTest extends FirewallTestCase
{
    private const HOOK = 'https://hooks.example.test/services/T000/B000/very-secret-path';

    private const SECRET = 'whsec_0123456789abcdef0123456789abcdef';

    private function webhook(bool $signed = true): void
    {
        config([
            'threat-detection.alerts.webhook.url' => self::HOOK,
            'threat-detection.alerts.webhook.secret' => $signed ? self::SECRET : '',
        ]);
    }

    private function ban(string $address = '198.51.100.9', string $source = 'auto'): IpBanned
    {
        return new IpBanned(new Ban($address, now()->addHour()->getTimestamp(), 'Repeated attacks', 1, $source), [942100], 'req-1');
    }

    /** The alerts are sent after the response, which a test has to ask for. */
    private function afterResponse(): void
    {
        $this->app->terminate();
    }

    /** @return array<int, Request> */
    private function sentTo(string $url): array
    {
        return Http::recorded(fn (Request $request) => $request->url() === $url)
            ->map(fn (array $pair) => $pair[0])
            ->values()
            ->all();
    }

    // ── a ban becomes an alert ─────────────────────────────────────────────

    #[Test]
    public function a_ban_is_sent_to_the_webhook_after_the_response_not_during_it(): void
    {
        Http::fake();
        $this->webhook();

        event($this->ban());

        $this->assertCount(0, $this->sentTo(self::HOOK), 'the alert was sent inside the request');

        $this->afterResponse();

        $sent = $this->sentTo(self::HOOK);
        $this->assertCount(1, $sent);

        $body = json_decode($sent[0]->body(), true);
        $this->assertSame('ban', $body['event']);
        $this->assertSame('medium', $body['severity']);
        $this->assertSame('198.51.100.9', $body['fields']['Address']);
        $this->assertSame('req-1', $body['fields']['Reference']);
    }

    #[Test]
    public function the_webhook_is_signed_so_its_receiver_can_verify_it(): void
    {
        Http::fake();
        $this->webhook();

        event($this->ban());
        $this->afterResponse();

        $request = $this->sentTo(self::HOOK)[0];
        $header = $request->header('X-Threat-Detection-Signature')[0];

        $this->assertTrue(WebhookChannel::verify(self::SECRET, $request->body(), $header));
        $this->assertFalse(WebhookChannel::verify(self::SECRET, $request->body() . ' ', $header), 'a changed body verified');
        $this->assertFalse(WebhookChannel::verify('another-secret', $request->body(), $header), 'the wrong secret verified');
    }

    #[Test]
    public function an_old_or_future_or_malformed_signature_is_refused(): void
    {
        $body = '{"a":1}';
        $now = now()->getTimestamp();

        $this->assertTrue(WebhookChannel::verify(self::SECRET, $body, WebhookChannel::signature(self::SECRET, $body, $now)));
        $this->assertTrue(WebhookChannel::verify(self::SECRET, $body, WebhookChannel::signature(self::SECRET, $body, $now - 299)));

        $this->assertFalse(WebhookChannel::verify(self::SECRET, $body, WebhookChannel::signature(self::SECRET, $body, $now - 301)), 'a replay was accepted');
        $this->assertFalse(WebhookChannel::verify(self::SECRET, $body, WebhookChannel::signature(self::SECRET, $body, $now + 301)));

        foreach (['', 'garbage', 't=1,v1=abc', 't=' . $now . ',v1=' . str_repeat('G', 64), 'v1=' . str_repeat('a', 64)] as $header) {
            $this->assertFalse(WebhookChannel::verify(self::SECRET, $body, $header), "accepted: {$header}");
        }

        // The time is part of what is signed: moving it breaks the signature.
        $signature = WebhookChannel::signature(self::SECRET, $body, $now - 1000);
        $moved = preg_replace('/^t=\d+/', 't=' . $now, $signature);
        $this->assertFalse(WebhookChannel::verify(self::SECRET, $body, (string) $moved));
    }

    #[Test]
    public function without_a_secret_the_webhook_is_sent_unsigned(): void
    {
        Http::fake();
        $this->webhook(false);

        event($this->ban());
        $this->afterResponse();

        $this->assertFalse($this->sentTo(self::HOOK)[0]->hasHeader('X-Threat-Detection-Signature'));
    }

    #[Test]
    public function a_manual_ban_is_below_the_default_severity_floor(): void
    {
        Http::fake();
        $this->webhook();

        event($this->ban('198.51.100.9', 'manual'));
        $this->afterResponse();

        $this->assertCount(0, $this->sentTo(self::HOOK));
    }

    #[Test]
    public function the_kinds_that_are_not_listed_are_not_sent(): void
    {
        Http::fake();
        $this->webhook();
        config(['threat-detection.alerts.on' => ['digest']]);

        event($this->ban());
        $this->afterResponse();

        $this->assertCount(0, $this->sentTo(self::HOOK));
    }

    // ── login abuse ────────────────────────────────────────────────────────

    #[Test]
    public function credential_stuffing_is_high_and_names_no_username(): void
    {
        Http::fake();
        $this->webhook();

        event(new LoginAbuseDetected('credential_stuffing', '198.51.100.9', 'victim@example.test', 'req-2', true));
        $this->afterResponse();

        $sent = $this->sentTo(self::HOOK);
        $this->assertCount(1, $sent);
        $this->assertSame('high', json_decode($sent[0]->body(), true)['severity']);
        $this->assertStringNotContainsString('victim@example.test', $sent[0]->body());
    }

    #[Test]
    public function a_distributed_attack_says_nobody_was_locked_out(): void
    {
        Http::fake();
        $this->webhook();

        event(new LoginAbuseDetected('distributed', '198.51.100.9', 'victim@example.test', 'req-3', true));
        $this->afterResponse();

        $this->assertStringContainsString('Nobody has been locked out', $this->sentTo(self::HOOK)[0]->body());
    }

    #[Test]
    public function in_monitor_mode_a_login_alert_says_nothing_was_refused(): void
    {
        Http::fake();
        $this->webhook();

        event(new LoginAbuseDetected('brute_force', '198.51.100.9', null, 'req-4', false));
        $this->afterResponse();

        $this->assertStringContainsString('Monitor mode', $this->sentTo(self::HOOK)[0]->body());
    }

    // ── every high-severity detection: off, and not repeated to Slack ──────

    private function detection(string $level = 'high'): ThreatDetected
    {
        return new ThreatDetected(['type' => '[web] SQL Injection', 'url' => 'https://x.test/p?secret=hunter2', 'action_taken' => 'blocked', 'request_id' => 'req-5'], '198.51.100.9', $level);
    }

    #[Test]
    public function a_detection_alert_is_off_by_default(): void
    {
        Http::fake();
        $this->webhook();

        event($this->detection());
        $this->afterResponse();

        $this->assertCount(0, $this->sentTo(self::HOOK));
    }

    #[Test]
    public function when_asked_for_a_detection_alert_has_the_path_but_not_the_query_string(): void
    {
        Http::fake();
        $this->webhook();
        config(['threat-detection.alerts.on' => ['detection']]);

        event($this->detection());
        event($this->detection('medium'));
        $this->afterResponse();

        $sent = $this->sentTo(self::HOOK);
        $this->assertCount(1, $sent, 'only high-severity detections are alerted');
        $this->assertStringContainsString('/p', $sent[0]->body());
        $this->assertStringNotContainsString('hunter2', $sent[0]->body());
    }

    #[Test]
    public function slack_keeps_its_own_path_for_detections_and_is_not_sent_them_twice(): void
    {
        Http::fake();
        config([
            'threat-detection.notifications.enabled' => true,
            'threat-detection.notifications.slack_webhook' => 'https://hooks.slack.test/abc',
            'threat-detection.alerts.on' => ['detection'],
        ]);

        event($this->detection());
        $this->afterResponse();

        $this->assertCount(0, $this->sentTo('https://hooks.slack.test/abc'));
    }

    // ── Slack ──────────────────────────────────────────────────────────────

    #[Test]
    public function slack_is_not_a_channel_unless_notifications_are_enabled(): void
    {
        config(['threat-detection.notifications.slack_webhook' => 'https://hooks.slack.test/abc', 'threat-detection.notifications.enabled' => false]);

        $this->assertFalse((new SlackChannel)->configured());

        config(['threat-detection.notifications.enabled' => true]);

        $this->assertTrue((new SlackChannel)->configured());
    }

    #[Test]
    public function slack_markup_in_an_alert_is_defanged(): void
    {
        Http::fake();
        config(['threat-detection.notifications.enabled' => true, 'threat-detection.notifications.slack_webhook' => 'https://hooks.slack.test/abc']);

        (new SlackChannel)->send(new Alert('ban', 'high', 'Banned <!channel> & <http://evil.test|click>', 'See <!here>', ['Reason' => '<@U123> & more'], 'ban'));

        $body = $this->sentTo('https://hooks.slack.test/abc')[0]->body();

        foreach (['<!channel>', '<!here>', '<@U123>', '<http://evil.test|click>'] as $live) {
            $this->assertStringNotContainsString($live, $body);
        }

        $this->assertStringContainsString('&lt;!channel&gt;', $body);
        $this->assertStringContainsString('&amp;', $body);
    }

    // ── mail ───────────────────────────────────────────────────────────────

    #[Test]
    public function mail_recipients_are_validated_and_split(): void
    {
        config(['threat-detection.alerts.mail.to' => 'ops@example.test, not-an-address,  sec@example.test ,']);

        $this->assertSame(['ops@example.test', 'sec@example.test'], (new MailChannel)->recipients());
        $this->assertTrue((new MailChannel)->configured());

        config(['threat-detection.alerts.mail.to' => 'nonsense']);

        $this->assertFalse((new MailChannel)->configured());
    }

    #[Test]
    public function a_mail_alert_is_plain_text_with_a_subject_that_cannot_carry_a_header(): void
    {
        config(['mail.default' => 'array', 'threat-detection.alerts.mail.to' => 'ops@example.test']);

        (new MailChannel)->send(new Alert('ban', 'high', "Banned\r\nBcc: attacker@example.test", 'Summary', ['Address' => '198.51.100.9'], 'ban'));

        $message = $this->app->make('mailer')->getSymfonyTransport()->messages()->first()->getOriginalMessage();

        $this->assertStringNotContainsString("\n", $message->getSubject());
        $this->assertCount(1, $message->getTo());
        $this->assertSame([], $message->getBcc(), 'a header was injected through the title');
        $this->assertStringContainsString('Address: 198.51.100.9', (string) $message->getTextBody());
    }

    #[Test]
    public function mail_is_for_high_severity_only_by_default(): void
    {
        config(['threat-detection.alerts.mail.to' => 'ops@example.test']);

        $this->assertFalse((new MailChannel)->accepts(new Alert('ban', 'medium', 't', 's')));
        $this->assertTrue((new MailChannel)->accepts(new Alert('ban', 'high', 't', 's')));
        $this->assertTrue((new MailChannel)->accepts(new Alert('digest', 'info', 't', 's')), 'a digest is not held to the floor');
    }

    // ── throttling ─────────────────────────────────────────────────────────

    #[Test]
    public function a_flood_of_alerts_of_one_kind_becomes_a_few_and_one_notice(): void
    {
        Http::fake();
        $this->webhook();

        for ($i = 1; $i <= 12; $i++) {
            event($this->ban("198.51.100.{$i}"));
        }

        $this->afterResponse();

        $sent = $this->sentTo(self::HOOK);

        $this->assertCount(6, $sent, 'five alerts and one notice, not twelve');
        $this->assertStringContainsString('held back', $sent[5]->body());
    }

    #[Test]
    public function the_throttle_is_per_kind_and_per_channel(): void
    {
        Http::fake();
        $this->webhook();

        for ($i = 1; $i <= 7; $i++) {
            event($this->ban("198.51.100.{$i}"));
        }

        // A different kind is not held back by the bans.
        event(new LoginAbuseDetected('credential_stuffing', '198.51.100.99', null, 'r', true));
        $this->afterResponse();

        $kinds = array_map(fn (Request $r) => json_decode($r->body(), true)['event'], $this->sentTo(self::HOOK));

        $this->assertSame(1, count(array_keys($kinds, 'abuse', true)));
    }

    #[Test]
    public function the_digest_is_never_throttled(): void
    {
        Http::fake();
        $this->webhook();
        $dispatcher = $this->app->make(AlertDispatcher::class);

        for ($i = 0; $i < 9; $i++) {
            $dispatcher->dispatch(new Alert('digest', 'info', 'Summary', 's', [], 'digest'), true);
        }

        $this->assertCount(9, $this->sentTo(self::HOOK));
    }

    #[Test]
    public function without_a_counter_backend_alerts_are_sent_unthrottled_not_dropped(): void
    {
        Http::fake();
        $this->webhook();
        config(['threat-detection.counters.driver' => 'none']);

        for ($i = 1; $i <= 8; $i++) {
            event($this->ban("198.51.100.{$i}"));
        }

        $this->afterResponse();

        $this->assertCount(8, $this->sentTo(self::HOOK));
    }

    // ── failure ────────────────────────────────────────────────────────────

    #[Test]
    public function a_failing_channel_is_logged_without_its_url_and_does_not_stop_the_others(): void
    {
        Http::fake([
            self::HOOK => Http::response('no', 500),
            'https://hooks.slack.test/abc' => Http::response('ok'),
        ]);
        $this->webhook();
        config(['threat-detection.notifications.enabled' => true, 'threat-detection.notifications.slack_webhook' => 'https://hooks.slack.test/abc']);

        Log::spy();

        event($this->ban());
        $this->afterResponse();

        $this->assertCount(1, $this->sentTo('https://hooks.slack.test/abc'), 'one channel failing stopped the other');

        Log::shouldHaveReceived('error')->withArgs(function (string $message) {
            return str_contains($message, 'webhook alert could not be sent')
                && !str_contains($message, 'very-secret-path')
                && !str_contains($message, self::SECRET);
        })->once();
    }

    #[Test]
    public function an_error_in_alerting_never_reaches_the_code_that_fired_the_event(): void
    {
        $this->app->bind(AlertDispatcher::class, fn () => throw new \RuntimeException('the dispatcher cannot be built'));

        event($this->ban());
        event(new LoginAbuseDetected('brute_force', '198.51.100.9', null, 'r', true));
        event($this->detection());

        $this->assertTrue(true, 'reached');
    }

    #[Test]
    public function an_alert_that_cannot_be_dispatched_does_not_stop_a_request(): void
    {
        Http::fake(['*' => Http::response('no', 500)]);
        $this->webhook();

        $this->attack()->assertForbidden();
    }

    // ── the queue ──────────────────────────────────────────────────────────

    #[Test]
    public function with_the_queue_on_the_job_carries_the_channel_name_not_its_url_or_secret(): void
    {
        Queue::fake();
        Http::fake();
        $this->webhook();
        config(['threat-detection.queue.enabled' => true]);

        event($this->ban());

        Queue::assertPushed(SendAlert::class, function (SendAlert $job) {
            $payload = serialize($job);

            return !str_contains($payload, 'very-secret-path') && !str_contains($payload, self::SECRET) && str_contains($payload, 'webhook');
        });
        $this->assertCount(0, $this->sentTo(self::HOOK), 'sent inline as well as queued');
    }

    #[Test]
    public function a_queue_that_is_down_is_logged_without_the_url_and_never_reaches_the_request(): void
    {
        config(['threat-detection.queue.enabled' => true]);
        $this->webhook();

        $this->app->bind(Dispatcher::class, fn () => throw new \RuntimeException('queue down: ' . self::HOOK));
        Log::spy();

        // Must not throw into the code that fired the event.
        event($this->ban());

        Log::shouldHaveReceived('error')->withArgs(fn (string $m) => str_contains($m, 'could not be dispatched') && !str_contains($m, 'very-secret-path'))->atLeast()->once();
    }

    #[Test]
    public function the_queued_job_sends_and_a_failure_is_rethrown_without_the_url(): void
    {
        Http::fake();
        $this->webhook();
        $job = new SendAlert('webhook', (new Alert('ban', 'high', 'T', 'S', ['Address' => '198.51.100.9'], 'ban'))->toArray());

        $job->handle($this->app->make(AlertDispatcher::class));

        $this->assertCount(1, $this->sentTo(self::HOOK));

        Http::fake([self::HOOK => Http::response('no', 500)]);

        try {
            (new SendAlert('webhook', (new Alert('ban', 'high', 'T', 'S'))->toArray()))->handle($this->app->make(AlertDispatcher::class));
            $this->fail('the failure was swallowed, so the queue would not retry');
        } catch (\RuntimeException $e) {
            $this->assertStringNotContainsString('very-secret-path', $e->getMessage());
        }
    }

    #[Test]
    public function error_text_has_every_url_and_secret_removed(): void
    {
        $this->webhook();
        $clean = $this->app->make(AlertDispatcher::class)->clean('cURL error 28 for ' . self::HOOK . ' with ' . self::SECRET . ' and https://other.example.test/x?token=abc');

        $this->assertStringNotContainsString('very-secret-path', $clean);
        $this->assertStringNotContainsString(self::SECRET, $clean);
        $this->assertStringNotContainsString('token=abc', $clean);
    }

    // ── the digest ─────────────────────────────────────────────────────────

    private function statsTable(): void
    {
        (require __DIR__ . '/../../database/migrations/create_threat_stats_minute_table.php.stub')->up();
    }

    #[Test]
    public function the_digest_says_nothing_when_nothing_happened(): void
    {
        $this->statsTable();
        Http::fake();
        $this->webhook();

        $this->artisan('threat-detection:digest')->expectsOutputToContain('Nothing to report')->assertExitCode(0);

        $this->assertCount(0, $this->sentTo(self::HOOK));
    }

    #[Test]
    public function the_digest_summarises_the_period_and_can_be_forced(): void
    {
        $this->statsTable();
        Http::fake();
        $this->webhook();

        DB::table('threat_stats_minute')->insert([
            ['minute' => now()->subMinutes(5)->format('Y-m-d H:i:00'), 'dimension' => 'requests', 'count' => 120],
            ['minute' => now()->subMinutes(5)->format('Y-m-d H:i:00'), 'dimension' => 'blocked', 'count' => 7],
            ['minute' => now()->subMinutes(5)->format('Y-m-d H:i:00'), 'dimension' => 'detected', 'count' => 9],
        ]);

        $this->artisan('threat-detection:digest')->expectsOutputToContain('Digest sent')->assertExitCode(0);

        $body = json_decode($this->sentTo(self::HOOK)[0]->body(), true);
        $this->assertSame('digest', $body['event']);
        $this->assertSame('120', $body['fields']['Requests']);
        $this->assertSame('7', $body['fields']['Refused']);

        $this->artisan('threat-detection:digest --minutes=1 --force')->assertExitCode(0);
        $this->assertCount(2, $this->sentTo(self::HOOK));
    }

    #[Test]
    public function the_digest_reports_how_many_alerts_were_held_back(): void
    {
        $this->statsTable();
        Http::fake();
        $this->webhook();

        for ($i = 1; $i <= 9; $i++) {
            event($this->ban("198.51.100.{$i}"));
        }
        $this->afterResponse();

        $this->artisan('threat-detection:digest --force')->assertExitCode(0);

        $digest = collect($this->sentTo(self::HOOK))->map(fn (Request $r) => json_decode($r->body(), true))->firstWhere('event', 'digest');

        $this->assertSame('4', $digest['fields']['Alerts held back by the throttle']);
    }

    #[Test]
    public function the_digest_with_nowhere_to_go_says_so(): void
    {
        $this->statsTable();

        $this->artisan('threat-detection:digest --force')->expectsOutputToContain('No alert channel is configured')->assertExitCode(0);
    }

    #[Test]
    public function the_digest_is_scheduled_only_when_enabled(): void
    {
        $scheduled = fn () => collect($this->app->make(Schedule::class)->events())
            ->contains(fn ($event) => str_contains((string) $event->command, 'threat-detection:digest'));

        $this->assertFalse($scheduled());
    }
}
