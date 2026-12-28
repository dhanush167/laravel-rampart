<?php

namespace Dhanush167\ThreatDetection\Alerts;

use Illuminate\Support\Facades\Mail;

/**
 * Plain-text mail, through whatever mailer the application has configured.
 */
final class MailChannel extends Channel
{
    public function name(): string
    {
        return 'mail';
    }

    /** @return array<int, string> */
    public function recipients(): array
    {
        $to = $this->setting('to', []);
        $list = is_array($to) ? $to : explode(',', (string) $to);

        return array_values(array_filter(array_map('trim', array_map('strval', $list)), static fn (string $address): bool => filter_var($address, FILTER_VALIDATE_EMAIL) !== false));
    }

    public function configured(): bool
    {
        return $this->recipients() !== [];
    }

    public function send(Alert $alert): void
    {
        $lines = [$alert->summary, ''];

        foreach ($alert->fields as $label => $value) {
            $lines[] = "{$label}: {$value}";
        }

        $lines[] = '';
        $lines[] = '-- ' . config('app.name', 'Laravel') . ' threat detection';

        $subject = trim((string) $this->setting('subject', '[Threat Detection]')) . ' ' . $this->line($alert);
        // A header cannot hold a line break, whatever put one in the text.
        $subject = trim((string) preg_replace('/[\r\n]+/', ' ', $subject));

        Mail::raw(implode("\n", $lines), function ($message) use ($subject): void {
            $message->to($this->recipients())->subject($subject);
        });
    }
}
