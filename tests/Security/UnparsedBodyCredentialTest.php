<?php

namespace Dhanush167\ThreatDetection\Tests\Security;

use Dhanush167\ThreatDetection\Tests\FirewallTestCase;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;

/**
 * A password is a password whatever the body around it looks like.
 *
 * Credential fields were masked by key, and a body that did not parse has no
 * keys: XML, JSON sent as text/plain and JSON with one stray comma went into
 * threat_logs with the password readable, for the whole retention period.
 */
class UnparsedBodyCredentialTest extends FirewallTestCase
{
    private const SECRET = 'hunter2SECRET';

    private const ATTACK = "1' UNION SELECT name FROM users-- -";

    protected function setUp(): void
    {
        parent::setUp();

        config(['threat-detection.firewall.mode' => 'monitor', 'threat-detection.api_route_filtering.enabled' => false]);
        Route::middleware('threat-detection.firewall')->any('/livewire/update', fn () => 'ok');
    }

    private function stored(string $type, string $body, string $path = '/p'): string
    {
        $this->call('POST', $path, [], [], [], ['REMOTE_ADDR' => self::CLIENT, 'CONTENT_TYPE' => $type], $body)->assertOk();

        $payload = DB::table('threat_logs')->value('payload');
        $this->assertIsString($payload, 'the attack was not recorded, so this proves nothing');

        return $payload;
    }

    /** @return array<string, array{0: string, 1: string}> */
    public static function bodies(): array
    {
        $s = self::SECRET;
        $a = self::ATTACK;
        $json = (string) json_encode(['password' => $s, 'q' => $a]);

        return [
            'json as text/plain' => ['text/plain', $json],
            'json with a stray comma' => ['application/json', substr($json, 0, -1) . ',}'],
            'json that was cut off inside the secret' => ['application/json', '{"q":"' . $a . '","password":"' . $s],
            'json cut off after a backslash' => ['application/json', '{"q":"' . $a . '","password":"' . $s . '\\'],
            'json with an escaped quote in the secret' => ['application/json', '{"password":"x\"' . $s . '","q":"' . $a . '",}'],
            'json with spaces around the colon' => ['application/json', '{ "password" : "' . $s . '" , "q" : "' . $a . '",}'],
            'json with a list of secrets' => ['application/json', '{"password":["a","' . $s . '"],"q":"' . $a . '",}'],
            'json with an unquoted secret' => ['application/json', '{"pin":' . $s . ',"q":"' . $a . '",}'],
            'json with an escaped name' => ['text/plain', '{"pass\u0077ord":"' . $s . '","q":"' . $a . '"}'],
            'json inside a json string' => ['text/plain', (string) json_encode($json)],
            'json inside a broken json string' => ['text/plain', '[' . json_encode($json) . ',,]'],
            'json with a prefixed name' => ['text/plain', '{"form.new_password":"' . $s . '","x-api-key":"' . $s . '","q":"' . $a . '",}'],
            'single quotes' => ['text/plain', "{'password': '{$s}', 'q': \"{$a}\"}"],
            'javascript' => ['text/plain', "{password: '{$s}', q: \"{$a}\"}"],
            'graphql' => ['application/graphql', "mutation { login(email: \"{$a}\", password: \"{$s}\") { id } }"],
            'yaml' => ['application/yaml', "q: \"{$a}\"\npassword: {$s}, with a comma\nuser: ann"],
            'ini' => ['text/plain', "q = {$a}\npassword = {$s}\n"],
            'form fields sent as text' => ['text/plain', "q={$a}&password={$s}&x=1"],
            'xml' => ['application/xml', "<a><password>{$s}</password><q>{$a}</q></a>"],
            'xml with a namespace and attributes' => ['text/xml', "<s:a><wsse:Password Type=\"#Text\">{$s}</wsse:Password><q>{$a}</q></s:a>"],
            'xml with cdata' => ['application/xml', "<a><password><![CDATA[<{$s}>]]></password><q>{$a}</q></a>"],
            'xml with children' => ['application/xml', "<a><password><v>{$s}</v></password><q>{$a}</q></a>"],
            'xml that is never closed' => ['application/xml', "<a><q>{$a}</q><password>{$s}"],
            'xml after an empty element' => ['application/xml', "<a><password/><password >{$s}</password ><q>{$a}</q></a>"],
            'xml attribute' => ['application/xml', "<a password=\"{$s}\" token = '{$s}'><q>{$a}</q></a>"],
        ];
    }

    #[Test]
    #[DataProvider('bodies')]
    public function a_credential_in_a_body_that_was_not_parsed_is_masked_and_the_attack_is_kept(string $type, string $body): void
    {
        $payload = $this->stored($type, $body);

        $this->assertStringNotContainsString(self::SECRET, $payload);
        $this->assertStringContainsString('[REDACTED]', $payload);
        $this->assertStringContainsString('UNION SELECT', $payload, 'the evidence was masked along with the credential');
    }

    /** @return array<string, array{0: array<string, mixed>}> */
    public static function parsedBodies(): array
    {
        $snapshot = (string) json_encode(['data' => ['email' => 'a@b.c', 'password' => self::SECRET], 'memo' => ['name' => 'login'], 'checksum' => 'abc']);

        return [
            'livewire update' => [['components' => [['snapshot' => '{}', 'updates' => ['form.password' => self::SECRET, 'form.email' => self::ATTACK], 'calls' => []]]]],
            'livewire snapshot' => [['components' => [['snapshot' => $snapshot, 'updates' => ['form.email' => self::ATTACK], 'calls' => []]]]],
            'bracketed name' => [['user[password]' => self::SECRET, 'q' => self::ATTACK]],
            'inline graphql arguments' => [['query' => 'mutation { login(password: "' . self::SECRET . '") { id } }', 'variables' => ['q' => self::ATTACK]]],
            'xml in a field' => [['xml' => '<password>' . self::SECRET . '</password>', 'q' => self::ATTACK]],
        ];
    }

    /** @param  array<string, mixed>  $body */
    #[Test]
    #[DataProvider('parsedBodies')]
    public function a_credential_one_level_down_in_a_parsed_body_is_masked_too(array $body): void
    {
        $payload = $this->stored('application/json', (string) json_encode($body), '/livewire/update');

        $this->assertStringNotContainsString(self::SECRET, $payload);
        $this->assertStringContainsString('UNION SELECT', $payload);
    }

    /** @return array<string, array{0: string, 1: string, 2: string}> */
    public static function thingsToKeep(): array
    {
        $a = self::ATTACK;

        return [
            'a name that only starts like one' => ['application/xml', "<a><password_hint>my dog</password_hint><q>{$a}</q></a>", 'my dog'],
            'a query that names the column' => ['text/plain', "1' UNION SELECT password FROM users-- -", 'SELECT password FROM users'],
            'a graphql variable is not a value' => ['application/graphql', "mutation (\$password: String!, \$q: String) { login(password: \$password, q: \"{$a}\") { id } }", 'login(password: $password, q:'],
            'a sentence in a field' => ['application/json', (string) json_encode(['comment' => "my password: see below {$a}"]), 'my password: see below'],
        ];
    }

    #[Test]
    #[DataProvider('thingsToKeep')]
    public function what_is_not_a_credential_is_kept_as_evidence(string $type, string $body, string $kept): void
    {
        $this->assertStringContainsString($kept, $this->stored($type, $body));
    }

    #[Test]
    public function switching_redaction_off_still_switches_all_of_it_off(): void
    {
        config(['threat-detection.redact.enabled' => false]);

        $this->assertStringContainsString(self::SECRET, $this->stored('text/plain', '{"password":"' . self::SECRET . '","q":"' . self::ATTACK . '"}'));
    }

    /** The pattern that masks must not be a way to hold a worker. */
    #[Test]
    public function a_hostile_body_is_masked_quickly(): void
    {
        foreach (['<password>', '"password":[', 'password:', '\\"password\\":\\"', '{"password":"', 'a_', '[', '"'] as $piece) {
            DB::table('threat_logs')->delete();
            $body = '<script>alert(1)</script>' . self::ATTACK . str_repeat($piece, intdiv(56000, strlen($piece))) . 'password';
            $start = hrtime(true);
            $this->call('POST', '/p', [], [], [], ['REMOTE_ADDR' => self::CLIENT, 'CONTENT_TYPE' => 'text/plain'], $body)->assertOk();

            $this->assertLessThan(1000, (hrtime(true) - $start) / 1e6, "a body of '{$piece}' took too long");
        }
    }
}
