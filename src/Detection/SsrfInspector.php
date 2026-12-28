<?php

namespace Dhanush167\ThreatDetection\Detection;

/**
 * Finds a URL that points at an internal address written so a pattern misses it.
 *
 * The patterns know the plain forms (127.0.0.1, 169.254.169.254, localhost).
 * An HTTP client does not stop at the plain forms: http://2852039166/ is the
 * cloud metadata service, http://0x7f000001/ and http://0177.0.0.1/ and
 * http://127.1/ are the loopback interface, and http://[::ffff:7f00:1]/ is
 * the same loopback inside an IPv6 literal. Listing spellings never ends, so
 * this reads the host the way the client would, turns it into an address, and
 * asks whether the *address* is one that must not be reached.
 *
 * A host that is already in the plain form is left to the patterns, so one
 * attack is not reported twice.
 */
class SsrfInspector
{
    public const LABEL = 'SSRF Obfuscated Address';

    /**
     * @param  array<string, array<mixed>>  $data  the structured request data (query, body, headers)
     * @return array<int, array{0: string, 1: string, 2: string}>
     */
    public function inspect(array $data): array
    {
        $checked = 0;

        foreach (['query', 'body'] as $part) {
            foreach ($this->strings($data[$part] ?? []) as $value) {
                if (++$checked > 200) {
                    return [];
                }

                if (!str_contains($value, '://')) {
                    $value = $this->decoded($value);
                }

                if (!str_contains($value, '://')) {
                    continue;
                }

                foreach ($this->hosts($value) as $host) {
                    if ($this->isDisguisedInternal($host)) {
                        return [[self::LABEL, 'medium', 'ssrf']];
                    }
                }
            }
        }

        return [];
    }

    /**
     * @return array<int, string> the host part of every URL in the text
     */
    private function hosts(string $text): array
    {
        if (!preg_match_all('~\b[a-z][a-z0-9+.-]{1,10}://([^/\s"\'<>?#\\\\]*)~i', $text, $found)) {
            return [];
        }

        $hosts = [];

        foreach (array_slice($found[1], 0, 10) as $authority) {
            // user:pass@host: the client connects to what follows the last @.
            $at = strrpos($authority, '@');
            $host = $at === false ? $authority : substr($authority, $at + 1);

            if (str_starts_with($host, '[')) {
                $end = strpos($host, ']');
                $host = $end === false ? $host : substr($host, 0, $end + 1);
            } else {
                $host = preg_replace('/:\d*$/', '', $host) ?? $host;
            }

            if ($host !== '') {
                $hosts[] = strtolower($host);
            }
        }

        return $hosts;
    }

    private function isDisguisedInternal(string $host): bool
    {
        if (str_starts_with($host, '[')) {
            return $this->isInternalIpv6(trim($host, '[]'));
        }

        if (preg_match('/^(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){0,3}$/', $host) !== 1) {
            return false;
        }

        // The ordinary spelling is the patterns' job.
        if (preg_match('/^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/', $host) === 1) {
            return false;
        }

        $long = $this->ipv4FromLooseHost($host);

        return $long !== null && $this->isInternalIpv4($long);
    }

    /**
     * The address a resolver makes of a host written as 1 to 4 numbers in any
     * mix of decimal, octal (leading 0) and hexadecimal (0x). The last number
     * fills whatever bytes the earlier ones leave, which is why 127.1 is
     * 127.0.0.1 and 2130706433 is 127.0.0.1 too (inet_aton).
     */
    private function ipv4FromLooseHost(string $host): ?int
    {
        $numbers = [];

        foreach (explode('.', $host) as $part) {
            if (str_starts_with($part, '0x')) {
                $value = hexdec(substr($part, 2));
            } elseif (strlen($part) > 1 && $part[0] === '0') {
                if (preg_match('/^[0-7]+$/', $part) !== 1) {
                    return null;
                }
                $value = octdec($part);
            } else {
                $value = (int) $part;
            }

            // hexdec and octdec answer with a float once the number outgrows an
            // integer, which no IPv4 address does.
            if (!is_int($value)) {
                return null;
            }

            $numbers[] = $value;
        }

        $count = count($numbers);
        $last = array_pop($numbers);
        $max = 256 ** (5 - $count) - 1;

        if ($last > $max || $last < 0) {
            return null;
        }

        $address = $last;

        foreach ($numbers as $i => $number) {
            if ($number > 255 || $number < 0) {
                return null;
            }

            $address += $number << (8 * (3 - $i));
        }

        return $address;
    }

    private function isInternalIpv4(int $address): bool
    {
        $ip = long2ip($address);

        // Private, loopback, link-local (the metadata service lives here),
        // 0.0.0.0/8 and the reserved ranges.
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
            return true;
        }

        // Carrier-grade NAT, which cloud providers also use internally.
        return ($address >> 22) === (100 << 2 | 1);
    }

    private function isInternalIpv6(string $address): bool
    {
        $packed = @inet_pton($address);

        if ($packed === false || strlen($packed) !== 16) {
            return false;
        }

        // ::ffff:a.b.c.d is an IPv4 address; it is as internal as that address.
        if (str_starts_with($packed, str_repeat("\0", 10) . "\xff\xff")) {
            $v4 = unpack('N', substr($packed, 12, 4));

            return $v4 !== false && $this->isInternalIpv4((int) $v4[1]);
        }

        // ::1 is the patterns' (Localhost SSRF); everything else internal is here.
        if ($packed === str_repeat("\0", 15) . "\x01") {
            return false;
        }

        if ($packed === str_repeat("\0", 16)) {
            return true;
        }

        $first = ord($packed[0]);

        // fc00::/7 unique local, fe80::/10 link-local.
        return ($first & 0xFE) === 0xFC || ($first === 0xFE && (ord($packed[1]) & 0xC0) === 0x80);
    }

    private function decoded(string $value): string
    {
        for ($i = 0; $i < 2 && str_contains($value, '%'); $i++) {
            $value = rawurldecode($value);
        }

        return $value;
    }

    /**
     * @return \Generator<int, string>
     */
    private function strings(mixed $data): \Generator
    {
        if (is_string($data)) {
            yield $data;
        } elseif (is_array($data)) {
            foreach ($data as $value) {
                yield from $this->strings($value);
            }
        }
    }
}
