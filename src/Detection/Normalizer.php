<?php

namespace Dhanush167\ThreatDetection\Detection;

/**
 * Turns an encoded payload into what it means, so the patterns are matched
 * against the attack and not against how it was disguised: SQL comments,
 * HTML entities, \x and \u escapes, IIS %u encoding and percent encoding,
 * stacked, with whitespace collapsed.
 */
class Normalizer
{
    /**
     * How many times the decoding sequence is applied.
     *
     * One pass was not enough. Each decoder can *reveal* input for another —
     * percent-decoding produces an escape sequence, entity-decoding produces a
     * SQL comment — and running them once each in a fixed order meant whichever
     * decoder ran earlier never saw what a later one uncovered. Stacking two
     * encodings in the right order defeated the pipeline: a comment written as
     * HTML entities survived the comment strip, and a hex escape hidden behind
     * two layers of percent encoding was never decoded at all.
     *
     * Three is the same budget the percent decoder already used on its own, and
     * the loop stops as soon as a pass changes nothing, so ordinary traffic
     * still costs a single pass.
     */
    private const MAX_NORMALIZATION_PASSES = 3;

    /**
     * Normalize payload to defeat evasion techniques.
     * Strips SQL comments, decodes HTML entities, decodes Unicode escapes,
     * performs recursive URL decoding, and collapses whitespace.
     */
    public function normalize(string $payload): string
    {
        $normalized = $payload;

        for ($pass = 0; $pass < self::MAX_NORMALIZATION_PASSES; $pass++) {
            $before = $normalized;
            $normalized = $this->decodeOnce($normalized);

            if ($normalized === $before) {
                break;
            }
        }

        // Collapse whitespace. `?? $normalized` throughout normalisation: a
        // replace that fails returns null, and a null here used to become an
        // empty payload — every pattern then saw nothing, and the request was
        // clean. A failed step leaves the text as it was instead.
        $normalized = preg_replace('/\s+/', ' ', $normalized) ?? $normalized;

        return trim($normalized);
    }

    /**
     * One decoding pass: comments, entities, escape sequences, percent
     * encoding.
     *
     * On the backslash counts below. Every segment is json_encode()d before it
     * reaches here, and json_encode escapes a backslash as two. The escape
     * decoders used to require exactly one, so they consumed the *second*
     * backslash of the pair and left the first in place: a hex-escaped "<"
     * normalized to a backslash followed by "<" rather than to "<", and the
     * XSS Script Tag pattern — which needs a literal closing script tag —
     * stopped matching. Accepting a run of backslashes handles the
     * JSON-escaped and the raw form alike, and costs nothing on input that has
     * neither.
     */
    private function decodeOnce(string $text): string
    {
        /*
         * Cheap bail-out for text nothing here can change.
         *
         * Every decoder below needs one of a handful of characters to have
         * anything to do: '&' for an HTML entity, a backslash for a \x or \u
         * escape, '%' for percent or IIS encoding, '+' for the space urldecode
         * turns it into, and "/*" for a SQL comment. Ordinary request data
         * contains none of them, and without this the loop pays for a whole
         * second pass on every clean request purely to discover that the first
         * one changed nothing.
         *
         * Skipping is safe by construction: if none of these bytes is present,
         * every operation below is the identity.
         */
        if (strpbrk($text, "&\\%+\xEF") === false && !str_contains($text, '/*')) {
            return $text;
        }

        // MySQL executes the body of a versioned comment: /*!50000UNION*/ is
        // UNION. Stripping it as an ordinary comment deleted the keyword, so
        // the attack vanished before any pattern saw it. Unwrap it instead.
        $text = preg_replace('/\/\*!\d{0,6}(.*?)\*\//s', ' $1 ', $text) ?? $text;

        // Strip SQL inline comments: UNION/**/SELECT -> UNION SELECT
        $text = preg_replace('/\/\*.*?\*\//s', ' ', $text) ?? $text;

        // Decode HTML entities: &#60;script&#62; -> <script>, &#x3c; -> <
        $text = html_entity_decode($text, ENT_QUOTES | ENT_HTML5, 'UTF-8');

        // Decode JavaScript unicode escapes (backslash, u, four hex digits).
        $text = preg_replace_callback('/\\\\+u([0-9a-fA-F]{4})/', function ($m) {
            $code = (int) hexdec($m[1]);

            return self::asciiFor($code) ?? $m[0];
        }, $text) ?? $text;

        // The same fullwidth forms written as raw UTF-8 (U+FF01 to U+FF5E).
        $text = preg_replace_callback('/\xEF(?:\xBC[\x81-\xBF]|\xBD[\x80-\x9E])/', function ($m) {
            $code = ((0xEF & 0x0F) << 12) | ((ord($m[0][1]) & 0x3F) << 6) | (ord($m[0][2]) & 0x3F);

            return self::asciiFor($code) ?? $m[0];
        }, $text) ?? $text;

        // Decode IIS-style %uXXXX. The evasion pattern flags this encoding but
        // nothing ever decoded it, so a %u-encoded attack was reported only as
        // "someone used IIS encoding" and the attack itself never identified.
        $text = preg_replace_callback('/%u([0-9a-fA-F]{4})/i', function ($m) {
            $code = (int) hexdec($m[1]);

            return self::asciiFor($code) ?? $m[0];
        }, $text) ?? $text;

        // Decode hex escapes (backslash, x, two hex digits).
        $text = preg_replace_callback('/\\\\+x([0-9a-fA-F]{2})/', function ($m) {
            return chr((int) hexdec($m[1]));
        }, $text) ?? $text;

        // A double quote escaped by JSON. Every segment reaches the rules as JSON,
        // so a quote inside a value arrived as \" and a rule that needs one, such
        // as a serialised PHP object (O:8:"stdClass":...), could never match a
        // real request. The JSON delimiters themselves are bare quotes already.
        $text = str_replace('\\"', '"', $text);

        // Percent decoding, one layer per pass.
        $decoded = urldecode($text);
        if ($decoded !== $text) {
            // Overlong UTF-8 spells "/" as C0 AF and "." as C0 AE. A decoder
            // that accepts them (old IIS, some Java and PHP stacks) turns
            // ..%c0%af.. into ../ although no ASCII slash was ever sent.
            $text = strtr($decoded, self::OVERLONG);
        }

        return $text;
    }

    /**
     * Overlong UTF-8 sequences for the characters traversal depends on.
     *
     * @var array<string, string>
     */
    private const OVERLONG = [
        "\xC0\xAF" => '/', "\xC0\xAE" => '.', "\xC1\x9C" => '\\', "\xC1\x1C" => '\\',
        "\xE0\x80\xAF" => '/', "\xE0\x80\xAE" => '.', "\xF0\x80\x80\xAF" => '/', "\xF0\x80\x80\xAE" => '.',
    ];

    /**
     * The ASCII character a code point stands in for, if any: itself below 128,
     * or the fullwidth form (U+FF01 to U+FF5E) of an ASCII character. NFKC
     * folds those to ASCII, so a browser or a framework may well read
     * "＜script＞" as a script tag. A no-break space is a space, or it would
     * hide the words of a statement from every rule. Null for everything else.
     */
    private static function asciiFor(int $code): ?string
    {
        if ($code < 128) {
            return chr($code);
        }

        if ($code >= 0xFF01 && $code <= 0xFF5E) {
            return chr($code - 0xFEE0);
        }

        if ($code === 0xA0) {
            return ' ';
        }

        return null;
    }

    /**
     * The payload with SQL line comments removed, or null when there is
     * nothing to remove.
     *
     * UNION#x\nSELECT and UNION-- x\nSELECT are one statement to MySQL and
     * two unrelated words to a pattern. It is a second view to scan *in
     * addition*, never a replacement: "#" and "--" appear in ordinary text, and
     * deleting the rest of the line from the only copy would let an attacker
     * hide a payload behind one.
     *
     * Newlines reach here as JSON's two-character escape, so that form is read
     * as a newline for this view only. Doing it in the main pipeline would
     * corrupt Windows paths: ..\temp contains "\t".
     */
    public function withoutLineComments(string $normalized): ?string
    {
        if (!str_contains($normalized, '#') && !str_contains($normalized, '--')) {
            return null;
        }

        if (!str_contains($normalized, '\\n') && !str_contains($normalized, '\\r')) {
            return null;
        }

        $text = preg_replace('/\\\\+[nr]/', "\n", $normalized);

        if ($text === null) {
            return null;
        }

        $stripped = preg_replace('/(?:#|--)[^\n]*(?:\n|$)/', ' ', $text);

        if ($stripped === null) {
            return null;
        }

        $stripped = trim(preg_replace('/\s+/', ' ', $stripped) ?? $stripped);

        return $stripped === $normalized ? null : $stripped;
    }
}
