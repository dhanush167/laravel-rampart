# Privacy and redaction

A threat log is a second copy of what your users send. This page covers what is
stored, what is masked first, and for how long.

## What is stored

One row per detection, in `threat_logs`:

| Column | Holds |
|---|---|
| `ip_address` | The client address as Laravel sees it (see [TrustProxies](operations.md#before-you-enforce-on-an-ip-address)). |
| `url` | The request URL, with credential values masked. |
| `user_agent` | The `User-Agent` header, bounded in length. |
| `type`, `threat_level`, `confidence_score`, `confidence_label` | What was detected and how sure. |
| `payload` | The matched segment, truncated to 2,000 bytes, with credentials and listed values masked. For a [limit](rate-limiting.md#what-it-records) nothing matched, and it holds only the header that tells a browser from a script. |
| `user_id` | The signed-in user's key (integer, UUID or ULID), if any. `FirewallMiddleware` runs before the login is known and fills it in after the response; a refused request has none. |
| `is_false_positive`, `action_taken` | Your triage state, and what the firewall did: `logged` (the default), `would_block` (monitor mode, [enforcement](enforcement.md)) or `blocked`. |
| `country_code`, `country_name`, `city`, `isp`, `cloud_provider`, `is_foreign`, `is_cloud_ip` | Filled only if you run [`threat-detection:enrich`](operations.md#geo-enrichment). |

Clean traffic writes nothing. Retention is on by default (90 days).

IP addresses, user agents and request fragments are personal data under GDPR
and similar laws. The package gives you the technical controls (redaction,
retention, no third-party calls by default); whether you have a lawful basis
for keeping a security log, and what your privacy notice says about it, is
yours to decide.

## Detecting is not storing

Without redaction, detecting a password would write that password to the log in
cleartext, retained for the whole retention period and readable by anyone with
dashboard or database access. The detector would become a concentrated copy of
exactly what it warns about. So credentials are masked **after** detection (the
alert, the endpoint, the field names and the address all survive) and **before**
anything is stored, queued or sent to Slack.

```
BODY: {"name":"Jane Doe","password":"[REDACTED]","api_key":"[REDACTED]"}
```

Redaction has two independent triggers:

**By field name** (`redact.fields`). A value is masked when the field carrying
it has a listed name, whether or not any pattern noticed it. This matters
because credential patterns are written for the wire form (`password=…`),
while every scanned segment is JSON-encoded first (`"password":"…"`), so a
pattern alone would never fire on an ordinary login form, and a password on any
request that tripped some *other* pattern would be stored. Matching works on
both shapes, `"field": "value"` in JSON and `field=value` in a query string, and
masks only the value, so you can still see that a credential was present.

- Names are compared case-insensitively, treating `-` and `_` alike and
  ignoring a leading `x-`, so `X-Api-Key`, `api-key` and `api_key` are one entry.
- A listed name also covers any longer name that *ends* in it: `api_key` masks
  `X-Partner-Api-Key`, and `token` masks `X-Vault-Token` and `session_token`. A
  name that only *starts* with a listed word, such as `password_hint`, is kept.
- A key that is a path to a field counts as that field: `form.password` (as Livewire sends
  it) and `user[password]` are both `password`.
- **A body that was not parsed is searched too**: XML, JSON sent as plain text or with a
  syntax error, YAML, GraphQL, form fields under the wrong content type. So is a document
  inside a value, such as a JSON string or an inline GraphQL query. What cannot be recognised
  is a credential with no name beside it, such as the unnamed parameters of an XML-RPC call.
- **URLs are decoded to look for them**: JSON in a parameter (`?data={"password":"x"}`), a
  redirect target with a query of its own, and values encoded twice are masked in the `url`
  column as in the payload. A URL with nothing to mask is stored exactly as sent.
- The shipped list covers passwords, application secrets and keys, session and
  CSRF tokens, `authorization`, and payment material (`card_number`, `cvv`,
  `pin`, `otp`).
- **Setting `fields` replaces the shipped list.** Copy it and add to it. An
  explicit empty array switches field masking off.

**By pattern label** (`redact.labels`). When a pattern whose label is listed
fires, the value it matched is masked. The shipped list covers the credential
patterns, and an enabled [regional pack](detection.md#regional-pii-packs) adds
its own labels automatically. Add the label of any custom pattern that matches
something sensitive.

What is *not* masked on purpose: attack payloads. An injection string is
evidence, not a secret, and masking it would destroy the investigation.

```php
'redact' => [
    'enabled' => true,          // THREAT_DETECTION_REDACT
    'mask'    => '[REDACTED]',
    'fields'  => ['password', 'api_key', 'token', /* … */],
    'labels'  => ['Password Exposure', 'API Key Exposure', /* … */],
],
```

Redaction does not replace [`safe_fields`](tuning.md#safe_fields). Those stop a
field being *scanned*; redaction lets you keep scanning and stop *storing*. Turn
redaction off only if you need full payloads for forensics, and then restrict
who can read the table.

## What leaves your server

With the passive middleware alone, nothing. Detection is local and needs no network.

| Feature | What is sent, and where | When |
|---|---|---|
| `threat-detection:enrich` | The attacking addresses, to `THREAT_DETECTION_GEO_ENDPOINT` | Only when you run it |
| Slack alerts | Type, severity, address and URL (masked), to your webhook | Only if enabled |
| [Webhook alerts](monitoring.md#the-webhook) | Kind, severity, address, rule name and reference id, signed, to `THREAT_DETECTION_ALERT_WEBHOOK`. Never a payload or a username | Only if a URL is set |
| [Mail alerts](monitoring.md#alerts) | The same, as plain text, through your application's mailer, to `THREAT_DETECTION_ALERT_MAIL` | Only if addresses are set |
| [Cloudflare sync](monitoring.md#cloudflare) | Banned addresses and the date of each ban, to `api.cloudflare.com` | Only with `THREAT_DETECTION_CLOUDFLARE_SYNC=true` |
| [Crawler verification](rate-limiting.md) | A reverse, then a forward, DNS lookup of an address that claims to be Googlebot, Bingbot and the like, through your server's resolver. At most `limits.bots.max_lookups_per_minute` (30) a minute | With `FirewallMiddleware` registered, unless `THREAT_DETECTION_BOT_VERIFICATION=false` |

The dashboard loads no third-party scripts, fonts or images, and sets a
Content-Security-Policy that names no external host.

## Actor signals

[Actor signals](ai-threats.md#actor-signals) store **no payload**, only
truncated SHA-256 hashes of it, the address, the label, the context and a date.
That is deliberate: the text is normalised *before* redaction, so what is
hashed can contain credentials, and a hash can be compared but not read back.
They are purged on their own, shorter schedule (7 days by default).

## Keeping the log private

- Keep `viewThreatDetection` narrow, and `manageThreatDetection` narrower.
- Treat the table like the application's own user data when it comes to
  database access, backups and exports.
- If you paste log rows into an LLM, read
  [the LLM-safe threat log](ai-threats.md#llm-safe-threat-log) first.
