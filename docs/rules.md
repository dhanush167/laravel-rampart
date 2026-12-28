# Rules and scoring

Every pattern the package matches is a **rule** with a permanent numeric id.

```bash
php artisan threat-detection:rules                 # every rule
php artisan threat-detection:rules --id=110001     # one rule, with its pattern
```

## Why ids

A pattern used to be a regex and a label, and the label was its only name. Stored
rows, exclusions and the dashboard all pointed at that text, so renaming one
detached them, and one label could stand for several regexes with nothing to tell
them apart. A rule keeps its label as its `name`, so everything that already
refers to it keeps working, and adds:

| | |
|---|---|
| `id` | Permanent. A rule keeps it for ever; a retired id is never reused. |
| `severity` | `high`, `medium` or `low`. |
| `paranoia` | 1 (precise, safe to act on anywhere) to 4 (noisy). |
| `category` | The keywords a payload must contain before the pattern is tried. No category means it always runs. |
| `contexts` | The segments it applies to; all of them by default. |

Ids are grouped by what they find: `110xxx` SQL injection, `115xxx` boolean and
error-based SQL, `120xxx` XSS, `130xxx` code execution, `140xxx` file access,
`150xxx` SSRF, `160xxx` commands, `170xxx` other injection, `180xxx` templates,
`190xxx` credentials, `200xxx` scanners, `210xxx` deserialization, `220xxx` known
CVEs, `230xxx` redirects. `900xxx` are the encoding-evasion checks and `910xxx`
the findings that are not a regex (an upload, a probe, an oversized body).

Rules written in the older `regex => label` form in `custom_patterns` are rules
too. Their id is derived from the regex (in the `8000000` range), so the same
pattern has the same id on every server; edit the regex and the id changes. Give
a rule an explicit `id` to pin it.

## Your own rules

Point `rules.paths` at a directory. Every `*.php` file in it returns a list of
rules in the full form:

```php
// config/threat-detection.php
'rules' => ['paths' => [base_path('firewall-rules')]],

// firewall-rules/internal.php
return [[
    'id' => 5000001,                      // required; yours to number
    'name' => 'Internal Admin Probe',     // required; the label stored with a detection
    'pattern' => '/\/internal-admin/i',   // required
    'severity' => 'high',                 // low|medium|high
    'paranoia' => 1,                      // 1-4; defaults from the severity
    'contexts' => ['path', 'query'],      // default: everywhere
]];
```

A definition with a duplicate id, an invalid regex or no name is skipped with a
warning in the log; it never takes the others down. A mistake in an *option* (an
unknown severity, a misspelt context) falls back to the default instead of
narrowing the rule, because a typo must not quietly disable a detection.

Severity is decided in this order: for a rule that ships with the package, your
`threat_levels` keywords first (so tuning that worked before still does), then the
rule's own; for one you wrote, the rule's own first.

## Switching rules off

```php
'rules' => [
    'disabled' => [110004, 'SQL SELECT Query'],   // ids or names
    'paranoia_level' => 2,                         // or keep only the precise ones
],
```

`paranoia_level` defaults to `4`, which runs everything: that is right for
*recording* attacks. Lower it when you intend to act on the result.

## Scoring

Each distinct finding in a request adds a weight by its severity to the request's
**anomaly score**, in the manner of the OWASP Core Rule Set.

| Severity | Weight |
|---|---|
| high | 5 |
| medium | 3 |
| low | 2 |

With the default threshold of 5, one high finding reaches it alone, two mediums do
(3 + 3), one medium does not, and a lone low never will. Change either in
`scoring.weights` and `scoring.threshold`.

The score is stored with every detection as `anomaly_score`, next to the ids of the
rules behind it (`rule_ids`) and a `request_id` shared by every row one request
wrote. It is separate from `confidence_score`, which says how sure the detector is
that something is wrong rather than how much it found.

It is computed for every request that matched anything, **before** deduplication
and the logging floor, so an attacker who repeats one payload scores on every
request, not once in five minutes. It counts what survives your exclusions and
`api_route_filtering`: something you told the package to ignore does not count
against a request.

Nothing acts on the score yet. It says what a request is worth. Code that runs
after the detection middleware can read it:

```php
$decision = ThreatDetection::decisionFor($request);   // null if nothing matched

$decision?->score;               // the anomaly score
$decision?->ruleIds;             // the rules (and findings) behind it
$decision?->exceedsThreshold();  // score >= scoring.threshold
$decision?->requestId;           // the id stored with the rows
```

## Exclusions by rule

A label-based exclusion (what "mark as false positive" creates) covers every rule
that shares the label. Exclude one rule, one route, or for a while instead:

```bash
php artisan threat-detection:exclude --rule=110004 --path='search/*' --expires=14d --reason="Search box"
php artisan threat-detection:exclude --rule=130001 --route=docs.show
php artisan threat-detection:exclude --list
```

Needs the `add_scoping_to_threat_exclusion_rules` migration. An expired exclusion
stops applying on its own. Every exclusion created or deleted is recorded in
`threat_exclusion_audit`.

Exclusions by label keep working as they always did.

## Upgrading the table

```bash
php artisan vendor:publish --tag=threat-detection-migrations
php artisan migrate
```

The package works without the new columns: it leaves `rule_ids`, `anomaly_score`
and `request_id` out of what it writes until they exist, and `threat-detection:doctor`
says so. It will never discard a detection because the migration has not been run.
