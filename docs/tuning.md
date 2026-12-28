# Tuning and false positives

A pattern engine cannot tell an attack from a legitimate request that looks
like one. A blog post containing `<script>`, a search for `UNION SELECT`, and a
support ticket with a pasted SQL error are, byte for byte, what an attacker
would send. Only your application knows which fields legitimately carry that
content, so the package gives you precise ways to tell it, and leaves the
default noisy rather than quiet.

## What an untuned install logs

These rows are measured, not guessed. They are a sample of the floor pinned by
[`LegitimateTrafficCorpusTest`](../tests/Feature/LegitimateTrafficCorpusTest.php),
and each lists *everything* that request logs.
[`NoiseFloorTableTest`](../tests/Feature/NoiseFloorTableTest.php) fails the
build if a row stops matching what the suite measures.

<!-- noise-floor:start -->
| Perfectly legitimate request | What an untuned install logs |
|---|---|
| `how to write a UNION SELECT in postgres` typed into a search box <!-- case: sql tutorial in a search box --> | `SQL Injection UNION` / high |
| A blog post containing `<script>window.dataLayer=[];</script>` <!-- case: javascript snippet in a blog post --> | `XSS Script Tag` / high · `Command Chain Injection` / medium |
| A support ticket with a pasted `SELECT * FROM users WHERE id = 1` error <!-- case: a pasted sql error in a support ticket --> | `SQLi Variant` / high · `SQL SELECT Query` / low |
| Documentation explaining that `../../etc/passwd` is the classic traversal payload <!-- case: a traversal explainer in documentation --> | `Directory Traversal` / medium · `Sensitive File Access` / medium |
| A blog post that quotes a Windows path such as `C:\inetpub\web.config` <!-- case: a windows path in a blog post --> | `Server Config Access` / medium |
<!-- noise-floor:end -->

None of these is a bug. A blog post containing `<script>` is, byte for byte, a
stored-XSS payload, and nothing but application context separates them.
Supplying that context is a one-line change: name the field that legitimately
carries such content in `safe_fields` (or `safe_paths`, for one path inside
nested JSON) and it is no longer scanned. That is the switch that silences the
rows above, and it is a real trade, since an attack delivered through that
field goes unseen too.

`content_paths` and `relaxed` mode are different tools. They drop low- and
medium-severity noise and **keep recording high-severity matches**, so they
will not quiet the high rows in this table, by design. See
[reducing false positives](#reducing-false-positives) for which to reach for
when.

If your application accepts rich text, code samples or search queries, tune it
before you judge the output. It is easier to silence a known match than to
discover one that never fired.

## Reducing false positives

From narrowest to broadest:

| Tool | Silences | Cost |
|---|---|---|
| [`safe_paths`](#safe_paths) | One field at one location in the request | An attack through that exact field is not seen |
| [`safe_fields`](#safe_fields) | A field name, wherever it appears | An attack through any field of that name is not seen |
| [Exclusion rules](#exclusion-rules) | One detection type on one path | That type on that path is not seen, for everyone |
| [`content_paths`](#content_paths) | Low and medium severity on a path | High severity is still recorded, by design |
| [`auth_paths`](#auth_paths) | Credential-shaped matches on login routes | Only those patterns |
| [`pattern_validators`](#pattern_validators) | Numbers that fail a checksum | A real number that fails is not seen |
| `detection_mode` | See [modes](detection.md#detection-modes) | Relaxed drops everything below high |
| `min_confidence` | Weak, single-signal matches | A lone medium match may fall under it |
| `skip_paths` / `only_paths` | Whole routes | Nothing on them is scanned at all (bans still apply) |

### `safe_fields`

Names a field that legitimately holds HTML, SQL words or code (a CMS body, a
snippet box). It is removed from query, form and JSON bodies before scanning.
Other fields on the same request are still scanned in full.

```php
'safe_fields' => ['content', 'body', 'html', 'description', 'code'],
```

### `safe_paths`

`safe_fields` matches a key name anywhere. For nested JSON that is often too
broad, so `safe_paths` matches a dot-notation *path* instead, with `fnmatch`
wildcards:

```php
'safe_paths' => ['search.query', 'filters.*.value'],
```

`search.query` exempts `{"search": {"query": "…"}}` while a `query` key
anywhere else is still scanned.

A **Livewire or Filament** form sends every field to one address, so an exclusion for that path
would cover all of your forms. Name the field instead, and the snapshot in which what was typed
earlier comes back. Livewire signs the snapshot, so nobody can hide anything in it:

```php
'safe_paths' => ['components.*.updates.data.body', 'components.*.snapshot'],
```

### Exclusion rules

Click **FP** next to a row in the dashboard to mark it a false positive. That
sets `is_false_positive` on the row and creates an exclusion for *that label on
that path*. The dialog says so before it does it, and it needs the
`manageThreatDetection` gate, because it switches a detection off for everyone.

A rule lasts until you delete it. `threat-detection:purge` and the retention
schedule remove old log rows and leave the rules made from them, so a false
positive does not come back after the retention period. Exclusions accumulate and
go stale, though, and one nobody needs is a detection switched off for nothing:
review the list now and then, and give a rule you write yourself an end date with
`threat-detection:exclude --expires=30d`.

List and delete rules from the dashboard or the
[API](dashboard-and-api.md#endpoints).

### `content_paths`

For routes where rich content is expected (editors, comments):

```php
'content_paths' => ['admin/posts/*', 'blog/*/edit', 'comments'],
```

On these paths only **high**-severity matches are recorded. Note that the
first and second rows of the table above are high, so this does not quiet them.
That is intended: high severity is where a real attack would be.

### `auth_paths`

Login, registration and password routes legitimately carry passwords, tokens
and identifiers in their bodies. On the paths you list (the defaults cover the
common shapes) these labels are not reported: `Password Exposure`,
`Session ID Leak`, `Bearer Token Detected`, `Access Token Leak`,
`API Key Exposure`, and the identifiers of any [regional
pack](detection.md#regional-pii-packs). Injection patterns still run.

### `pattern_validators`

Maps a pattern's label to a checksum:

```php
'custom_patterns'    => ['/\b(?:\d[ -]?){13,19}\b/' => 'Card Number Detected'],
'pattern_validators' => ['Card Number Detected' => 'luhn'],
```

A match only counts if at least one matched value passes. Timestamps, order
ids and barcodes that happen to be 16 digits long no longer register. If
several values match and one passes, the detection still fires, since a real
number among noise is still a leak. Available: `luhn`, `verhoeff`.

## A sensible first week

1. Run in the default `balanced` mode and look at the dashboard daily. With the firewall in
   `monitor` mode, [`threat-detection:ready`](enforcement.md#is-it-safe-to-turn-on) picks out what
   may be your own visitors.
2. For each recurring false positive, decide whether it is a *field* (use
   `safe_paths`), a *kind of page* (use `content_paths`), or a one-off (mark it
   FP).
3. If you are API-first, consider changing `api_route_filtering.suppress_levels`
   to `['low']`. Its default also drops medium, but SSRF, traversal and file
   inclusion are exempt (`never_suppress`), so the attacks an API is most exposed
   to are recorded either way; open redirect is still dropped.
4. Only then consider `relaxed` or a higher `min_confidence`.
