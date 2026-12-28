# Request corpora

Two sets of real HTTP requests, written as YAML, that every change is checked
against. Each request goes through `FirewallMiddleware`, registered globally as an
application registers it, in **enforce** mode with the **shipped defaults**.

| | Checked by | What has to be true |
|---|---|---|
| `attacks/` | `tests/Feature/AttackCorpusTest.php` | The rules a case names fire. If it says `refused`, it is refused (or not). Every rule id has at least one case. |
| `legitimate/` | `tests/Feature/LegitimateCorpusGateTest.php` | Nothing is refused. Nothing matches at all, except the rules a case lists under `allow`, each with its reason. |

A rule that stops firing fails the first. A rule that starts matching ordinary
traffic fails the second. A new rule with no case fails the first's coverage test.

## A case

```yaml
cases:
  - id: G1-cookie                 # unique across the directory
    title: 'SQL injection in a cookie'
    config:                       # optional; keys under threat-detection.
      regional_packs.india: true
    request:
      method: POST                # default GET
      path: /corpus               # default /corpus; every path is routed
      query: { q: "1' OR 1=1" }   # encoded for you
      raw_query: 'a=%2527'        # appended exactly as written
      form: { name: value }       # a form body
      json: { name: value }       # a JSON body
      body: '<xml/>'              # a raw body, with content_type
      content_type: application/xml
      headers: { Referer: 'https://example.test/' }
      cookies: { tracking: value }
      files:
        - { field: avatar, filename: shell.php, content: 'GIF89a', mime: image/gif }
    expect:                       # attacks/ only
      rules: [110001]             # each must fire
      refused: true               # optional: 403 or 429, or not
    allow:                        # legitimate/ only: rule id => why it is tolerated
      140001: 'Relative links climb directories exactly as a traversal does.'
```

`{{pad:N}}` anywhere in a string becomes N bytes of filler, for padding cases.

Each case gets an address of its own, so strikes from one never ban the next.

## Adding a rule

Add a case that fires it to the file for its family. If no single request can fire
it, add its id to `AttackCorpusTest::NO_CASE` with the reason and the test that
covers it instead.

## Something legitimate matches

Do not add it to `allow` to make the test pass. First ask whether the rule is
wrong. `allow` is for content that a signature engine genuinely cannot tell from an
attack (a SQL tutorial, a relative link), and only when it is still **not refused**.
If it is refused, that is a false positive that will turn real users away, and it
needs fixing in the rule, not here.
