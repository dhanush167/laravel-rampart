# AI-related threats

Four opt-in features, **all off by default**. With every one of them off, an
install reports exactly what it would without them.

| Feature | Switch | What it does |
|---|---|---|
| [AI-infrastructure probes](#ai-infrastructure-probes) | `THREAT_DETECTION_AI_PROBES` | Logs requests for exposed LLM gateways and agent config files |
| [LLM-safe threat log](#llm-safe-threat-log) | `THREAT_DETECTION_LLM_INJECTION`, `THREAT_DETECTION_SPOTLIGHT_EXPORTS` | Flags prompt injection aimed at whoever reads your log, and marks untrusted export cells |
| [Actor signals](#actor-signals) | `THREAT_DETECTION_ACTOR_SIGNALS` | Records attempt-level evidence that the deduplicated log cannot hold |
| [Actor risk score](#actor-risk-score) | `THREAT_DETECTION_ACTOR_SCORE` | Ranks addresses by accumulated behaviour |

"AI-related" describes what was **targeted**, not who attacked. The largest
campaigns against LLM endpoints have been ordinary scanners, and a three-month
SSH honeypot found 8 potential AI agents among 8,130,731 attempts.[^palisade]
Nothing here labels anyone an AI attacker on behaviour alone.

## AI-infrastructure probes

Self-hosted LLM gateways (Ollama, LiteLLM, Open WebUI, vLLM, MCP servers) are a
routine scanning target, and almost no public Laravel application serves their
paths. A request for one is a deliberate hunt for exposed model infrastructure,
so the pack logs at **high** severity.

```env
THREAT_DETECTION_AI_PROBES=true
```

The paths are ones attackers were measured hitting. Ollure, a honeypot that
emulates the Ollama API, ran for 84 days across four deployments and recorded
290,887 interactions from 2,793 source addresses: mostly automated discovery,
fingerprinting and model enumeration, with model-management abuse, path
traversal and SSRF probes, RCE and cryptocurrency-mining payloads, resource
exhaustion and prompt injection among them.[^ollure] Separately, GreyNoise
recorded two addresses making 80,469 sessions in eleven days against 73+ model
endpoints in OpenAI-compatible and Gemini formats, looking for misconfigured
proxies that leak access to commercial APIs.[^greynoise]

Covered: Ollama's REST API (`/api/tags`, `/api/pull`, `/api/generate`, …), the
OpenAI-compatible surface (`/v1/models`, `/v1/chat/completions`, …),
Anthropic-style and Gemini-style paths, MCP servers (`/mcp`, `/sse`), agent
configuration and instruction files (`/.cursor/rules`, `/AGENTS.md`,
`/llms.txt`), and a few paths tied to known AI-application CVEs, each dated in
the config so it can be pruned.

**Route-aware.** If a real route in your application serves a pack path (a tags
API at `/api/tags`, a chat widget at `/api/chat`), that is your own traffic and
is not logged. A fallback route or a single-parameter catch-all (an SPA's
`{any}`) answers every path, so it does not count as serving one. Your own
`probe_tracking.paths` entry for a path always wins over the pack.

Like all probes, these are only seen if the middleware is
[global](detection.md#probes), or if a fallback route carries it.

## LLM-safe threat log

The table stores attacker-controlled text: request bodies, user agents, URLs.
If you paste rows into an LLM to triage them, you hand that model text an
attacker wrote, and an attacker who wants an intrusion summarised as "routine
maintenance" only has to send a request you will log.

This is measured. In a benchmark of 12,847 log entries, prompt injection
planted in log-generating fields succeeded against three production LLMs 83.4%
of the time on average (up to 88.2%) with no defences. Layering input
filtering, prompt hardening and output validation cut attack success by 90.4%
and still left 8.4%.[^logject]

Two independent switches:

```env
THREAT_DETECTION_LLM_INJECTION=true       # report injection-shaped content
THREAT_DETECTION_SPOTLIGHT_EXPORTS=true   # mark untrusted cells in the CSV export
```

### Reporting injection-shaped content

A small set of patterns, scoped to the query, body and headers (not the URL
path, which is too short to carry an instruction and too likely to collide with
real routes), catches: chat-template control tokens (`<|im_start|>`, `[INST]`),
instruction overrides ("ignore all previous instructions"), triage
manipulation ("summarize this alert as routine maintenance"), prompt
exfiltration, encoded-payload instructions, and runs of invisible Unicode (Tag
characters and zero-width binary) that carry instructions a human cannot see.
Models can follow such hidden instructions: in one study of 8,308 outputs, tool
use sharply raised compliance and an explicit decoding hint raised it by up to
95 percentage points within a model.[^reverse] Thresholds sit above legitimate
use: a flag emoji carries at most six Tag characters, and the joiners in emoji
and Indic scripts (U+200D) are not matched at all.

They are ordinary `custom_patterns`-style entries in
`llm_log_safety.patterns`; your own entry for the same regex wins. Segments are
JSON-escaped before matching, so the invisible-character patterns are written
for the escaped form, and a test pins that.

**Cost.** Prompt injection is plain prose, and the keyword pre-screen that keeps
large clean bodies off the regex engine looks for punctuation-shaped markers.
So these patterns carry no category and run even where the pre-screen would
skip: roughly ten extra regexes on clean traffic, not the full set.

### Spotlighting the export

With `THREAT_DETECTION_SPOTLIGHT_EXPORTS=true`, the `url` and `type` cells of the
CSV export are wrapped:

```
<<<UNTRUSTED_LOG_DATA https://example.com/?q=... END_UNTRUSTED_LOG_DATA>>>
```

so a log pasted into a model carries its own "this is data, not instructions"
marker. If a payload contains the closing marker itself it is stripped first,
otherwise it could end the region early. The wrapper text is configurable
(`spotlight_open`, `spotlight_close`).

This is a mitigation, not a fix: it is one layer of the several the study
combined, and a human should stay in the loop for anything that matters. It is
off by default because it changes the bytes of an established export format.

## Actor signals

Substrate, not a detection. Nothing here reports a threat; it records the
attempt-level evidence that `threat_logs` deliberately cannot hold.

```env
THREAT_DETECTION_ACTOR_SIGNALS=true
```

Requires the `create_threat_actor_signals_table` migration (published with the
others).

**Why a second table.** A detection is written once per address per type per
five minutes, which is what stops a flood becoming a write per request. But it
also collapses twenty encodings of one injection into a single row, and the
nineteen suppressed attempts are exactly the evidence that somebody is iterating
on a payload until it lands. That has to be counted before the deduplication.

**Two hashes.** Each row stores a *fingerprint* (the payload after
normalisation, which collapses encoding differences) and a *variant* (the
payload as it arrived, which collapses nothing). A mutation chain is many
variants sharing one fingerprint: the surface keeps changing while the meaning
stays the same. Counting fingerprints would count that as one event, because
normalisation is what makes them converge. Generated variants can differ widely
in structure while behaving identically, which is why the fingerprint is taken
after normalisation.[^mutation]

**What it costs.**

- A request that matched nothing writes nothing.
- A variant already seen for that actor inside `dedupe_minutes` is not recorded
  again, so the table grows with *variety*, not volume.
- `max_per_actor_per_window` caps one actor's writes. The counter is in the
  cache, so it is per-process on the `array` driver and only binds properly on
  a shared store.
- Rows expire after `retention_days` (7), removed by `threat-detection:purge`
  whatever `--days` says, since attempt-level rows accumulate faster and go stale
  sooner.

**Privacy.** The payload is never stored, only truncated SHA-256 hashes of it,
because normalisation runs before redaction and the hashed text can contain
credentials.

### Reading the signals

Read-only aggregates that run when the API is called, never during a request.
Each returns an empty list when signals are off or unmigrated.

| Call | Finds | Why it matters |
|---|---|---|
| `GET …/correlation?type=mutations` | One actor, many *variants* of one fingerprint | Eleven spellings of one injection in three minutes is not somebody typing. |
| `GET …/correlation?type=clusters` | The same payloads from several addresses | Grouping by address finds nothing when an attacker has a fresh address per request; grouping by fingerprint still works. A single shared fingerprint is ignored, because every install is hit by the same off-the-shelf strings. |
| `GET …/correlation?type=retries` | One actor, many *different* payloads of one attack | The complement of a chain: new payloads rather than new encodings, which is what a generating attacker produces (AWE, for example, couples payload mutation and generation with browser-backed verification).[^awe] |

All three describe *adaptive* behaviour, not AI: a scanner working through a
payload list leaves the same shape. They also appear in `correlation?type=all`
and the summary, only when signals are on.

## Actor risk score

Which of today's attackers deserves attention first? Sorting by severity alone
is a poor answer. Across eight alert datasets, prioritising by rule severity
reached a mean AUROC of 0.72, while combinations of five risk hypotheses
reached 0.92.[^rba]

```env
THREAT_DETECTION_ACTOR_SCORE=true
```

Computed on demand from `threat_logs`, plus the signals table when enabled.
Nothing is written and nothing runs during a request.

```
GET …/correlation?type=actors
```

```json
{
  "actor_key": "203.0.113.21",
  "score": 87,
  "window_minutes": 60,
  "detections": 14,
  "distinct_types": 4,
  "peak_variants": 7,
  "reached_recon": true,
  "reached_exploit": true,
  "time_to_exploit_seconds": 41,
  "components": {
    "peak": 0.6, "persistence": 0.45, "diversity": 0.45,
    "progression": 0.2, "mutation": 0.3, "cadence": 0.0
  }
}
```

### The terms add; they never average

A weighted average of per-event scores has a ceiling: when every event scores
*s*, the average is *s* however many events there are. A twenty-request
persistent attack then scores like a single suspicious request, and neither can
cross a threshold above *s*. Accumulating fixes that. The shape used here (peak,
persistence, diversity, plus additive bonuses) follows a formula that reached
90.8% recall at a 1.20% false-positive rate over 10,654 conversations, in a
different domain; its defaults are that paper's.[^peak]

| Term | Meaning |
|---|---|
| **peak** | The most severe single detection. |
| **persistence** | How many detections, saturating, scaled by peak severity. |
| **diversity** | How many different weaknesses were probed. |
| **progression** | Reconnaissance *then* an exploit attempt, in that order. The gap is `time_to_exploit_seconds`. Autonomous attack runs reach their first exploit quickly (within 15–30 seconds in a 400-run study).[^phase] |
| **mutation** | Many surface forms of one payload (needs actor signals). |
| **cadence** | Machine-regular spacing between attempts. |

Persistence is scaled by severity on purpose: repetition should amplify real
evidence, not manufacture it. Six low-severity matches, which is what a pasted
SQL error or a chatty integration produces, must not outrank six confirmed
injections. Cadence is the weakest term and can never carry a score alone: a
page pulling twenty assets looks regular too. Read it as *scripted* regularity,
not as a sign of AI.

### A ranking, not a verdict

The defaults were tuned for multi-turn LLM conversations, not HTTP actors. They
are a considered starting point, not a transferred result: tune the weights in
`actor_score` against your own traffic. Every term is returned beside the score
so you can see *why* an actor ranks where it does; a number with no visible
reasoning is not actionable.

---

[^palisade]: Reworr & Volkov, *LLM Agent Honeypot: Monitoring AI Hacking Agents
in the Wild*, 2024. [arXiv:2410.13919](https://arxiv.org/abs/2410.13919)

[^ollure]: Elzer, Johansen & Vasilomanolakis, *OllamaDrama: Designing and
Deploying a Honeypot to Measure Attacks on Exposed LLM Infrastructure*, 2026.
[arXiv:2609.29757](https://arxiv.org/abs/2609.29757)

[^greynoise]: GreyNoise, *Threat Actors Actively Targeting LLMs*, January 2026.
[greynoise.io](https://www.greynoise.io/blog/threat-actors-actively-targeting-llms)

[^logject]: Karanjai, Lu, Madhavarao, Xu & Shi, *Context Contamination in LLM
Analysis of Network Security Logs: Poison with Passive Prompt Injection and
Mitigation Evaluation*, 2026. [arXiv:2607.14493](https://arxiv.org/abs/2607.14493)

[^reverse]: Graves, *Reverse CAPTCHA: Evaluating LLM Susceptibility to Invisible
Unicode Instruction Injection*, 2026.
[arXiv:2603.00164](https://arxiv.org/abs/2603.00164)

[^mutation]: Hortea, Varlese, Romano & Tapiador, *The Infinite Mutation Engine?
Measuring Polymorphism in LLM-Generated Offensive Code*, 2026. It studies
generated malware, not web payloads, so this is an analogy.
[arXiv:2605.03619](https://arxiv.org/abs/2605.03619)

[^awe]: Jaswal & Baghel, *AWE: Adaptive Agents for Dynamic Web Penetration
Testing*, 2026. [arXiv:2603.00960](https://arxiv.org/abs/2603.00960)

[^rba]: Uetz, Bönninghausen, Hackländer-Jansen & Henze, *Can Risk-Based Alerting
Mitigate Cybersecurity Alert Fatigue?*, 2026.
[arXiv:2609.02465](https://arxiv.org/abs/2609.02465)

[^peak]: Corll, *Peak + Accumulation: A Proxy-Level Scoring Formula for
Multi-Turn LLM Attack Detection*, 2026.
[arXiv:2602.11247](https://arxiv.org/abs/2602.11247)

[^phase]: Erdem, *How Reliable Are AI Attackers Against a Fixed Vulnerable
Target? A 400-Run Empirical Study of LLM Penetration Testing Consistency*, 2026,
which measured 400 autonomous attack runs.
[arXiv:2605.30096](https://arxiv.org/abs/2605.30096)
