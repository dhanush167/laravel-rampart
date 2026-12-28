# Security Policy

`dhanush167/laravel-rampart` is a security tool, so the security of the
package itself matters. Thank you for helping keep it and its users safe.

## Supported versions

| Version | Supported |
|---|---|
| Latest 1.x | yes |
| Anything older | no |

Fixes go into the latest 1.x release. Please upgrade to the most recent version
before reporting an issue.

## Reporting a vulnerability

**Please do not report vulnerabilities through public GitHub issues, pull
requests or discussions.**

Report them privately with **GitHub Security Advisories**: use the *Report a
vulnerability* button under the repository's **Security** tab. It keeps the
report private and lets us work on a fix together.

If the vulnerability is in code this package inherited from
[`jayanta/laravel-threat-detection`](https://github.com/jay123anta/laravel-threat-detection),
please consider reporting it there as well.

Include, as far as you can:

- the affected version or versions,
- what the issue is and its impact,
- steps to reproduce (a minimal request or payload, or a failing test, is ideal),
- and any suggested fix.

## What to expect

This is maintained by one person, so timings are goals, not guarantees:

- an acknowledgement within about **a week**;
- a confirmation or a question once the report has been looked at;
- a fix and an advisory, with you credited unless you prefer not to be, once a
  release is ready.

Please allow a reasonable time for a fix before disclosing publicly (coordinated
disclosure).

## Scope notes

- **By default it is a passive IDS.** The middleware only *logs*; it never blocks,
  rejects or alters a request, so "it did not block my attack" is expected unless
  you have turned [enforcement](docs/enforcement.md) on. With enforcement on, a
  request that gets past it is a detection gap worth reporting; a legitimate request
  it refused is a false positive, which is tuned rather than reported as a
  vulnerability.
- **The dashboard and API expose sensitive data** (attacker addresses, URLs and
  fragments of payloads). They are off by default, and when you turn them on they
  are closed to everyone but the `local` environment until you define the
  `viewThreatDetection` and `manageThreatDetection` gates. Defining those gates
  too loosely is a configuration problem on your side. A way to **bypass** a gate
  that is defined is a vulnerability: please report it.
- **A pattern that misses an attack, or fires on harmless traffic,** is not a
  vulnerability. Open a public issue.
- **Anything that stops an attack from being recorded at all** is different, and
  should be reported privately: a request that makes the write fail, an input
  that switches detection off for the whole request, a way to silence detections
  for other requests. Those defeat the package rather than one of its patterns.
  Examples of what has been fixed before: a single invalid byte or an oversized
  value in the `User-Agent`, a signed-in user whose key is a UUID, padding a
  request so a payload falls outside what is scanned, and an unreachable cache or
  queue, an unwritable log, or a failing listener or guard each losing the
  detection. See [CHANGELOG.md](CHANGELOG.md).
- **Stored data safety** (a way for a request to get script, formula or markup
  executed through the dashboard, the CSV export, a Slack alert or the exports
  that fail2ban runs as root) is in scope.
