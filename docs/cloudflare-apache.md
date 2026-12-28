# Behind Cloudflare, on Apache

A deployment guide for the setup this package was hardened for: Cloudflare in front,
Apache and PHP on the origin, MySQL behind it. The package works without any of this;
everything here is about making each layer do the part it is best at.

| Layer | Its job |
|---|---|
| Cloudflare | Volume. DDoS, bots it already knows, the long-term bans this package hands it, TLS. |
| Apache | What PHP should never see: oversized bodies, slow clients, dotfiles. |
| This package | What only the application can judge: the decoded payload, the route, the login, repeat offenders. |

## 1. Get the visitor's address right

Every decision the firewall makes keys on the client address, so this comes first.

Behind Cloudflare, the TCP connection comes from a Cloudflare edge address and the
visitor's address is in the `CF-Connecting-IP` header. Tell the package so:

```env
THREAT_DETECTION_CLOUDFLARE=true
```

It then believes that header **only when the connection itself comes from a Cloudflare
range**. Without the setting the header is never used, every visitor looks like a
Cloudflare address, and bans and login locks do not act (the log says so). The ranges ship
with the package (`resources/data/cloudflare-ips.php`, dated); `threat-detection:doctor`
warns when they are more than 180 days old, and you can supply a fresher list in
`proxy.cloudflare.ranges`.

### Prove a request came through your zone

A Cloudflare address says the request came from *Cloudflare*, not that it came through
*your* zone. Anyone can run a Cloudflare Worker that connects straight to your origin and
puts any address in `CF-Connecting-IP`: a whitelisted one, to go unscanned, or a customer's,
to get them banned. Give your own zone something a stranger's Worker does not have:

1. Make a long random value and set it in `.env`:

   ```env
   THREAT_DETECTION_CLOUDFLARE_SECRET=<the value>
   ```

2. In Cloudflare, under **Rules → Transform Rules → Modify Request Header**, add a rule for
   all incoming requests that **sets a static** header, `X-Origin-Verify`, to the same value.

The package now believes `CF-Connecting-IP` only on requests that carry it. Any other
request from a Cloudflare address is known by that edge address, whatever its headers say.
The value is a credential: the package never scans, stores or logs it. Use another header
name with `proxy.cloudflare.secret_header`.

You do not need this if your origin accepts nothing but
[Cloudflare Tunnel or your own origin-pull certificate](#2-close-the-origin-to-everyone-but-cloudflare).

### The address everything else sees

Laravel itself, your access log and fail2ban still see the edge address unless you
tell them otherwise. Two ways; use one:

**Apache's `mod_remoteip`**, so everything downstream sees the visitor:

```apache
# /etc/apache2/conf-available/remoteip.conf, then: a2enmod remoteip && a2enconf remoteip
RemoteIPHeader CF-Connecting-IP
RemoteIPTrustedProxy 173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22
RemoteIPTrustedProxy 141.101.64.0/18 108.162.192.0/18 190.93.240.0/20 188.114.96.0/20
RemoteIPTrustedProxy 197.234.240.0/22 198.41.128.0/17 162.158.0.0/15 104.16.0.0/13
RemoteIPTrustedProxy 104.24.0.0/14 172.64.0.0/13 131.0.72.0/22
RemoteIPTrustedProxy 2400:cb00::/32 2606:4700::/32 2803:f800::/32 2405:b500::/32
RemoteIPTrustedProxy 2405:8100::/32 2a06:98c0::/29 2c0f:f248::/32
```

`mod_remoteip` believes the header from any Cloudflare address, and it does so before PHP
runs, so the package cannot tell afterwards. With it, refuse what did not come through your
zone in Apache itself, using the same header as above:

```apache
<Location />
    Require expr "%{HTTP:X-Origin-Verify} == '<the value>'"
</Location>
```

Use `%a` rather than `%h` in `LogFormat` so the log shows it. Keep the list current
from [cloudflare.com/ips](https://www.cloudflare.com/ips/).

**Or Laravel's `TrustProxies`**, if you cannot change Apache:

```php
// bootstrap/app.php
->withMiddleware(function (Middleware $middleware) {
    $middleware->trustProxies(at: [
        '173.245.48.0/20', '103.21.244.0/22', /* ...the ranges above... */
    ]);
})
```

Never `trustProxies(at: '*')` while the origin is reachable from the internet: any
client could then name its own address, evade a ban, or get someone else banned. The
doctor warns about it.

If a load balancer sits between Cloudflare and Apache, trust the balancer's address as
well, or every visitor arrives from it. Bans, rate limits and login locks refuse to act
on a private or Cloudflare address for exactly that reason (they record it, and the log
says what to fix), but detection still keys on the address.

## 2. Close the origin to everyone but Cloudflare

Cloudflare protects nothing if attackers can reach Apache directly. Pick one, strongest
first. Only the first two prove that a request came through your own account; with the
others, set the [secret](#prove-a-request-came-through-your-zone) as well.

- **Cloudflare Tunnel**: the server connects out to Cloudflare and listens to nobody.

- **Authenticated Origin Pulls with your own certificate** (mutual TLS, zone-level or
  per-hostname): Apache accepts only connections that present the certificate you uploaded
  to Cloudflare.

  ```apache
  SSLVerifyClient require
  SSLVerifyDepth 1
  SSLCACertificateFile /etc/ssl/cloudflare/my-own-origin-pull-ca.pem
  ```

  The *global* setting uses one certificate shared by every Cloudflare customer. It proves
  the connection is Cloudflare's, as an address range does, and no more.

- **The host firewall**: allow 80 and 443 only from the Cloudflare ranges.

  ```bash
  for r in $(curl -s https://www.cloudflare.com/ips-v4) $(curl -s https://www.cloudflare.com/ips-v6); do ufw allow proto tcp from "$r" to any port 443; done
  ```

- **Apache**, per virtual host:

  ```apache
  <Location />
      Require ip 173.245.48.0/20 103.21.244.0/22 # ...every range above
  </Location>
  ```

## 3. Let Apache refuse what PHP should never read

```apache
# A body bigger than this is refused before PHP starts. The package scans about 60 KB
# of each part of a request; anything larger is reported as oversized, not read.
LimitRequestBody 10485760

# Slow clients that hold a connection open (mod_reqtimeout, on by default in most builds).
RequestReadTimeout header=20-40,MinRate=500 body=20,MinRate=500

# Nothing under the document root that starts with a dot.
<FilesMatch "^\.">
    Require all denied
</FilesMatch>

ServerTokens Prod
ServerSignature Off
```

Point the document root at Laravel's `public/` directory, never the project root.

## 4. PHP-FPM, not mod_php

The package writes its records and counts its statistics **after the response has been
sent**. Under PHP-FPM that is real: Laravel calls `fastcgi_finish_request()` and the
visitor has the page before the work starts. Under mod_php there is no such call, and
the connection can stay open until the work is done. Run PHP-FPM (`proxy_fcgi`) with
OPcache on; see [Performance](performance.md).

## 5. Cloudflare settings that complement this package

- **WAF managed rules** (on plans that have them) catch the well-known attacks before
  they cost your server anything. Run this package as well: it sees the decoded payload
  and the route, and it is what bans repeat offenders.
- **An IP List and a rule that blocks it**, fed by `threat-detection:edge-sync`, so an
  address this package banned for a long time is refused at the edge. See
  [Monitoring: Cloudflare](monitoring.md#cloudflare).
- **A rate-limiting rule for the login URL** at the edge, as a coarse first line. The
  package's own [login protection](rate-limiting.md#login-protection) is the precise one:
  it counts by username as well as by address.
- **A cache rule that bypasses the cache** for the dashboard path
  (`/threat-detection*`) and for your API.
- **Bot Fight Mode** is compatible: the package verifies real search-engine crawlers by
  DNS and never bans them.
- Leave **"Under Attack" mode** for emergencies. If you use it, nothing here needs to
  change.

## 6. The scheduler and the database

```cron
* * * * * cd /var/www/app && php artisan schedule:run >> /dev/null 2>&1
```

The scheduler runs the retention purge, the statistics rollup, the digest and the
Cloudflare sync. Without it, the dashboard's charts stay empty and the doctor says so.

On MySQL, run every migration the package publishes (`vendor:publish
--tag=threat-detection-migrations`, then `migrate`). The index migration matters most:
the dashboard and the purge filter by time.

## 7. Check it

```bash
php artisan threat-detection:doctor
```

Then, from outside, confirm the origin refuses direct connections, and that an attack
sent through Cloudflare is recorded with your own public address, not a Cloudflare one.
