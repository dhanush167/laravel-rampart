<?php

/*
 * Cloudflare's published edge ranges, from https://www.cloudflare.com/ips/.
 *
 * ClientIpResolver trusts the CF-Connecting-IP header only when the TCP peer
 * is inside one of these. `updated` is when the list was last checked against
 * that page; `threat-detection:doctor` warns when it has grown old, because a
 * range Cloudflare added after this date would be treated as an ordinary
 * client and every visitor behind it would appear to share one address.
 *
 * To use a fresher list without waiting for a release, set
 * threat-detection.proxy.cloudflare.ranges to an array of CIDRs.
 */
return [
    'updated' => '2026-12-18',
    'ranges' => [
        // IPv4
        '173.245.48.0/20',
        '103.21.244.0/22',
        '103.22.200.0/22',
        '103.31.4.0/22',
        '141.101.64.0/18',
        '108.162.192.0/18',
        '190.93.240.0/20',
        '188.114.96.0/20',
        '197.234.240.0/22',
        '198.41.128.0/17',
        '162.158.0.0/15',
        '104.16.0.0/13',
        '104.24.0.0/14',
        '172.64.0.0/13',
        '131.0.72.0/22',
        // IPv6
        '2400:cb00::/32',
        '2606:4700::/32',
        '2803:f800::/32',
        '2405:b500::/32',
        '2405:8100::/32',
        '2a06:98c0::/29',
        '2c0f:f248::/32',
    ],
];
