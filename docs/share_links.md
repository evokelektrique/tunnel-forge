# Share links and subscriptions

## Overview

A `tf://` link carries one TunnelForge profile and can be opened by Android or pasted into the app. A `.tfp` profile file contains JSON and has one pointer line to this document when needed.

## Grammar

The grammar is `tf://<server>[?query]`.

- The scheme is case-insensitive.
- `<server>` is the host only (bracket IPv6 literals per RFC 3986, e.g. `tf://[2001:db8::1]?...`). Userinfo, a port, and a path are rejected. `/` is accepted as the empty path.
- Fragments are rejected.
- Query values use UTF-8 percent encoding. Encode spaces as `%20` and non-ASCII text as UTF-8 bytes (`:` and `/` stay unencoded in exported links, and percent-encoded forms are accepted on import).
- Only `dns` is repeatable; if any other key appears more than once, the last value wins.
- Unknown query keys are ignored.

## Parameters

| Key | Values / Default | Protocols | Meaning |
| --- | --- | --- | --- |
| `protocol` | `l2tp` (default), `l2tpv3`, `pptp` | All | Selects tunnel protocol (`l2tpv3` uses RFC 3931, over UDP 1701 by default or IP protocol 115 via `l2tpv3Mode`). Values are case-insensitive; always included on export. |
| `displayName` | String (blank = fallback) | All | Optional profile name. Trimmed on import; blank names use the app's fallback name rules and are omitted on export. |
| `user` | String (omitted when empty) | All | VPN username. |
| `password` | String (omitted when empty) | All | VPN password. |
| `psk` | String (omitted when empty) | `l2tp`, `l2tpv3` | IPsec pre-shared key. Ignored (cleared) and omitted on export for `pptp`, `ipsecAuth=none`, or `ipsecAuth=cert`. Required when `ipsecAuth=psk` is explicitly set. |
| `ipsecAuth` | `none`, `psk`, `cert` (inferred from `psk` when omitted) | `l2tp`, `l2tpv3` | IPsec authentication method. Case-insensitive (`off` aliases `none`; `certificate`/`rsa` alias `cert`). Omitted on export for `none` and `psk` (inferred from `psk`); exported as `cert` for certificate profiles. Certificates and private keys are never included in `tf://` links; export a `.tfp` file to transfer certificate material (`clientCert`, `clientKey`, optional `caCert`). |
| `verifyServerCert` | `1`/`true` (default), `0`/`false` | `l2tp`, `l2tpv3` | Verifies the server certificate's Name (SAN/CN/IDir) and Usage (KU/EKU) attributes per RFC 4945 when using `ipsecAuth=cert`. Chain trust, expiry, and RSA signature are always enforced. Exported as `0` only when disabled on a certificate profile. |
| `pppAuth` | `auto` (default), `mschapv2`, `chap-md5`, `pap` | All | PPP authentication policy. Case-insensitive; also accepts `mschap-v2`/`ms-chapv2` (`mschapv2`) and `chap_md5`/`chapmd5` (`chap-md5`). Omitted on export when `auto`. |
| `mppe` | `auto` (default), `on`, `off` | `pptp` | PPTP MPPE encryption policy. Case-insensitive; `on` requires `pppAuth` to be `auto` (or omitted) or `mschapv2`. Valid values are ignored (normalized to `auto`) on `l2tp` and `l2tpv3`, while unrecognized values are rejected. Omitted on export when `auto` or non-PPTP. |
| `lcpExtensions` | `auto` (default), `off` | All | LCP extensions policy (RFC 1570 / 1661). Case-insensitive; `auto` accepts server-initiated extensions without forcing them, and `off` disables Magic-Number, PFC, ACFC, and RFC 1570 codes (`on` is not supported). Omitted on export when `auto`. |
| `swCompression` | `auto` (default), `on`, `off` | All | PPP software and header compression (MPPC, Deflate, BSD-Compress, Van Jacobson). Case-insensitive; `auto` negotiates if offered, `on` requires CCP payload compression (fails if rejected), and `off` rejects all compression. Omitted on export when `auto`. |
| `multilink` | `auto` (default), `on`, `off` | All | RFC 1990 Multi-Link PPP for single-link connections. Case-insensitive; `auto` accepts if requested by the server, `on` proactively negotiates multi-link framing (fails if rejected), and `off` rejects multi-link LCP options. Omitted on export when `auto`. |
| `dns` | Repeatable, max 2 unique (omitted = automatic) | All | Manual DNS server. Bare host/IP or `udp://` uses UDP; `tcp://`, `tls://`, and `https://` select TCP, DoT, or DoH (case-insensitive schemes; bracket IPv6 literals inside URIs, e.g. `tls://[2606:4700:4700::1111]` or `https://[2606:4700:4700::1111]/dns-query`). Blank entries and duplicates are skipped. |
| `mtu` | Integer `576`–`1450` (omitted = auto) | All | Optional MTU. When omitted, MTU is negotiated automatically via PPP LCP. Out-of-range integers are clamped to `576` through `1450`. |
| `forceUserspaceVpn` | `0`/`false` (default), `1`/`true` | `l2tp`, `l2tpv3` | Case-insensitive flag (`1` or `true` bypasses the root kernel IPsec backend on rooted devices; empty, `0`, or `false` uses root-first behavior). Valid values are ignored on `pptp`, while invalid flag values are rejected. Exported as `1` when enabled and omitted when disabled or `pptp`. |
| `l2tpv3Mode` | `udp1701` (default), `ip115` | `l2tpv3` | L2TPv3 transport encapsulation. Case-insensitive; also accepts `udp` (`udp1701`) and `ip` (`ip115`). `ip115` selects IP protocol 115, which requires root and is coerced to `udp1701` on unrooted devices. Ignored on `l2tp` and `pptp`; unrecognized values fall back to `udp1701`. Omitted on export when `udp1701` or non-L2TPv3. |
| `disableIpv6` | `0`/`false` (default), `1`/`true` | All | Case-insensitive flag (`1` or `true` forces IPv4-only outer server resolution, skips IPV6CP negotiation, and restricts custom DNS resolution to IPv4; empty, `0`, or `false` uses dual-stack). Exported as `1` when enabled and omitted when disabled. |

For HTTPS DNS, use `https://host/path` to preserve a DoH endpoint path. Query values are decoded once before validation. On export, `tf://` links always include `protocol` and omit optional parameters left at their default or blank values.

## Examples

An L2TP/IPsec link looks like this.

```text
tf://vpn.example.com?protocol=l2tp&displayName=Office%20L2TP&user=alice&password=secret&psk=shared-secret
```

An L2TPv3/IPsec link looks like this.

```text
tf://vpn.example.com?protocol=l2tpv3&displayName=Office%20L2TPv3&user=alice&password=secret&psk=shared-secret
```

A PPTP link looks like this.

```text
tf://pptp.example.com?protocol=pptp&displayName=Legacy%20PPTP&user=alice&password=secret
```

A PPTP link with explicit authentication and MPPE encryption looks like this.

```text
tf://pptp.example.com?protocol=pptp&pppAuth=mschapv2&mppe=on&displayName=Encrypted%20PPTP&user=alice&password=secret
```

An L2TPv3 link with PPP tuning, userspace mode, IP protocol 115, and IPv6 disabled looks like this.

```text
tf://vpn.example.com?protocol=l2tpv3&pppAuth=chap-md5&lcpExtensions=off&swCompression=on&multilink=off&displayName=Tuned%20L2TPv3&user=alice&password=secret&psk=shared-secret&forceUserspaceVpn=1&l2tpv3Mode=ip115&disableIpv6=1
```

A link with custom DNS looks like this.

```text
tf://vpn.example.com?user=alice&password=secret&dns=1.1.1.1&dns=tls%3A%2F%2F1.0.0.1&mtu=1400
```

A link with a non-ASCII name looks like this.

```text
tf://vpn.example.com?displayName=%D8%AF%D9%81%D8%AA%D8%B1&user=alice&password=secret
```

A minimal link uses defaults.

```text
tf://vpn.example.com
```

## Errors

A link is invalid when it uses a legacy compressed `tf://p/...` form, has malformed percent escapes, lacks a server, includes userinfo, a port, a path other than `/`, or a fragment. Non-integer MTU values, unsupported `protocol`, `pppAuth`, `mppe`, `lcpExtensions`, `swCompression`, or `multilink` values (including invalid `mppe` values on `l2tp`/`l2tpv3`), `mppe=on` combined with `pppAuth=pap` or `pppAuth=chap-md5` on `pptp`, invalid boolean flag values for `forceUserspaceVpn` (even on `pptp`) or `disableIpv6`, invalid DNS values, more than two unique DNS servers, PPTP with an IPv6 literal server, and `disableIpv6=1` combined with an IPv6 literal server or IPv6 literal custom DNS are rejected. Unrecognized `l2tpv3Mode` values are not rejected and instead fall back to `udp1701`.

## Opening links on Android

Android registers a `VIEW` intent filter for the `tf` scheme. The host passes incoming links to Flutter over the profile-transfer method channel. The app also imports a link from the clipboard. Copying one profile produces one link. Copying multiple profiles produces one link per line.

## Subscriptions

A subscription URL returns a UTF-8 plaintext HTTP or HTTPS body with one `tf://` link per line.

- Blank lines and lines beginning with `#` are ignored.
- A leading UTF-8 BOM is removed.
- Invalid lines are skipped and the count is reported. A body with zero valid links is an error.
- Responses are limited to 5 MiB, with 15 seconds for connection, 20 seconds for reads, and five redirects.
- Requests send `User-Agent: TunnelForge`.
- The app uses a direct route when no tunnel is active and a local HTTP proxy when the tunnel requires it. Fetching is deferred while the tunnel is recovering.

## Sync semantics

Profiles match by `(protocol, server, user)`. A match keeps its profile ID and favorite star. Changed profile fields or secrets count as updated. Profiles missing from a later subscription response are removed with their stored secrets. Duplicate keys match existing profiles in order.

An imported link with a blank name keeps the matched profile's name. A new blank name receives the next available localized `Profile #N` name. Auto-update intervals are clamped to a minimum of 15 minutes and a maximum of 30 days. The default is 24 hours.

## Security notes

Links contain passwords and PSKs in plaintext, and `.tfp` exports also contain `clientCert`, `clientKey`, and optional `caCert` PEM blocks in plaintext for certificate profiles. Treat them as secrets. The app redacts those values and PEM blocks from logs. Serve subscriptions over HTTPS when possible.

## Server operator quick start

Save one link per line as a UTF-8 text file. A sample file follows.

```text
# TunnelForge office profiles
tf://vpn.example.com?protocol=l2tp&displayName=Office&user=alice&password=secret&psk=shared-secret
tf://backup.example.com?protocol=pptp&displayName=Backup&user=bob&password=secret
```

Host that file at an HTTP or HTTPS URL and add the URL as a subscription in TunnelForge.
