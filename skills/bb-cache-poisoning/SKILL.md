---
name: bb-cache-poisoning
description: "CDN/proxy caches: unkeyed header poisoning, authed-page cache deception."
---

# Web Cache Poisoning & Deception — Bug Bounty Skill

## Overview

A shared cache trades correctness for speed: it serves one stored response to many users. That sharing
is the vulnerability. Two distinct attacks live in the same gap between **what the cache keys on** and
**what actually determines the response**.

- **Cache poisoning** — the attacker influences what gets *stored*, so every downstream user of that
  cache key receives the attacker's payload. Impact scales to everyone sharing the key, which is what
  makes it severe.
- **Cache deception** — the attacker makes the cache store *someone else's private response* under a URL
  the attacker can then request. A direct confidentiality breach, bypassing application authorization
  entirely.

**The core insight: the bug is the key, not the application.** The application can be perfectly correct
and the cache will still serve the wrong response to the wrong person. Anything the response depends on
that the cache key *ignores* is an **unkeyed input** — and unkeyed inputs are where both attacks live.

The cache and the application also disagree about identity: the application authorizes per *user*, the
cache serves per *key*. Deception is what exploits that disagreement.

## Techniques & Methodology

### 1. Detect the cache and read its signals

Look for the caching layer before anything else. The response headers tell you both whether a cache
exists and whether your request hit it:

```bash
curl -s -I "https://target.tld/" | grep -iE \
  "(cache-control|x-cache|cf-cache|age|vary|x-varnish|x-served-by|cdn|via)"
```

Header values that indicate a cache:

```
X-Cache: HIT / MISS
CF-Cache-Status: HIT / MISS / DYNAMIC     (Cloudflare)
Age: 120                                  (seconds the response has been cached)
X-Varnish: 12345 67890                    (Varnish)
Via: 1.1 varnish                          (Varnish/CDN proxy)
```

Confirm the cache is active by requesting the same URL twice with a unique cache-buster:

```bash
curl -s -I "https://target.tld/page?cachebuster=test1" | grep -i "x-cache"
curl -s -I "https://target.tld/page?cachebuster=test1" | grep -i "x-cache"
# first MISS, second HIT -> the response is cached
```

**Always use a unique cache-buster parameter while testing.** It keeps your experiments off the shared
entry so you do not poison real users' responses.

### 2. Find the cache key, then hunt the unkeyed inputs

The cache key is usually built from `Host` + `path` + `query string`, plus whatever `Vary` names:

```bash
curl -s -I "https://target.tld/" | grep -i "vary"
# Vary: Accept-Encoding  -> Accept-Encoding is part of the key
```

Everything the response depends on that the key omits is your lever. Candidate unkeyed inputs:

- `X-Forwarded-Host`, `X-Forwarded-Scheme`, `X-Forwarded-Proto`, `X-Host`, `X-Original-URL`
- `X-Forwarded-For`, `True-Client-IP`, `CF-Connecting-IP`
- `User-Agent`, `Referer`, `Origin`, `Accept`, `Accept-Language`
- Any custom header the frontend echoes (a template name, a locale, a currency, a callback)
- Query parameters the app honours but the key ignores (tracking params, `utm_*`, a `lang`)

Param Miner (Burp) automates the discovery of unkeyed headers and parameters.

### 3. Confirm poisoning

The sequence that proves it:

1. Send a request with the unkeyed input set to a marker value that changes the response — a reflected
   header, a header that sets a script or link origin, a header that triggers an error page.
2. Send a **clean** request to the same key, with no marker input.
3. If the clean request receives your payload, the cache is poisoned for every user of that key.

The most valuable unkeyed inputs are ones that put a URL under your control into the response: a
header reflected into a `Location`, into a `<script src>`, into a `<link href>`, or into a CORS
`Access-Control-Allow-Origin`. A poisoned `X-Forwarded-Host` reflected into a password-reset link or an
asset URL is a chain to account takeover, not just to defacement.

### 4. Test cache deception

Shape a URL so the cache treats it as a *static, cacheable* resource while the application still
returns private content:

```
/account/profile            -> not cached
/account/profile.css        -> the cache stores it as a static asset
/account/profile/.css
/account/profile;.css
/account/profile%00.css
/account/profile?x=.css
/account/profile/..%2fprofile
```

If the private response is stored under that URL, any attacker requesting the same URL retrieves the
victim's data — the cache bypassed the application's authorization entirely. Confirm by requesting the
deception URL from a **different session** and checking whose data comes back.

### 5. Distinguish the two, and rate them separately

- Poisoning that injects script or redirects affects **every** downstream user of the key — high to
  critical.
- Deception that exposes one user's authenticated data is a confidentiality breach of that user.
- A poisoned response served on a login page or a shared asset is worse than on a rarely-visited path.

### 6. Check what actually kills it

The defences that hold:

- The cache key covers **every** response-affecting input (including all forwarded headers).
- `Vary` names every header the response depends on.
- Authenticated responses are never cached (`Cache-Control: private, no-store`).
- The cache refuses to store responses to requests carrying credentials unless the key includes identity.
- Normalisation: the cache and the application agree on what a URL *means* (`/x.css` vs `/x`).

## Payload / Script Library

Cache detection and key probing:

```bash
curl -s -I "https://target.tld/" | grep -iE \
  "(cache-control|x-cache|cf-cache|age|vary|x-varnish|x-served-by|cdn|via)"
```

Cache-buster discipline while testing:

```
https://target.tld/page?cb=<random>      # never test on the shared key
```

Unkeyed-header candidates to try one at a time:

```http
X-Forwarded-Host: evil.tld
X-Forwarded-Scheme: nothttps
X-Forwarded-Proto: http
X-Host: evil.tld
X-Original-URL: /admin
X-Rewrite-URL: /admin
X-Forwarded-For: 127.0.0.1
True-Client-IP: 127.0.0.1
CF-Connecting-IP: 127.0.0.1
User-Agent: <script>alert(1)</script>
Referer: https://evil.tld
```

Cache-deception URL shapes:

```
/account/profile.css
/account/profile/.css
/account/profile%00.css
/account/profile;.css
/account/profile?x=.css
/account/profile/nonexistent.css
/account/profile%2f.css
```

## Tools

- **Burp Suite Professional** — request interception and cache-behaviour comparison; the proxy history
  is where the key-vs-response analysis happens.
- **Param Miner** (Burp extension) — automates discovery of unkeyed headers and parameters. This is the
  single most valuable tool for poisoning.
- **Web Cache Vulnerability Scanner** — automated detection of poisoning and deception.
- **`curl -I`** — precise header control for manual key probing; no browser needed.
- **Varnishlog** — cache debugging when you can see the cache's own logs.
- **CDN diagnostics** — Cloudflare Analytics, Akamai `Pragma` headers, and cache-status headers for
  identifying the specific layer.

## Testing Checklist

- [ ] Identify every caching layer (CDN, reverse proxy, application cache) in front of the target.
- [ ] Read the cache-status, `Age`, `Vary` and `Cache-Control` headers.
- [ ] Confirm caching with a cache-buster requested twice.
- [ ] Determine the cache key by varying one input at a time.
- [ ] Enumerate unkeyed headers (forwarded-host family first) and parameters.
- [ ] For each unkeyed input, test whether it changes the response and whether the change is stored.
- [ ] Confirm poisoning with a clean request to the same key.
- [ ] Prioritise unkeyed inputs reflected into URLs, script/link origins, or redirects.
- [ ] Test cache deception with extension and path-shaping tricks on authenticated pages.
- [ ] Verify deception by requesting the shaped URL from a different session.
- [ ] Check whether authenticated responses can be cached at all.
- [ ] Rate poisoning (all users of the key) and deception (one victim's data) separately.

## Notes & Edge Cases

- **Use a cache-buster on every test.** Without one you are writing into the shared entry and can
  disrupt real users — which is both an ethics problem and a way to get the finding invalidated.
- **The application being correct is irrelevant.** Authorization is per user; the cache serves per key.
  Do not conclude "the app checks permissions" and move on.
- **"Only static files are cached" is usually wrong.** Verify what the cache actually stores, because
  deception works precisely by making a dynamic private page look static.
- **A header that does not affect the key can still affect the response — that is the lever.** The
  question is never "is this header keyed?" but "does the response change, and does the change persist
  for the next requester?"
- **`Vary` on the wrong header is its own bug.** `Vary: Accept-Encoding` while the response also depends
  on `X-Forwarded-Host` leaves the latter unkeyed.
- **Cache poisoning chains well.** A poisoned response with injected script is stored XSS at scale; a
  poisoned response with an attacker `Location` is a redirect for everyone; a poisoned CORS header is a
  cross-origin read for everyone.
- **Timing matters.** A short TTL means your poisoned entry expires quickly for real users but may still
  be reproducible for the report. Note the TTL.
- **Deception depends on a cache-origin disagreement about URL semantics.** If the cache and the origin
  normalise the same way, the trick fails — check the normalisation behaviour before concluding.
- **Some programs treat cache poisoning on non-sensitive paths as informational.** Escalate to a page
  that carries scripts, credentials, or authentication before reporting.
- **Distinguish your cache-buster from the finding.** A poisoned response only reachable with your own
  unique parameter is not poisoning; the entry must be served to a request without it.
