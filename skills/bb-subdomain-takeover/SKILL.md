---
name: bb-subdomain-takeover
description: "Dangling DNS: unclaimed cloud/PaaS endpoints, verified takeover proof."
---

# Subdomain Takeover — Bug Bounty Skill

## Overview

A subdomain takeover occurs when a DNS record in the target's zone points at a resource that no
longer exists but is still *claimable* by anyone. The classic case is a dangling CNAME: `shop.example.com`
is set to resolve to `example-shop.s3.amazonaws.com` (or a Heroku app, a Netlify site, a GitHub Pages
repo, an Azure endpoint), the resource behind it is deleted, and the CNAME is left in place. Anyone who
registers that name at the provider now serves content on `shop.example.com`.

The mechanism in one line: **DNS says the name is yours; the provider says the name is free.** The
target's own infrastructure has already handed over control, and no exploitation of the target's
application is required.

**This class is duplicate-heavy.** Basic subdomain takeover is one of the most-scanned issues in bug
bounty — a mature program has almost certainly had every dangling CNAME reported already, and many
programs accept the finding only with demonstrated impact. That shapes the strategy: find the ones
scanners miss, and always carry the escalation.

The escalation is where the severity lives:

- **Cookie scope.** If any cookie is scoped to the parent domain (`.example.com`), content served from
  a taken-over subdomain can read it — session hijack.
- **OAuth / SSO redirect abuse.** If the taken-over hostname is an allow-listed `redirect_uri`, the
  authorization code or token can be delivered to the attacker.
- **CORS trust.** If the parent app's CORS policy trusts `*.example.com` (or reflects any subdomain),
  a taken-over subdomain becomes a credentialed cross-origin read primitive.
- **Phishing and trust.** The content is served from the organisation's own domain and a valid TLS
  certificate, which defeats the visual cues users rely on.
- **CSP and script-sourcing.** A host allowed in a `script-src` or `connect-src` directive can execute
  in the context of pages that trust it.

## Techniques & Methodology

### 1. Enumerate, then resolve, then look for the unclaimed response

```bash
subfinder -d example.com -silent | httpx -l sub.txt -title
```

The single most useful flag here is `-title`: an unclaimed provider resource returns a distinctive
page title ("NoSuchBucket", "There isn't a GitHub Pages site here", "Heroku | No such app",
"404 Not Found — Netlify", and so on). A title is faster to triage than a status code and survives
redirects.

Work the substatus rather than the code:

- A `404` with a provider-branded body is a candidate.
- A `403` from an S3 endpoint usually means the bucket exists but denies listing — **not** claimable.
- `NXDOMAIN` on a CNAME target is the strongest signal of all.

### 2. Confirm the resource is genuinely claimable — manually

Scanners flag far more candidates than are real, and a false claim of takeover is worse than a missed
one. Confirm by hand:

1. Resolve the CNAME chain and identify the exact provider.
2. Read the provider's own error page for the resource name it is looking for.
3. Attempt to create a resource **with that exact name** in your own account on that provider.
4. If it is created and serves content on the target's hostname, the takeover is proven.

A verified finding in this space was described as a **basic subdomain takeover** at
`Server Security Misconfiguration > Misconfigured DNS > Basic Subdomain Takeover`. Knowing the VRT
category is useful: it tells you the program has a slot for it, which means the argument is about
whether this instance is new, not whether the class is in scope.

Note the honest caveat a researcher attached to their own finding: *"It seems that the use of tokens
and access checks will prevent this issue from causing a large amount of harm."* If the only thing on
the hostname is a non-sensitive static page, say so — the severity should follow the impact, and
overstating it invites a downgrade.

### 3. Hunt the providers scanners under-cover

The reliable providers — S3, GitHub Pages, Heroku, Netlify, Azure — are covered by every tool. The
less-covered surfaces are where a non-duplicate lives:

- **Regional and lesser-used cloud endpoints** (non-`us-east-1` S3 variants, custom-region buckets).
- **SaaS marketing and helpdesk platforms** with vanity domains (support portals, status pages,
  landing-page builders, webinar platforms) that are easy to forget in the DNS zone.
- **Old business names.** A verified finding: *"Subdomain takeover or old business username
  claimable"* — a subdomain whose unique URL was claimable because it referenced a **previously
  deleted or since-renamed business identity**. The organisation's own rebrand orphaned the name.
  Search the archive for old brand names against the DNS zone.
- **Federated-identity and integration endpoints** created for a project that ended.

### 4. Look for the claimable-namespace variant, not just DNS

The same class of bug exists at the *application* layer wherever a name is unique per account and the
uniqueness check can be defeated. A verified finding: during registration, entering `" admin"` (a
leading space) instead of `"admin"` caused the system to perceive the name as **unclaimed**, giving
access to a namespace that was supposed to be taken.

This is the same root cause as a dangling CNAME — a uniqueness or ownership check that does not
normalise its input — and the same escalation applies if the name feeds a URL, a cookie scope or an
OAuth redirect. Test registration and rename fields with:

```
"admin"          # leading space
"admin"          # trailing space
"ADMIN"          # case variation
"admin."         # trailing dot
"admin%00"       # null byte
"аdmin"          # homoglyph
```

Where the claimed name becomes a subdomain or a URL path, the takeover has the same consequences as a
DNS one.

### 5. Carry the escalation before reporting

Establish which of these is true, and lead the report with it:

- Is any cookie scoped to the parent domain, so a taken-over subdomain can read it?
- Is the hostname an allow-listed OAuth `redirect_uri`, or in the `state`/callback chain?
- Does the parent application's CORS policy trust the wildcard or the specific subdomain?
- Does a CSP directive on the main app allow the subdomain?
- Does the organisation's email or password-reset flow trust the domain (SPF/DKIM, "reset link"
  destination)?

## Payload / Script Library

Enumeration and triage:

```bash
subfinder -d example.com -silent | httpx -l sub.txt -title
```

```bash
# resolve and inspect the CNAME chain
dig +short CNAME shop.example.com
dig +short shop.example.com
```

Provider fingerprints to match against the response body:

```
NoSuchBucket
The specified bucket does not exist
There isn't a GitHub Pages site here
404 Not Found          (Netlify)
Heroku | No such app
This page is reserved
Repository not found
```

Claimable-namespace probes against registration and rename fields:

```
"admin"
"admin"
"ADMIN"
"admin."
"admin%00"
"аdmin"        # Cyrillic homoglyph
```

Scoping checks to run once a takeover is proven (these decide the severity):

```
# cookie scope
Set-Cookie: session=...; Domain=.example.com

# OAuth allow-list
redirect_uri=https://taken-over.example.com/callback

# CORS trust
Access-Control-Allow-Origin: https://taken-over.example.com
Access-Control-Allow-Credentials: true

# CSP trust on the main app
Content-Security-Policy: script-src 'self' https://taken-over.example.com
```

## Tools

- **subfinder / amass / assetfinder** — subdomain enumeration before anything else.
- **httpx** — resolution plus `-title`, `-status-code`, `-tech-detect`; the title is the fastest
  takeover signal.
- **subzy / subjack / nuclei takeover templates** — automated candidate detection. Treat every hit as
  a lead to confirm manually, never as a finding.
- **`dig`** — read the CNAME chain by hand and identify the provider endpoint; essential before
  attempting a claim.
- **The Wayback Machine / CDX** — recover old brand names and previously-used hostnames that the
  organisation has since orphaned.
- **A provider account of your own** (S3, GitHub, Netlify, Heroku, Azure) — you need somewhere to
  attempt the claim in order to prove it.
- **Can-I-Take-Over-XYZ-style reference lists** — to map a provider error string to the claim
  procedure, though the lists lag behind new providers.

## Testing Checklist

- [ ] Enumerate subdomains across the whole scope.
- [ ] Resolve every host and pull titles and status codes.
- [ ] Read the CNAME chain for any host whose title or body looks like a provider error.
- [ ] Identify the exact provider and attempt to claim the resource manually.
- [ ] Confirm the content actually serves on the target's hostname.
- [ ] Check for less-common providers and vanity SaaS domains, not just S3/GitHub/Heroku.
- [ ] Search the archive for old brand names that may have orphaned a hostname.
- [ ] Test registration/rename uniqueness checks for the claimable-namespace variant.
- [ ] Check cookie scope on the parent domain.
- [ ] Check whether the hostname is OAuth-allow-listed.
- [ ] Check the parent app's CORS policy for wildcard or subdomain trust.
- [ ] Check CSP directives on the main app for the subdomain.
- [ ] Check email/SPF/DKIM trust of the domain.
- [ ] Verify against your own two accounts that the claimed page is genuinely yours.

## Notes & Edge Cases

- **This class is duplicate-heavy.** Basic subdomain takeover is scanned continuously. Expect that the
  obvious dangling CNAME is already reported, and that a program may accept the finding only with
  demonstrated impact. Budget your time for the escalation, not the claim.
- **A `403` is usually not a takeover.** An S3 bucket that exists but denies access is not claimable.
  A `404` with a provider-branded body, or `NXDOMAIN` on the CNAME target, is the real signal.
- **Do not report a takeover you have not claimed.** A dangling CNAME with a provider error page is a
  *candidate*; claiming the resource and serving content on the target's hostname is the proof. False
  claims of takeover damage your credibility on the program.
- **A taken-over subdomain with nothing sensitive behind it is a low finding.** If no cookie is scoped
  to the parent, no OAuth flow trusts the host, and the CORS policy is strict, the impact is phishing
  — real, but low. State the escalation you actually proved.
- **Check whether an old business identity is the orphan.** A hostname that referenced a renamed or
  discontinued brand will not appear in any provider fingerprint list, because it is a *deleted
  account* rather than a *missing service*. Searching the archive for former brand names is how these
  are found.
- **The namespace variant is easy to miss and rarely scanned.** No tool looks for "the uniqueness
  check can be defeated with a leading space". If the claimed name becomes a URL, a subdomain or a
  cookie scope, escalate it on the same terms as a DNS takeover.
- **Watch for the evidence-quality bar.** Programs routinely require you to show the claimed resource
  serving content at the target hostname, and some require you to remove it immediately afterwards. Do
  not leave a claimed resource serving attacker content on a live domain longer than the minimum.
- **Some programs exclude subdomain takeover outright**, or restrict it to certain severities. Check
  the policy before investing, and if it is in scope, find the escalations that lift it above the
  excluded baseline.
- **A takeover on a domain that appears in the organisation's own emails or password-reset links is
  materially worse** than one on a marketing host — the impact is account takeover, and that is the
  chain to demonstrate.
- **New providers appear constantly.** Provider error strings and the claim procedure change; verify
  against the provider's current documentation rather than a stale tool signature.
