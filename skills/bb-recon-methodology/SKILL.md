---
name: bb-recon-methodology
description: "Surface mapping: subdomain/DNS enumeration, content discovery, JS harvesting."
---

# Reconnaissance & Methodology — Bug Bounty Skill

## Overview

Reconnaissance is the process of turning a program's scope into an accurate map of what actually
exists, and then choosing where to dig. It is the step that most determines outcomes: a strong
hunter on a well-mapped surface finds more than an expert on a poorly mapped one.

The organising principle that shows up repeatedly in real engagements:

> **Simple Techniques + Good Wide Recon Methodology = Success.**

"Simple techniques" means the unglamorous set — a fuzzing run, a nuclei scan, active crawling, a
Google dork, a JS file read. "Wide recon" means applying them broadly across the whole scope before
going deep anywhere. The hunters who find the unusual bugs are frequently the first to *look* at a
given asset properly, not the ones with the cleverest payload. A well-known case: an application was
expected to have been hit by many hunters, but structured wide recon made the team effectively the
first to work it.

**The strategic choice that matters most.** Recon has two flavours and you must pick deliberately:

- **Wide recon** — enumerate the entire scope, walk every asset once by hand, and build a map. Best
  when the program is new to you, when the scope is broad, or when the target is mature and heavily
  hunted (the obvious bugs are gone; the un-walked assets are not).
- **Deep recon** — pick one feature-rich asset and understand its logic completely. Best when the
  scope is narrow, or when wide recon has identified a rich surface.

The per-product breadth pass from a real six-day engagement, which is worth copying verbatim: look at
the **auth model**, look at **how objects are addressed** (sequential ID? UUID? scoped under an
account path?), look for an **upload or file-sharing feature**, look for an **admin/privileged panel**,
and note anything that smells like a **server-side fetch** — a "preview", a "webhook", an "import from
URL". Those five moves find SSRF candidates by shape alone, before a single request is sent.

## Techniques & Methodology

### 1. Enumerate subdomains, then resolve them

Start broad and merge every source; no single tool sees the whole picture.

```bash
subfinder -d redacted.com -o subfinder.txt
amass enum -d --passive redacted.com -o amass.txt
echo redacted.com | assetfinder --subs-only | tee assetfinder.txt
cat subfinder.txt amass.txt assetfinder.txt | sort -u | anew subdomains.txt
cat subdomains.txt | alterx | anew subd.txt        # permute to find naming patterns
cat subd.txt | httpx -mc 200 | tee live.txt
```

Recursive and exhaustive variants, when the program allows it:

```bash
subfinder -d target.com --all --recursive | anew subs.txt
cat subs.txt | httpx | anew aliveSubs.txt
```

A useful one-liner that filters for live hosts and keeps only `200`s in a resolved list:

```bash
subfinder -d subtarget.com -silent \
  | httpx -follow-redirects -status-code -vhost -threads 300 -silent \
  | sort -u | grep "[200]" | cut -d [ -f1 > resolved.txt
```

**Permission-based subdomain fuzzing** — discover hosts whose names are predictable but not public:

```bash
ffuf -u https://sub-FUZZ.target.com/ -w /usr/share/seclists/Discovery/DNS/bug-bounty-trickest-subdomains.txt -mc 200
ffuf -u https://sub-FUZZ-prod.target.com/ -w /usr/share/seclists/Discovery/DNS/bug-bounty-trickest-subdomains.txt -mc 200
ffuf -u https://FUZZ.plugins.example.com -w SUBSwordlist.txt
```

### 2. Fingerprint what is alive

Resolve once, then collect status, content length, title, technology and vhost from the same pass:

```bash
httpx -l Finall_result -nc -sc -cl -title -random-agent -silent -tech-detect -follow-redirects >> httpx_new.txt
```

The `-vhost` flag is worth using deliberately: it reveals virtual hosts served on the same IP, which
is a whole attack surface that DNS enumeration never exposes.

### 3. Mine the archives for what used to exist

Endpoints that now return `403` may have been public previously. The Wayback Machine is the highest
yield single recon source for old paths, admin panels and backup files.

```bash
waybackurls https://REDACTED.COM
```

```bash
# the CDX API, for a whole domain or one subdomain
https://web.archive.org/cdx/search/cdx?url=*.target.me&fl=original&collapse=urlkey
https://web.archive.org/cdx/search/cdx?url=.target.tld/&output=text&fl=original
```

```bash
# harvest across every subdomain, then extract the domains that appear
cat subs.txt | waybackurls | anew waybackAllSubs.txt
cat waybackAllSubs.txt | unfurl domains --unique | anew waybackUniqueSubs.txt
```

**The technique that pays**: take a path that returns `403` today, look it up in the archive, and
read the old snapshot. Historic snapshots of restricted files, admin panels and backup paths are a
reliable source of both secrets and previously-open endpoints.

### 4. Content and parameter discovery

```bash
ffuf -u https://example.com/FUZZ -mc 200
ffuf -u https://site.com/FUZZ -w db/dicc.txt -fs 0 -c
ffuf -u https://app.redacted.com/FUZZ -w wordlist.txt -c -r
```

For a POST API endpoint, fuzz the *body* as well as the path — undocumented parameters are found in
bodies:

```bash
ffuf -w g0ld3n-api.txt -u https://vulnerable.com/api/endpoint \
  -X POST --data '{"param1":value1,"param2":value2,"FUZZ":6}' \
  -H 'Authorization: Bearer JWT'
```

```bash
ffuf -w /usr/share/SecLists/Discovery/Web-Content/directory-list-2.3-medium.txt \
  -c -t 100 -mc all -fs 0 -H 'Content-Type: application/json' \
  -u 'https://redacted/redacted/v1/message/FUZZ' -X POST -fc 404
```

**A 403 that becomes a 404 is a finding, not a dead end.** A verified case: entering a dummy path
changed the code from `403` to `404`, proving the `403` was applied only on the main domain and not
on other paths. Directory brute force then revealed `/dashboard`. Always distinguish "the whole host
is blocked" from "this path is blocked".

A broader file-extension sweep, useful for finding backups and configs:

```bash
python3 dirsearch.py -e apk,bak,conf,config,csv,doc,docx,git,ipa,jar,js,json,old,pdf,ppt,pptx,rar,sql,svn,tar,tar.gz,xls,xlsx,xml,zip -u target_url_here
```

### 5. Harvest and read JavaScript

JS files are the richest single source of endpoints, parameters, internal hostnames, and secrets.
Collect them, then read them.

```bash
# from the archive
waybackurls target.com | grep -E '\.js$' | anew js_files.txt
# plus live crawling and source maps
```

What to look for in a bundle:

- **API paths and internal hostnames** — a verified case found `mtn-manage-tic.external.domain` (a
  domain used to manage tickets) inside a `.js` file. Internal hostnames leaked in client bundles are
  both a finding and a new attack surface.
- **Tokens, keys and credentials** — leaked in a bundle or a `.map`.
- **A single minified bundle exposing the whole architecture.** A verified observation: a React 18 /
  React Router v7 SPA served its entire application architecture in one minified bundle, which makes
  route discovery a matter of reading rather than fuzzing.
- **Client-side sinks** — `location.assign`, `location.replace`, `location.href`, `innerHTML`,
  `document.write`, `eval` — for DOM XSS and open-redirect hunting.
- **Endpoint lists and feature flags** for hidden functionality.

At scale (450+ files is normal), dechunk and unminify with tooling rather than reading raw, and
extract URLs and secrets automatically before manual triage.

### 6. Google dorks and search-engine recon

```text
site:"*.target.com"
site:"*stg*.target.com"
site:"*-stg.target.*"
site:"*stg-*.target.com"
site:"*uat*.target.*"
site:"*.dev*.target.*"
site:"preprod.*.target.*"
site:"*.target.*" inurl:"staging"
site:"*.target.*" inurl:"uat"
site:feedback.*.*
```

Substitute `uat`, `stg`, `stage`, `dev`, `test`, `qa`, `demo`, `preprod` and combine with wildcards.
Staging and UAT hosts are where the protections are weakest, and they are frequently discoverable only
by search.

### 7. Shodan and infrastructure recon

Favicon-hash dorks find whole product fleets regardless of hostname:

```text
http.favicon.hash:"1485257654"        # SonarQube
product:sonarqube
http.title:"extplorer"                # eXtplorer file manager
ssl:redacted.com "200"
```

Scaling a dork past the free-tier UI limit, by moving to the CLI:

```bash
shodan download sonar-favicon http.favicon.hash:"1485257654" — limit 7000
mkdir usa && cd usa
shodan parse -f location.country_code:US — fields ip_str,port — separator : ../sonar-favicon.json.gz | httpx -o hosts_usa
```

This downloads every result, filters by country, converts to `ip:port`, and pipes through `httpx` to
see which are alive — the practical way to work a Shodan dork at scale.

**Misconfigured-instance hunting is a recon category of its own.** An open SonarQube instance is a
direct route to an organisation's internal source code; an exposed eXtplorer is a direct route to
file management. The recon here is finding instances by product fingerprint, then identifying whose
they are.

**Map the organisation's ASNs, not just its domains.** Large organisations own ASNs — large blocks of
IP addresses — and the question worth answering is which infrastructure they host themselves versus what
runs in a cloud they do not control. Self-hosted ranges concentrate the interesting assets:

```
1. Find the org's ASN(s) (a whois / BGP lookup on a known IP or domain).
2. Enumerate the announced prefixes for each ASN.
3. Sweep those ranges for live hosts and services.
4. Attribute what you find back to the organisation before testing.
```

The payoff is assets that carry no hostname in the target's DNS — a service on an owned netblock is
invisible to subdomain enumeration and visible only by IP-range recon.

**Cloud-configuration sweeping, where it is in scope.** A broad read-only sweep of an account's
services surfaces misconfigured storage, permissive policies and exposed services faster than
service-by-service work:

```bash
scout aws --regions us-east-1 us-west-2 eu-west-1
```

Treat a sweep as candidate generation: every hit needs manual confirmation and attribution before it is
a finding.

### 8. Fuzz identifiers, not just paths

When an identifier is not guessable, build the wordlist from the pattern rather than guessing:

```python
start_hex = 0x0000
end_hex = 0xffff
prefix = "2c91808298599e030198d7e4"
suffix = "4b51"
with open("wordlist.txt", "w") as f:
    for num in range(start_hex, end_hex + 1):
        hex_part = f"{num:04x}"  # 4-digit hex lowercase
        f.write(f"{prefix}{hex_part}{suffix}\n")
```

```bash
ffuf -w wordlist.txt -u http://test.com/reporting/api/rest/v1/report/describe/FUZZ -t 50 -H "cookie:" -o result.txt
```

Multi-wordlist fuzzing, to test a wordlist against many hosts in one run:

```bash
ffuf -w wordlist.txt:FUZZ -w subdomain.txt:URL -u URLFUZZ -ac -of csv -o result.txt
```

### 9. Walk the hosts you found, in order

Fuzzing finds paths; only walking finds logic. For each live host: load it, register, log in, and use
every feature. Watch for:

- The **auth model** and how roles are distinguished.
- How **objects are addressed** — numeric ID, UUID, slug, account-scoped path. (This one observation
  sets up every IDOR test you will run on that host.)
- **Upload and file-sharing** features.
- **Admin and privileged panels**, and whether a normal user can reach them.
- **Server-side fetch** features (preview, webhook, import-from-URL, avatar-by-URL).

### 10. Look for the environment boundary

A verified technique: a platform's extranet portal allowed standard users to register and log in, and
manual recon revealed an **intranet** environment by name. Visiting `intranet.pentest.target.com` from
a logged-in extranet session was worth testing because the two environments frequently share an auth
cookie or a session namespace. Enumerate the environment prefixes (`intranet`, `extranet`, `internal`,
`admin`, `partner`, `vendor`) against hosts you already have access to.

### 11. Chained recon

Recon should feed the other classes directly. Two habits from real engagements:

- **If a flaw exists in one place, test it in every equivalent place.** One IDOR usually implies a
  family of them across sibling endpoints.
- **When an ID is not guessable, look for it elsewhere first** — grab your own UUID and try it against
  other endpoints, or search the archives for other users' identifiers, before resorting to brute
  force.

A verified chain from recon alone: a leaked corporate-domain value obtained by changing the `Host`
header let the researcher retrieve a victim's `CorpID`, which then unlocked API keys and billing
information on the same endpoints — a purely recon-driven finding.

## Payload / Script Library

The full enumeration pipeline, assembled:

```bash
# 1. subdomains from multiple sources
subfinder -d redacted.com -o subfinder.txt
amass enum -d --passive redacted.com -o amass.txt
echo redacted.com | assetfinder --subs-only | tee assetfinder.txt
cat subfinder.txt amass.txt assetfinder.txt | sort -u | anew subdomains.txt

# 2. permutations
cat subdomains.txt | alterx | anew subd.txt

# 3. live hosts with fingerprint
cat subd.txt | httpx -mc 200 | tee live.txt

# 4. archive harvest across all subdomains
cat subs.txt | waybackurls | anew waybackAllSubs.txt
cat waybackAllSubs.txt | unfurl domains --unique | anew waybackUniqueSubs.txt
```

Concise two-step from a real workflow:

```bash
subfinder -d redacted.com -all > subdomains.txt
cat subdomains.txt | httpx > active.txt
```

```bash
subfinder -d target.com | httpx -silent -title -status-code -tech-detect > alive.txt
```

CDX archive queries:

```
https://web.archive.org/cdx/search/cdx?url=*.target.me&fl=original&collapse=urlkey
https://web.archive.org/cdx/search/cdx?url=.target.tld/&output=text&fl=original
```

Archived-endpoint recovery for a `403`:

```
1. A path returns 403 today.
2. Query the CDX API for that URL.
3. Open the historic snapshot and read the previously-public content.
```

Subdomain-pattern fuzzing:

```bash
ffuf -u https://sub-FUZZ.target.com/ -w /usr/share/seclists/Discovery/DNS/bug-bounty-trickest-subdomains.txt -mc 200
ffuf -u https://sub-FUZZ-prod.target.com/ -w /usr/share/seclists/Discovery/DNS/bug-bounty-trickest-subdomains.txt -mc 200
ffuf -u https://sub-random-prod.target.com/FUZZ/target-specific2.js -w /usr/share/seclists/Discovery/Web-Content/raft-large-directories.txt -mc 200 -t 3
```

Generating an identifier wordlist from a known pattern:

```python
start_hex = 0x0000
end_hex = 0xffff
prefix = "2c91808298599e030198d7e4"
suffix = "4b51"
with open("wordlist.txt", "w") as f:
    for num in range(start_hex, end_hex + 1):
        hex_part = f"{num:04x}"  # 4-digit hex lowercase
        f.write(f"{prefix}{hex_part}{suffix}\n")
```

Shodan dork workflow at scale:

```bash
shodan download sonar-favicon http.favicon.hash:"1485257654" — limit 7000
mkdir usa && cd usa
shodan parse -f location.country_code:US — fields ip_str,port — separator : ../sonar-favicon.json.gz | httpx -o hosts_usa
```

Habits worth keeping in the notes file for every target:

```
✅ Always remove unwanted fields and headers from any request performing any critical action.
✅ If you find a flaw at one place try to exploit it at other same places also.
✅ When trying for BAC or IDOR if you need some id which is not guessable or not incremental
   then try to get your own UUID and then check you can get others using the same req, or
   try to find them on some other fields also or in waybackurls.
```

## Tools

- **subfinder / amass / assetfinder** — three-way subdomain enumeration; merge all three.
- **alterx** — permutation engine to expand a subdomain list into likely names.
- **httpx** — the workhorse: status, title, content length, tech, vhost and redirects in one pass.
- **anew** — append-only de-duplication, to build lists incrementally across many commands.
- **ffuf** — fuzzing for directories, files, parameters, vhosts and POST bodies. `-mc 200` to filter,
  `-fs 0` to drop empty responses, `-ac` for auto-calibration.
- **dirsearch** — extension-driven directory and file discovery; good for backups and configs.
- **waybackurls / waymore / the CDX API** — archive harvesting. `waymore` also saves responses, which
  lets you read old content, not just old URLs.
- **unfurl** — extract and normalise URLs, domains, paths and keys from a URL set.
- **gau / getallurls** — pull URLs from archives and common crawl in bulk.
- **nuclei** — technology and CVE templates across a live-host list. Useful for candidates, but a hit
  must be manually validated (a verified case saw a CVE template fire on a subdomain while the public
  PoC did not actually work).
- **Shodan CLI** — product and favicon-hash dorks at scale, beyond the free-tier UI limit.
- **`grep`** — both for redirect parameters and for extracting JS/endpoint patterns from a corpus.
- **A local notes file per target** — the map, the parameter inventory, and the list of assets already
  walked, so you do not re-walk or miss an asset.

## Testing Checklist

- [ ] Enumerate subdomains from at least three sources and merge.
- [ ] Permute with `alterx` and fuzz naming patterns on the primary domains.
- [ ] Resolve and fingerprint every candidate (status, title, length, tech, vhost).
- [ ] Fuzz additional virtual hosts on shared IPs.
- [ ] Query the archive (CDX) for the whole scope, across every subdomain.
- [ ] Recover every `403` path from a historic snapshot.
- [ ] Harvest JS files and source maps; extract endpoints, hosts, secrets and sinks.
- [ ] Run Google dorks across the staging/uat/dev/test/preprod vocabulary.
- [ ] Run product and favicon-hash Shodan dorks; scale with the CLI.
- [ ] Content-discover each live host, then fuzz POST bodies and parameters.
- [ ] Fuzz non-guessable identifiers using a pattern-derived wordlist.
- [ ] Walk every live host by hand: auth model, object addressing, upload, admin panel, server-side
      fetch.
- [ ] Enumerate environment-prefixed hosts (`intranet`, `extranet`, `admin`, `partner`, `vendor`) and
      test them from an authenticated session.
- [ ] Extract the parameter inventory per host and record it.
- [ ] Note every asset already walked, so none is skipped or repeated.

## Notes & Edge Cases

- **A `403` on the root does not mean the host is closed.** Check whether a dummy path returns `404`
  instead — that means only specific paths are blocked, and the rest is open to fuzzing.
- **Do not skip the uninteresting-looking asset.** The verified pattern is that a target believed to
  be heavily hunted was, on inspection, not yet properly walked by anyone. Wide recon is what converts
  "someone else must have found this" into a finding.
- **Nuclei hits need manual confirmation.** Templates fire on version banners; the actual exploit
  frequently does not work. Validate before reporting, or the finding is wrong.
- **Favicon-hash dorks find products, not owners.** You will still have to work out which
  organisation each result belongs to — and confirm it is in scope — before touching it.
- **The archive is not the live site.** Archived endpoints may 404, redirect, or be handled by a
  different service now. Treat archived URLs as leads, not as facts.
- **Do not brute-force identifiers until you have looked elsewhere.** Your own UUID, an ID leaked in
  another response, or an ID in the archives is faster and quieter than a burst that may trip rate
  limits or the program's rules.
- **Respect the scope, including the wildcard.** Permutation and fuzzing generate hosts that may not
  exist as in-scope assets; confirm before testing, and never test a host you cannot attribute to the
  program.
- **Rate limits and WAFs punish aggressive recon.** Note the response when you push, and throttle —
  getting blocked during recon costs you the asset entirely.
- **Record what you did not test.** A recon file that lists the untouched assets is what makes the
  second session productive and prevents the silent gaps that hide the bug.
- **Recon is continuous, not a phase.** Applications change; re-run the archive and JS harvest
  periodically, and re-walk hosts after the program announces changes.
- **The map is the deliverable.** If someone handed your recon notes to another hunter, they should be
  able to find the same things — that is the standard to aim for.
