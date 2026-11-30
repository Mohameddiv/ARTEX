---
name: bb-information-disclosure
description: "Leaked data: verbose errors, source maps, exposed config, git/.env."
---

# Information Disclosure — Bug Bounty Skill

## Overview

Information disclosure is data the application gives away that it should not — through error messages,
verbose responses, leaked source, exposed configuration, or an endpoint that returns more than it should.
On its own it is often rated low; its value is as a **primitive** that enables another class: credentials
for authentication bypass, a schema for injection, an internal hostname for SSRF, a token for takeover.

**Three broad sources:**

1. **Errors and verbose responses** — stack traces, SQL errors, framework versions, internal paths.
2. **Leaked files and repositories** — `.git`, `.env`, backups, logs, source maps, CI artifacts.
3. **Excessive data in responses** — endpoints, APIs and exports returning fields the client never needed.

**The severity always depends on what leaked.** A stack trace is low; a stack trace containing a database
password is critical. Establish the content before rating.

## Techniques & Methodology

### 1. Trigger errors deliberately

Errors are the cheapest disclosure to find. Fuzz paths and malformed input and read what comes back:

```bash
for path in "/nonexistent" "/%00" "/.." "/error" "/debug"; do
  curl -sk "https://target.tld$path" | grep -iE "stack|trace|exception|error|warning|debug|line [0-9]+" | head -5
done
```

```bash
# malformed input across parameter types
curl -sk "https://target.tld/api/users?id='"
curl -sk -X POST "https://target.tld/api/login" -d '{"username":null}'
curl -sk "https://target.tld/search?q=%00"
```

Read the **kind** of error, because each discloses a different thing:

| Error type | What it discloses |
|---|---|
| Stack trace | file paths, line numbers, framework version, internal module names |
| SQL error | table and column names, database type and version |
| Deserialization error | class names, the serialization format |
| Template error | template paths, the template engine |
| Debug page | environment variables, configuration, sometimes credentials |

A debug page left enabled in production (`DEBUG = True`, a framework's debug toolbar, `phpinfo()`) is often
the single highest-yield disclosure on a target.

### 2. Hunt for leaked files and repositories

The classic list, worth probing on every target where the paths are in scope:

```
/.git/HEAD          /.git/config       /.svn/entries
/.env               /.env.production   /.env.local
/config.js          /config.json       /settings.py
/backup.zip         /backup.sql        /db.sql
/.DS_Store          /robots.txt        /sitemap.xml
/phpinfo.php        /info.php          /server-status
/.well-known/security.txt
```

A `.git` directory is the most valuable: a full source-code recovery, including commit history that may
carry deleted secrets.

```bash
curl -sk "https://target.tld/.git/HEAD"
# if it returns a ref, recover the repo
```

**Source maps** are the front-end equivalent and are frequently shipped to production:

```bash
curl -sk "https://target.tld" | grep -Eo 'sourceMappingURL=[^"]+'
```

### 3. Read the API responses you already have

The highest-yield and least-effort step: **read the full response** of every API call you make, not just
the field the UI renders. Modern front-ends fetch full objects and display a subset, so the extra fields
are sitting in your proxy history.

Look for:

- Other users' identifiers (names, emails, internal IDs) — feeds IDOR.
- Tokens, API keys, session data.
- Internal hostnames, IP addresses, bucket names — feeds SSRF and cloud attacks.
- Entitlement or role flags — feeds privilege escalation.
- The server's own validation rules, query templates, or an AI system prompt — a schema disclosure.

A verified pattern from the API file: a Base64-encoded tracking value in a response decoded to **internal
SQL query templates and database table and column names** — information disclosure that prepares a
targeted injection.

### 4. Mine logs, metrics and error endpoints

- **Error-log endpoints** — some frameworks expose a log viewer; logs contain paths, tokens and user data.
- **Metrics endpoints** (`/metrics`, Prometheus, actuator) — internal service names, versions, traffic
  detail. See [spring_boot_actuator.md](spring_boot_actuator.md).
- **Health and status endpoints** — build versions, dependency lists, feature flags.
- **Debug headers** — `X-Debug-Token`, `X-Powered-By`, `Server`, `Via` and framework-specific headers.

### 5. Chain the disclosure to impact

This is where the finding becomes reportable:

| Leaked | Chains to |
|---|---|
| Credentials / API keys | authentication bypass, cloud access — see [access_control.md](access_control.md) |
| Database schema | targeted SQL/NoSQL injection — see [sqli.md](sqli.md) |
| Internal hostnames / IPs | SSRF, internal service access — see [ssrf.md](ssrf.md) |
| Session tokens / JWTs | account takeover — see [account_takeover.md](account_takeover.md) |
| Source code | secrets in history, logic flaws, hardcoded keys |
| AI system prompt / schema | query manipulation, further injection |

Report the chain, not "an error message was displayed".

### 6. Confirm and record safely

Retain **the minimum sanitised sample** that demonstrates the exposure — a screenshot with real PII
redacted, or a few characters of a key. Do not download a whole database or a full source tree to prove a
point; that is a scope risk and invites a dispute about handling.

## Payload / Script Library

Error triggering:

```bash
for path in "/nonexistent" "/%00" "/.." "/error" "/debug"; do
  curl -sk "https://target.tld$path" | grep -iE "stack|trace|exception|error|debug|line [0-9]+" | head -5
done
```

```bash
curl -sk "https://target.tld/api/users?id='"
curl -sk -X POST "https://target.tld/api/login" -d '{"username":null}'
curl -sk "https://target.tld/search?q=%00"
```

File and repository probes:

```
/.git/HEAD          /.git/config       /.svn/entries
/.env               /.env.production   /.env.local
/config.js          /config.json       /settings.py
/backup.zip         /backup.sql        /db.sql
/.DS_Store          /phpinfo.php       /info.php
/server-status      /metrics           /actuator/env
```

Source-map recovery:

```bash
curl -sk "https://target.tld" | grep -Eo 'sourceMappingURL=[^"]+'
curl -sk "https://target.tld" | grep -Eo 'src="[^"]*\.js"' | cut -d'"' -f2
```

Sensitive-field grep over a downloaded bundle or response set:

```
grep -rEn 'api[_-]?key|secret|token|password|passwd|Bearer |AKIA|AIza|BEGIN [A-Z ]*PRIVATE KEY'
```

## Tools

- **Burp Suite** — the proxy history is where excessive data exposure is found; read full responses.
- **`grep` with a secrets pattern** — the single most productive tool for bundles, responses and logs.
- **Git-dumper / GitTools** — reconstruct a repository from an exposed `.git` directory.
- **TruffleHog / gitleaks** — secret scanning over recovered source, bundles or a repo.
- **Source-map tooling** (`unwebpack-sourcemap`, `sourcemapper`) — recover original source from maps.
- **`curl`** — for every path probe.
- **nuclei exposures templates** — fast candidate generation for known exposed paths.
- **A redaction workflow** — you will need to sanitise evidence before it goes in a report.

## Testing Checklist

- [ ] Fuzz paths and malformed input to trigger errors; classify each error's disclosure.
- [ ] Check for a debug mode or debug toolbar left enabled in production.
- [ ] Probe for `.git`, `.svn`, `.env`, backups, and config files.
- [ ] Check for source maps and recover front-end source.
- [ ] Read the **full response** of every API call, not the rendered fields.
- [ ] Grep bundles and responses for secret patterns.
- [ ] Check `/metrics`, health, status and actuator endpoints.
- [ ] Inspect debug and framework headers.
- [ ] Determine what the disclosure chains to (credentials, schema, hosts, tokens).
- [ ] Sanitise the evidence before reporting, and retain the minimum sample.

## Notes & Edge Cases

- **Severity is what leaked, not that something leaked.** An error message is low; a stack trace with a
  database password is critical. Judge the content.
- **Read the whole response.** The most common finding here is a field already in your proxy history that
  you never looked at.
- **Leaked source is a means, not an end.** The finding is the secret or logic flaw inside it, so report
  that rather than "the repo was exposed".
- **A schema leak prepares an injection.** Internal query templates and column names are disclosure that
  makes a targeted injection possible — say so, because it changes the priority.
- **Some programs cap information-disclosure severity.** Escalate to the credential, token or write
  operation it enables before reporting, or expect a low rating.
- **Do not over-collect.** Downloading a production database or full source tree to demonstrate exposure is
  a handling risk and often a scope violation. Take the minimum sample.
- **A `.git` directory is the highest-value single find**, because commit history frequently contains
  secrets that were deleted from the working tree but remain in history.
- **Distinguish intended public data from a leak.** A public API returning public data is not a finding;
  the same endpoint returning private fields is.
- **Debug headers and version banners are low alone** but feed a CVE decision — grep the framework and
  version, then check for a matching vulnerable component.
