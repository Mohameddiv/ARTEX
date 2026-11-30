---
name: bb-wordpress
description: "WordPress: plugin enumeration, vulnerable-plugin PoCs, xmlrpc and REST abuse."
---

# WordPress — Bug Bounty Skill

## Overview

WordPress powers a large fraction of the web, and its attack surface is unusually well documented: core,
the REST API, XML-RPC, plugins and themes, each with a known exploitation pattern and a public CVE history.
That documentation is the opportunity — and also the trap, because everyone scans for it.

**The operating discipline, stated by the source material:** *"WordPress presence, a public route, or a
version match is not a finding by itself."* A generic `200` is insufficient (catch-all routing produces
them), version matches must precede CVE claims, and each candidate needs **at least two independent
signals** — an asset path, a REST namespace, a readme/changelog, an HTML marker, or a versioned file.
Reporting a version match as a vulnerability is the most common way this class goes wrong.

**The highest-yield paths**, in order:

1. **Plugin vulnerabilities** — one of the most reliable routes to RCE; CVEs in Elementor, Slider
   Revolution, ElementsKit, Gravity Forms, Jetpack, WooCommerce and LiteSpeed Cache are documented.
2. **Plugin REST routes missing permission callbacks** — developers register `/wp-json/{namespace}/`
   routes and forget the permission callback, leaving **state-changing** endpoints open to unauthenticated
   users.
3. **XML-RPC** — open on roughly half the WordPress targets found by mass recon; `pingback.ping` is SSRF,
   `system.multicall` amplifies brute force, and `wp.uploadFile` can reach RCE with open registration.
4. **Adjacent infrastructure** — staging hosts, subdirectory installations, exposed backups and logs.

## Techniques & Methodology

### 1. Confirm WordPress, then classify — with two signals

Probe the conventional paths and **read content, not just status codes**:

```bash
for path in / /wp-json/ /wp-login.php /xmlrpc.php /readme.html /author-sitemap.xml; do
  curl -sS --max-time 10 -o /dev/null \
    -w '%{http_code} %{content_type} %{size_download} %{url_effective}\n' "$TARGET$path"
  sleep 1
done
```

**Always compare a suspicious path with a random nonexistent one** to detect catch-all routing — if
`/nonexistent-<random>` returns the same shape as `/wp-login.php`, the signal is worthless.

```
grep -Eio 'wp-content|wp-includes|wp-json|wordpress'
```

### 2. Enumerate the REST API

```bash
curl -sS --max-time 10 "$TARGET/wp-json/"
curl -sS "$TARGET/wp-json/wp/v2/types"
curl -sS "$TARGET/wp-json/wp/v2/users?per_page=2"      # user enumeration
```

**Then hunt plugin namespaces** — filter out the core ones and probe the rest:

```bash
for ns in $(curl -s "$TARGET/wp-json/" | jq -r '.namespaces[]' 2>/dev/null); do
  case "$ns" in wp/v2|wp-site-health/*|oembed/*) continue;; esac
  code=$(curl -sk -o /dev/null -w "%{http_code}" --max-time 5 "https://$TARGET/wp-json/$ns")
  [ "$code" != "404" ] && echo "FOUND: /wp-json/$ns (HTTP $code)"
done
```

A third-party namespace is a candidate for the missing-permission-callback bug. Check the **write**
methods (`POST`/`PUT`/`PATCH`/`DELETE`) in particular — read routes being open is often intended; a write
route without a permission callback is the finding.

### 3. Enumerate plugins and versions from multiple sources

Do not rely on `readme.txt` alone — plugins hide version information in several places, and a patched
plugin may still show a stale readme:

```bash
# source 1: readme.txt
curl -sk "$TARGET/wp-content/plugins/$p/readme.txt" | grep -i "stable tag\|version" | head -1
```

Other sources: the plugin's main PHP file header, the changelog, versioned asset paths
(`/wp-content/plugins/<slug>/assets/js/app.1.2.3.js`), and the REST namespace's own response.

**Then cross-reference properly:**

```bash
wpscan --url "https://$TARGET" --api-token "$WPSCAN_TOKEN" --enumerate vp
```

Cross-check the WPScan database against the vendor changelog, Patchstack and the NVD — **WPScan has false
negatives** and may not carry the latest CVE. A version match without a confirmed vulnerable range and the
required prerequisite is not yet a finding.

Note the conditions that concentrate vulnerable plugins: auto-update disabled, abandoned plugins, nulled
or pirated premium plugins (which sometimes carry deliberate backdoors), sites with 50+ plugins, and
agency-built sites abandoned after handoff.

### 4. Test XML-RPC

Do **not** follow redirects during protocol classification, and require a valid `methodResponse` — a status
code alone does not prove XML-RPC is enabled:

```bash
curl -sS -X POST "$TARGET/xmlrpc.php" \
  -d '<?xml version="1.0"?><methodCall><methodName>system.listMethods</methodName><params></params></methodCall>' \
  -o methods.xml
grep -Eo '<string>[^<]+</string>' methods.xml
```

Methods to look for and what each enables:

| Method | Impact |
|---|---|
| `system.multicall` | **~1000× amplification** for credential brute force in one request |
| `pingback.ping` | **SSRF** — makes the server fetch a URL you name |
| `wp.uploadFile` | file upload reaching **RCE** where open registration is present |
| `wp.getUsers` | user enumeration |
| `wp.getOptions` | configuration disclosure |

Credential testing, multicall amplification and uploads each need their own authorisation and safety
limits — confirm the method and prerequisites first.

### 5. Hunt the adjacent infrastructure

- **Staging hosts and subdirectory installations** — certificate transparency, web archives and asset
  paths reveal them. A weaker staging control only matters if the environment is in scope **and** you
  demonstrate the impact.
- **Exposed backups and source** — probe the paths justified by the observed stack, and validate content
  rather than status. Retain the minimum sanitised sample that demonstrates exposure.
- **CORS** — header reflection is only a lead. Credentialed CORS impact requires all of: an untrusted origin
  accepted by the response; `Access-Control-Allow-Credentials: true` where cookies are needed; an approved
  authenticated browser session; browser JavaScript able to read non-public data; and an anonymous
  negative control. See [cors_misconfig.md](cors_misconfig.md).

### 6. Resist the RCE-chain assumption

*"Registration, XML-RPC, an upload route, and an executable PHP configuration do not automatically form an
RCE chain."* Confirm the **role capability**, the **upload validation**, the **storage path**, and the
**execution behaviour** independently at each step — see [file_upload.md](file_upload.md) for the
validator-versus-serve analysis.

## Payload / Script Library

Discovery sweep:

```bash
for path in / /wp-json/ /wp-login.php /xmlrpc.php /readme.html /author-sitemap.xml; do
  curl -sS --max-time 10 -o /dev/null \
    -w '%{http_code} %{content_type} %{size_download} %{url_effective}\n' "$TARGET$path"
  sleep 1
done
```

REST enumeration, including plugin namespaces:

```bash
curl -sS "$TARGET/wp-json/"
curl -sS "$TARGET/wp-json/wp/v2/types"
curl -sS "$TARGET/wp-json/wp/v2/posts?per_page=2"
curl -sS "$TARGET/wp-json/wp/v2/pages?per_page=2"
curl -sS "$TARGET/wp-json/wp/v2/users?per_page=2"      # user enumeration
```

Plugin version from readme, and the CVE cross-reference:

```bash
curl -sk "$TARGET/wp-content/plugins/$p/readme.txt" | grep -i "stable tag\|version" | head -1
wpscan --url "https://$TARGET" --api-token "$WPSCAN_TOKEN" --enumerate vp
```

XML-RPC method enumeration:

```bash
curl -sS -X POST "$TARGET/xmlrpc.php" \
  -d '<?xml version="1.0"?><methodCall><methodName>system.listMethods</methodName><params></params></methodCall>'
```

## Tools

- **WPScan** — the reference scanner; `--enumerate vp` for vulnerable plugins. Treat its database as one
  source, not the source, and cross-reference against the vendor changelog and Patchstack.
- **`curl`** — for every targeted probe; the classification discipline depends on reading real content.
- **`jq`** — the REST API is JSON; `jq -r '.namespaces[]'` drives the plugin-namespace sweep.
- **`nuclei` with WordPress templates** — fast candidate generation across a host list.
- **Certificate transparency and web archives** — to find staging hosts and subdirectory installs.
- **A plugin vulnerability database** (WPScan, Patchstack, NVD) — required to turn a version into a CVE.
- **XML-RPC tooling** — for `multicall` and `pingback` work, since the envelopes are verbose.

## Testing Checklist

- [ ] Confirm WordPress presence with at least two independent signals.
- [ ] Compare each suspicious path against a random nonexistent path (catch-all detection).
- [ ] Enumerate the REST API root and core namespaces.
- [ ] Sweep third-party REST namespaces; check write methods for missing permission callbacks.
- [ ] Enumerate plugins from multiple sources (readme, PHP header, asset paths, changelog).
- [ ] Cross-reference versions against WPScan **and** the vendor changelog / Patchstack / NVD.
- [ ] Test XML-RPC with `system.listMethods`, requiring a valid `methodResponse`.
- [ ] Check for `system.multicall`, `pingback.ping`, `wp.uploadFile`, `wp.getUsers`, `wp.getOptions`.
- [ ] Check user enumeration via `/wp-json/wp/v2/users`.
- [ ] Look for staging hosts, subdirectory installs, backups and logs.
- [ ] Assess CORS with all five credentialed-impact conditions, not just header reflection.
- [ ] Before claiming an RCE chain, confirm capability, validation, storage path and execution separately.

## Notes & Edge Cases

- **Presence is not a finding.** A `200` on `/wp-json/`, a WordPress generator meta tag, or a version match
  proves nothing on its own. Require two signals and a confirmed vulnerable range.
- **Catch-all routing makes path probes lie.** Always compare against a random nonexistent path before
  believing a `200` or even a `403`.
- **`readme.txt` can be stale in both directions** — a patched plugin may still show the old version (a
  false positive), and a plugin may hide its version elsewhere (a false negative). Cross-reference.
- **WPScan has false negatives.** Its database may lag the newest CVE. Confirm against the vendor and
  Patchstack before deciding a plugin is not vulnerable.
- **A plugin REST route being open is not automatically a bug.** Read routes are frequently public by
  design; the finding is a **state-changing** route with no permission callback.
- **XML-RPC open does not mean exploitable.** Each method needs its prerequisite: `pingback.ping` needs the
  method enabled and a reachable target; `wp.uploadFile` needs open registration and an executable path.
- **Do not follow redirects when classifying XML-RPC.** A redirect can mask whether the behaviour is real.
- **The RCE chain must be assembled, not assumed.** Registration + upload route + executable config is a
  hypothesis; confirm each link.
- **Staging environments are only findings when in scope** and when you demonstrate the impact. A weaker
  control on an out-of-scope host is not reportable.
- **Mass-scanning WordPress is noisy and duplicate-prone.** Prefer the targeted version-to-CVE path on a
  specific confirmed plugin over blanket scanning.
