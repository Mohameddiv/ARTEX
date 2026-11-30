---
name: bb-framework-specific
description: "Framework behavior: debug consoles, auto-routes, mass-assignment CVEs."
---

# Framework-Specific Vulnerabilities — Bug Bounty Skill

## Overview

Frameworks implement authorization, validation and routing through their own abstractions — DRF permission
classes, FastAPI dependencies, NestJS guards, ASP.NET ViewState. Each abstraction is a place where a check
can be attached to some routes and not others, and the resulting gaps are predictable per framework.

**The recurring shape across every framework: the same protection applied at one layer but not another.**

- A controller-level guard that a method-level route does not inherit.
- A REST endpoint that requires auth while the WebSocket or RPC transport does not.
- A serializer that hides a field while the model still returns it.
- A route registered without the decorator its siblings have.

**Ports and predictors per framework**

| Framework | Primary tell | Highest-value gap |
|---|---|---|
| Django / DRF | `csrftoken`, `sessionid` cookies; `/admin/` | permission-class gaps; raw ORM queries; `\|safe` templates |
| FastAPI | OpenAPI schema at `/openapi.json` | `Depends()` on some routes not others; Pydantic coercion |
| Laravel | `laravel_session` cookie; `XSRF-TOKEN` | debug mode on → Ignition RCE (CVE-2021-3129) |
| Next.js | `_next/` asset paths; `Next-Action` header | Server Action auth gaps; SSRF in actions |
| NestJS | decorator metadata; multi-transport | guard-scope gaps; missing serializer interceptor |
| Node.js | prototype-accessible sinks | prototype pollution reaching an RCE sink |
| Spring Boot | `/actuator`; `Whitelabel Error Page` | exposed actuator heapdump |
| ASP.NET | `__VIEWSTATE`, `ASP.NET_SessionId` | ViewState deserialization; Telerik chains |

## Techniques & Methodology

### Django / Django REST Framework

**DRF permission-class gaps.** DRF applies permissions per view, and the gaps are structural:

```bash
# list vs retrieve vs me — each may have different permissions
curl -sk "https://target.tld/api/users/"        # list: may be restricted
curl -sk "https://target.tld/api/users/1/"      # retrieve: may leak an individual
curl -sk "https://target.tld/api/users/me/"     # me: may work without auth

# custom @action endpoints frequently miss permission checks
for action in export import bulk search stats report activate deactivate reset-password send-invite; do
  curl -sk -X POST "https://target.tld/api/users/$action/" -w "%{http_code} — $action\n" -o /dev/null
done
```

Test every verb on every route, and every custom `@action`, because a permission class attached to the
viewset does not always cover an action defined with `@action(detail=False)`.

**ORM raw-query injection.** `Model.objects.raw()`, `.extra()`, and `RawSQL()` take interpolated SQL. A
parameter reaching one of those is the Django equivalent of classic SQLi — see [sqli.md](sqli.md).

**Template injection via `|safe` / `mark_safe`.** A filter or function that marks user content safe
disables autoescaping; that is stored XSS at the template sink. Grep the codebase for `|safe` and
`mark_safe` on any value that reaches from a user.

**Django admin.** `/admin/` is a full application: test the default credentials, the staff-only checks on
each model's changelist and change views, and whether a low-privilege staff user reaches models they
should not.

**Also:** Channels WebSockets (a separate auth path from the REST layer) and Celery task queues (a broker
an attacker may reach).

### FastAPI

**Mine the OpenAPI schema first** — FastAPI publishes it by default, and it frequently lists endpoints the
public docs do not:

```bash
curl -sk "https://target.tld/openapi.json" | jq '.paths | keys'
curl -sk "https://target.tld/docs"          # Swagger UI
curl -sk "https://target.tld/redoc"
```

**Dependency-injection gaps.** `Depends(get_current_user)` is attached per route, so a route the developer
forgot is unauthenticated — verify by calling with no `Authorization` header at all:

```bash
curl -sk "https://target.tld/api/admin/stats"          # no auth header
curl -sk -H "Authorization: Bearer $LOW_TOKEN" "https://target.tld/api/admin/users"
```

**Pydantic coercion and extra fields.** Pydantic coerces types, and a model with a permissive config
accepts fields you should not set:

```json
{"is_admin": "true"}      // string coerced into a boolean and persisted
{"role": "admin"}         // extra field accepted by a non-strict model
```

Test sending the correct type *and* a coercible wrong type, and sending fields absent from the public
schema but present in the OpenAPI document.

**Middleware bypass and transport drift.** ASGI middleware ordering produces routes that skip it; and a
**WebSocket endpoint frequently accepts connections without the session authentication its REST equivalent
requires**. Test the WebSocket path explicitly — see [websocket.md](websocket.md).

### Laravel

**Debug mode in production is the headline.** `APP_DEBUG=true` exposes Ignition, and the historic chain is
**CVE-2021-3129** — RCE via Ignition's file-write primitive. Trigger a 500 and read the response: a full
Ignition stack page is the finding, and it is often RCE, not merely disclosure.

Also: `.env` exposure (see [information_disclosure.md](information_disclosure.md)), mass-assignment through
`$fillable` gaps, and signed-URL (`signed` middleware) parameter tampering.

### Next.js

Server Actions and framework-specific fetch surfaces — the full treatment is in
[nextjs_server_actions.md](nextjs_server_actions.md). The short version: an action that fetches a URL is a
scanner-invisible SSRF, and an action frequently lacks the authorization its page has.

### NestJS

**Guard-scope gaps.** A guard applied at the controller level is not always inherited by every route, and
metadata read by a `Reflector` can differ between a global, a controller and a method guard:

```
1. @UseGuards(AuthGuard) at controller level, but a method-level route accepts requests without auth
2. Missing serializer interceptor -> internal fields (password hash, tokens, internal notes) returned
3. A microservice/RPC handler processes requests with no authentication while the HTTP equivalent needs a JWT
4. Auto-generated CRUD endpoints expose create/update/delete without explicit authorization
```

The microservice-transport case is the highest value, because it is a **different transport with its own
(nonexistent) auth** — the same "each alternative path is a separate auth system" pattern as in
[oauth.md](oauth.md).

### Node.js

**Prototype pollution reaching a sink is RCE** — see [prototype_pollution.md](prototype_pollution.md) for
the primitive and the gadget classes. The Node-specific point is that the gadget is usually a
**child-process spawn options object**, which turns a JSON body into code execution.

Also worth testing: `eval`-shaped sinks in template engines, unsafe `require` of a user-influenced path,
and dependency-confusion through an internal package namespace.

### Spring Boot

Exposed Actuator is the primary surface — see [spring_boot_actuator.md](spring_boot_actuator.md). The
headline is `/actuator/heapdump` (a memory snapshot with every in-memory secret) and the `env` + `refresh`
SnakeYAML RCE chain. Also check SpEL injection wherever a user value reaches a Spring expression.

### ASP.NET

This framework has the richest set of framework-specific primitives in the collection, and the
**disclosure-tier findings pay reliably even when the RCE is patched**.

**1. Fingerprint the version.** Trigger any 500 (a stale ViewState POST is reliable) and read the banner:

```
Version Information: Microsoft .NET Framework Version:X.X.XXXXX; ASP.NET Version:X.X.XXXX.X
```

**2. Find every form with `__VIEWSTATE`** — each is a candidate deserialization sink:

```bash
curl -sk "https://target.tld/" | grep -o 'name="__VIEWSTATE"[^>]*' 
```

**3. Check `__VIEWSTATEENCRYPTED`.** This single value decides the attack:

```
value=""            -> signed-only (not encrypted) -> recovering the validationKey alone allows forgery
value="something"   -> signed AND encrypted -> both keys needed
```

**4. Test the ViewState parser-error differential** — the dual-parser anti-pattern. Send several ViewState
shapes and classify the error text:

```
"AAAA"                        -> "Validation of viewstate MAC failed"
real prefix from current page -> "Validation of viewstate MAC failed"
flipped-bit real ViewState    -> "Validation of viewstate MAC failed"
"A" * 100000                  -> "Validation of viewstate MAC failed"
<xss/>                        -> "The state information is invalid for this page and might be corrupted"
/wEPDwUK... (LosFormatter)    -> "The state information is invalid for this page and might be corrupted"
```

Two **distinct error classes** prove there are **two deserialization entry points**, one of which
dispatches *before* the MAC check on some payload shapes — historically the basis of
MAC-before-parse-bypass exploits. This is a reportable finding even without a working gadget.

**5. Look for cross-node MAC failures.** A 500 reading *"Validation of viewstate MAC failed. If this
application is hosted by a Web Farm or cluster, ensure that `<machineKey>` configuration specifies the same
validationKey…"* confirms a farm without machineKey sync — operationally broken, and it discloses topology.

**6. Probe `trace.axd` and `elmah.axd`.** Anonymous `200` on either is critical: `trace.axd` leaks every
request with headers and form data; `elmah.axd` leaks every server error with stack traces.

**7. Enumerate WCF services.** For each `.svc`, fetch `?wsdl` and `?mex` — MEX endpoints sometimes return
full contracts including administrative operations.

**8. Test request-validator bypass.** ASP.NET blocks `<` in query strings by default, but the scope varies:

```
HTML-entity-encoded payloads            (encoded, so usually inert)
inside a JSON or XML POST body          (different content-type != same validator)
in a path segment rather than a query   (validator scope depends on framework version)
in Cookie / Referer headers             (varies)
```

**9. Check `customErrors` mode.** Full stack traces, file paths and framework versions on a 500 mean
`customErrors mode="Off"` — should be `RemoteOnly`.

**10. Look for Telerik components.** `Telerik.Web.UI.WebResource.axd?type=rau` is the historic
upload-to-RCE chain (**CVE-2017-11317**); the `dialogParametersHolder` chain (**CVE-2019-18935**) needs the
encryption key but is otherwise RCE.

**11. SharePoint-specific paths.** The `ToolPane.aspx` + anonymous `FormDigest` + unencrypted ViewState
chain; and **SafeControl enumeration via `Picker.aspx?PickerDialogType=<TypeName>`**, which returns
*different errors* for "type exists but is not whitelisted" versus "type does not exist" — feed a wordlist
of `Microsoft.SharePoint.*.WebControls.*` types to enumerate the SafeControl list (useful for
CVE-2019-0604-family hunting).

**12. `viewStateEncryption="Auto"` defaults to signed-only** on pages without sensitive ViewState data,
which is why so many SharePoint pages have an empty `__VIEWSTATEENCRYPTED` — recovering the `validationKey`
alone then enables forgery.

## Payload / Script Library

DRF permission-gap sweep:

```bash
curl -sk "https://target.tld/api/users/"
curl -sk "https://target.tld/api/users/1/"
curl -sk "https://target.tld/api/users/me/"
for action in export import bulk search stats report activate deactivate reset-password send-invite; do
  curl -sk -X POST "https://target.tld/api/users/$action/" -w "%{http_code} — $action\n" -o /dev/null
done
```

FastAPI schema and auth-gap probes:

```bash
curl -sk "https://target.tld/openapi.json" | jq '.paths | keys'
curl -sk "https://target.tld/docs"
curl -sk "https://target.tld/api/admin/stats"            # no auth header at all
```

Pydantic coercion:

```json
{"is_admin": "true"}
{"role": "admin"}
{"user_id": "1"}
```

Django fingerprint:

```bash
curl -skI "https://target.tld/admin/login/" | grep -iE "csrftoken|sessionid|django"
```

Laravel debug (Ignition → RCE):

```bash
curl -sk "https://target.tld/nonexistent" | grep -i "ignition\|laravel\|APP_DEBUG"
```

ASP.NET ViewState discovery and classification:

```bash
curl -sk "https://target.tld/" | grep -o 'name="__VIEWSTATE"[^>]*'
curl -sk "https://target.tld/" | grep -o 'name="__VIEWSTATEENCRYPTED"[^>]*'
```

ASP.NET disclosure probes:

```bash
curl -sk -o /dev/null -w "%{http_code}\n" "https://target.tld/trace.axd"
curl -sk -o /dev/null -w "%{http_code}\n" "https://target.tld/elmah.axd"
curl -sk "https://target.tld/Service.svc?wsdl"
curl -sk "https://target.tld/Service.svc?mex"
curl -sk "https://target.tld/Telerik.Web.UI.WebResource.axd?type=rau"
```

## Tools

- **Burp Suite** — for the per-route, per-verb, per-transport matrix that every framework gap here requires.
- **Framework fingerprinting** — `whatweb`, `httpx -tech-detect`, or the headers and asset paths directly.
- **`jq`** — the OpenAPI/JSON surfaces (FastAPI, NestJS) are readable only with a JSON tool.
- **`curl`** — for the ASP.NET disclosure probes, which are all simple GETs and POSTs.
- **A ViewState decoder/forger** — needed once you have a candidate key; the differential test comes first.
- **A `.git` recovery tool** where source is exposed — reading the code is how the guard gap is confirmed
  (see [information_disclosure.md](information_disclosure.md)).
- **YSoSerial.NET** and a Telerik exploit for the ASP.NET deserialization chains, once a key is recovered.

## Testing Checklist

- [ ] Fingerprint the framework precisely (headers, cookies, asset paths, error pages).
- [ ] Map every route and test **each verb** with a low-privilege and an absent token.
- [ ] For each framework, test the known gap: DRF actions, FastAPI dependencies, NestJS guards.
- [ ] Mine the OpenAPI/Swagger document for undocumented endpoints.
- [ ] Test every **alternative transport** (WebSocket, RPC, microservice) for its own auth.
- [ ] Test type coercion and extra-field acceptance on every input model.
- [ ] Check for debug mode in production (Django, Laravel/Ignition, ASP.NET `customErrors`).
- [ ] ASP.NET: fingerprint the version, locate every `__VIEWSTATE`, check `__VIEWSTATEENCRYPTED`.
- [ ] ASP.NET: run the ViewState parser-error differential.
- [ ] ASP.NET: probe `trace.axd`, `elmah.axd`, `.svc?wsdl`, `?mex`, and Telerik handlers.
- [ ] Check the serializer/interceptor layer for internal-field leakage.
- [ ] Chain each disclosure to its impact before rating.

## Notes & Edge Cases

- **The gap is always the same shape: applied at one layer, not another.** Controller vs method guard,
  REST vs WebSocket, HTTP vs RPC, list vs retrieve. Enumerate the layers and diff them.
- **Every transport is a separate authorization implementation.** A microservice handler with no auth beside
  an HTTP endpoint with a JWT is the framework-specific version of "each alternative path misses a check".
- **Pydantic coercion is a real bypass, not a curiosity.** A string accepted for a boolean field and
  persisted is how `"is_admin": "true"` becomes an administrator.
- **The OpenAPI document is both a map and a finding.** Endpoints listed there but absent from the public
  docs are the shadow surface.
- **ASP.NET disclosure-tier findings pay reliably even when patched.** The dual-parser differential, the
  signed-only ViewState, and `trace.axd`/`elmah.axd` exposure are reportable Low–Medium on their own —
  which makes ASP.NET worth testing even when you cannot complete an RCE chain.
- **`__VIEWSTATEENCRYPTED` empty is the single most useful bit you can read.** It tells you whether
  recovering one key is enough or you need two.
- **An empty `__VIEWSTATEENCRYPTED` is not automatic RCE.** You still need the validation key and a
  reachable gadget — but it is the finding that makes the chain worth pursuing.
- **Debug mode is the highest-value configuration mistake** in Django and Laravel. Check it on every target
  before testing anything subtle.
- **Do not stop at the version banner.** A framework version is a lead for a CVE, not a finding; confirm the
  vulnerable range and the prerequisite.
- **Framework-specific bugs are duplicate-heavy on popular stacks.** Prefer the gap that requires
  understanding *this* application's route table over the well-known CVE that a scanner reports.
