---
name: bb-api-security
description: "REST/GraphQL/WS/SOAP APIs: BOLA and BFLA, JWT flaws, mass assignment."
---

# API Security — Bug Bounty Skill

## Overview

API security covers the authorization, authentication and data-exposure failures that appear when an
application's real interface is its API rather than its UI. The UI is a client; the API is the system.
Any rule the UI enforces is a rule the API must enforce independently — and frequently does not.

**The core insight that generates most API findings:**

> Developers often focus on securing the "create" and "edit" functions but forget to apply the same
> rigorous permission checks to every single API endpoint — especially destructive ones like `DELETE`
> or logical ones like `redeem`.

Every endpoint is an independent authorization decision. A new endpoint can be introduced without
inheriting an existing rule, and a legacy service can survive years past the rewrite that was supposed
to replace it.

**The standard API failure taxonomy:**

- **BOLA / IDOR (API1)** — object-level authorization missing. You can name someone else's object.
- **Broken Authentication (API2)** — weak tokens, no session validation, unauthenticated paths.
- **BOPLA / Excessive Data Exposure (API3)** — the endpoint returns more than the client needs,
  including fields that reveal internal logic or other users' data.
- **Unrestricted Resource Consumption (API4)** — no rate limit, no quota.
- **BFLA (API5)** — function-level authorization missing. You can call a function you lack the role for.
  The admin routes are protected by a valid JWT but not by an RBAC check on its claims.
- **Mass Assignment (API6)** — the endpoint accepts fields the client should not control.
- **SSRF (API7)**, **Misconfiguration (API8)**, **Improper Inventory Management (API9)**,
  **Unsafe Consumption (API10)**.

**Improper inventory management deserves special emphasis.** *"Many large consumer apps have layers
built over years. The modern web or mobile app talks to a clean REST or GraphQL layer, but behind it,
there's often an older service that still runs: untouched, forgotten, exposed."* A verified case found
a **legacy SOAP service with 206 operations** in its WSDL — account creation, login, payment tokens,
order history — with **no authentication required** to discover or call them. Most hunters focus on the
modern surface; the old one is where an un-reported bug usually is.

## Techniques & Methodology

### 1. Find the endpoints the UI never calls

**Search the JS bundle first.** `Ctrl+Shift+F` for `/api/` across the whole application is stated by a
verified researcher as their first step on any target, and it is how they found an unauthenticated
`/api/auth/local/signup` endpoint that could create **admin accounts**.

A verified pattern worth looking for explicitly in front-end code — a list of paths that deliberately
skip authentication:

```javascript
this.unAuthPaths = [
  "/api/v1/users/active",
  "/api/v1/users/reset-password",   // <- no auth required
  "/oauth/token"
]
```

The bundle on a staging API can also just list them:

```
katana -u https://stage-api.target.com -jc -ef js > endpoints.txt
```

Also check:

- `/swagger.json`, `/openapi.json`, `/api-docs` — *"this file got all API endpoints (you can import it
  to Postman and run it with proxy to Burp and begin your investigation)"*.
- `/robots.txt` and `sitemap.xml` on every subdomain, especially staging.
- The API version in the path — `/v1/`, `/v2/`, `/v4/` — and its siblings.

### 2. Map the whole route table

A single JS bundle frequently contains **a complete map of the API backend routes**. A verified case
extracted all bundles from a leaking domain and read the route map directly, then worked through
roughly 60 endpoints by hand.

One endpoint leaked a **UUID** (`/api/v2/event/public` disclosed the UUID of users who created events),
and that UUID was exactly what was needed to query a *different* endpoint (`/api/v2/order/user/{UUID}`)
for PII and order history. **Endpoints leak the identifiers other endpoints require** — chain them.

### 3. Test every endpoint independently for function-level authorization

BFLA is the most common API finding and the easiest to miss because the endpoint requires *a* valid
token. The failure is that it does not check the token's *scope*.

A verified case: the REST endpoints under `/api/v1/admins/*` checked that a valid JWT was present but
failed to enforce server-side RBAC middleware to verify the token's claims carried administrative
scope. The root cause was insecure client-side state management — the role was manipulated in the
client, and navigating to administrative routes triggered the admin API calls, which passed.

Method: enumerate the full endpoint list, then call **every** endpoint with a low-privilege token.
Look specifically for the ones whose behaviour should require a role.

### 4. Watch identifiers that are themselves credentials

The highest-severity API findings often come from an identifier that functions as a bearer token.

- **URL as a master key.** A verified case: a URL shown in the UI acted like a master key — possessing
  it allowed acting with the account owner's privileges: view API keys and environment config, rename
  projects, manage team members, upload arbitrary files, delete users and projects. Full account
  takeover by reusing a single URL from a different account/session.
- **A `clientToken` embedded in a workflow object.** A verified case: a user with the lowest privilege
  role could send a direct GET to an internal API endpoint, which returned the **full workflow object
  including a `clientToken` that acts as a standalone bearer credential**. With it the attacker could
  read the full user directory, create users, and access identity data:

```
GET /app/api/flo/:id
https://target.com/api/flo/[alias]/invoke?clientToken=ct_xxxxxxxxxxxxxxxxxx
```

```http
POST /api/flo/sensitive-workflow-alias/invoke?clientToken=ct_xxxxxxxxxxxxxxxxxx
Content-Type: application/json

{ "action": "listUsers", "orgId": "target-org" }
```
```json
{ "users": [ { "id": "00u1abc", "email": "admin@corp.com", "role": "admin" },
             { "id": "00u2def", "email": "user@corp.com",  "role": "member" } ] }
```

- **Low-entropy identifiers in URLs.** *"The product exposes a resource retrieval API/URL that uses a
  low-entropy identifier (short numeric or short alphanumeric token) embedded in the URL."* Enumerate
  it.

### 5. Test mass assignment deliberately

Two reliable triggers from verified practice:

- *"When testing for mass assignment, if you find a POST request (e.g. one that changes an email
  address) and the response includes many parameters, try adding those parameters to the POST
  request."* The response enumerates the field names the backend accepts.
- Adding an existing `id` to an object-creation request may **overwrite another user's data**.
- **Let a parameter-discovery tool find the hidden fields** rather than guessing names. `arjun` fuzzes
  for parameters the documentation never mentions, including in JSON bodies:

```bash
arjun -u http://target.tld/api/users/me -m JSON -H "Authorization: Bearer USER_TOKEN"
```

- **Diff the request body against the response body.** A response that returns more fields than the
  client sends (`role`, `isAdmin`, `verified`, `balance`) is publishing the list of assignable fields.

```bash
curl -H "Authorization: Bearer USER_TOKEN" http://target.tld/api/users/me | jq .
# -> {"id":..,"username":..,"email":..,"role":..,"isAdmin":..,"verified":..,"balance":..}
```

Then send them back on the update, one at a time:

```bash
curl -X PATCH http://target.tld/api/users/me \
  -H "Authorization: Bearer USER_TOKEN" -H "Content-Type: application/json" \
  -d '{"isAdmin":true}'
```

A verified chain: an endpoint accepted a user-supplied `id` field without whitelisting permitted
fields, letting the attacker target **any account by its numeric database ID** instead of relying on a
user-specific token — which combined with PHP type juggling gave unauthenticated account takeover via a
password-reset endpoint. The client-side code showed the field names:

```javascript
const payload = {
  user_id: userId,
  roles_to_be_added: rolesAdded,
  roles_to_be_removed: rolesRemoved,
  status: isActive ? "active" : "disabled"
};
```

Privilege fields are the target: `role`, `isAdmin`, `permissions`, `roles_to_be_added`,
`assignment_scope`, `approved`, `verified`, `balance`.

### 6. Read the response for excessive data exposure

> *"Modern front-end applications often fetch full data objects from the backend and filter/render only
> specific parts for the end-user. However, returning raw backend data model fields directly to the
> client can lead to sensitive business logic exposure."*

Read whole responses, not the fields the UI uses. Look for other users' identifiers, entitlement flags,
internal costs, and the server's own validation rules. An AI query API streaming its **internal prompt**
verbatim — schema, column constraints, filtering logic — in the response stream is the modern version
of the same mistake.

### 7. Test the API-version and path-normalisation bypasses

When an endpoint returns `403`, the check may be path-specific rather than principled. A verified
enumeration of bypasses:

```
Changing the API version             /api/v1/user/1  ->  /api/v2/user/2
Adding an extension to the user ID   /api/v4/user/1.json
Sending the request without IDs      /api/v4/user/
Changing the ID to an asterisk       /api/v4/user/*
Sending page/pageSize parameters     /api/v4/user/?page=1
Adding a space in the tail of the id /api/v4/user/1234%20
Capitalizing a directory             /api/v1/USERS/1     (403 -> 200)
Changing 'self' to an explicit id    /api/v1/self/x  ->  /api/self/1234/x
```

```
| (pipe)
&
&&
..
%00 (null byte — needs to be URL-encoded)
%09 (tab)
//, \\
```

Note the case-sensitivity one in particular: `api/v1/users/1 => 403 forbidden` while
`api/v1/USERS/1 => 200 OK` — a routing-layer check that a differently-cased path does not match.

### 8. Check whether the token is even required

A verified pattern: *"the website is only validating the token for any type of actions so if we remove
the cookies then it is okay with it."* Remove the cookie, keep the API token; remove the token, keep
the cookie; remove both. Note which single credential the endpoint actually requires. A payment-method
swap endpoint accepted a second user's `x-api-token` and succeeded:

```http
PUT /api/v1/users/205246/default_payment_method/52684 HTTP/2
Host: www.example.com
X-Api-Token: df4487b393ed107f2efdd743aab1d8c0
Content-Type: application/json
Content-Length: 0
```

With **no rate limit** on the endpoint, Burp Intruder swept card IDs and user IDs and swapped the
default payment option of other users. Two bugs in one: missing ownership check plus missing rate
limit.

### 9. Test GraphQL as its own attack surface

- **Swap variables on any operation taking an `id`.** A verified case: a `briefView` operation took
  `workspaceId` and `projectId`; after declining an invitation, the researcher captured the request and
  changed both variables — `200 OK` with the project details disclosed. The flaw was inadequate
  authorization on the operation, not the resolver's arguments.
- **Mutation authorization.** A verified case: the GraphQL endpoint did **not validate whether the actor
  had admin privileges** for `useGroupEditPageJoinPermissionMutation`.
- **Missing ownership check on destructive mutations.** A verified case: the space-deletion mutation did
  not validate ownership, and because the space ID was Base64-encoded, **decoding, changing the numeric
  value and re-encoding** let an admin delete any space, including those owned by the Owner role.
- **Aliasing and batching to bypass rate limits or probe many IDs at once.**
- **Disabled introspection.** When introspection is off, use field-discovery tooling to recover the
  schema rather than giving up.
- **Confirm-new-email mutations that do not prove ownership** — a verified case confirmed a new email
  without proving ownership of it, and a related one confirmed a phone on another account, which
  **disabled 2FA** on the attacker's account.

### 10. Do not ignore the legacy service

An old SOAP endpoint with a full WSDL is a complete account-management API for anyone who knows the
address. Look for it behind the modern app: different content types, `?wsdl` suffixes, old hostnames
in the JS bundle, and services still referenced by the mobile client. 206 operations with no
authentication is not unusual.

### 11. Harvest credentials the API leaks, and use them

A verified case walked a fuzzed API directory, found an endpoint disclosing **1,000+ registered user
email addresses** when simply browsed, then confirmed file contents yielding **password hashes, all
the database code and API keys**. The escalation logic is worth repeating:

> *If the developers did not rotate their passwords frequently, or reused them on different areas of
> the company, cracking the hashes could lead to developer account takeovers. If the API keys remain
> valid, an attacker can use these APIs to their benefit, which could result in a monetary cost for the
> company (some are pay-per-use), or even access personal data. Think of API keys as potential keys to
> a (or many) safe.*

### 12. Defeat rate limits — three reliable routes

A per-request rate limit is not a per-action limit. Three ways around it:

**GraphQL aliasing and batching.** Issue many differently-named copies of the same operation in one
request, or POST an array of operations — the server executes them all while the limiter counts one HTTP
request:

```graphql
query {
  a: login(user:"admin", pass:"123456") { token }
  b: login(user:"admin", pass:"password") { token }
  c: login(user:"admin", pass:"letmein")  { token }
}
```

```json
[
  {"query":"mutation { attemptOtp(code:\"0001\") { ok } }"},
  {"query":"mutation { attemptOtp(code:\"0002\") { ok } }"}
]
```

This also bypasses a WAF rule keyed on the operation name, because the aliases are not the real name.

**Spoofed proxy metadata to evade an IP-keyed limiter.** A WAF or limiter that counts per client IP is
easily confused when the application trusts proxy headers. Rotate the value and watch the counter reset:

```
X-Forwarded-For: 127.0.0.1
X-Forwarded-For: 10.0.0.1
X-Real-IP: 192.168.1.1
True-Client-IP: 172.16.0.1
CF-Connecting-IP: 203.0.113.7
```

If the limiter counts on the *header* value rather than the connection, the limit is defeated by
supplying a different one each request. Where the application also uses that header for authorization
(see the host-header file), the same header is a privilege issue.

**Duplicate parameters.** Where a limiter inspects one occurrence and the backend honours another,
supply both:

```
?email=victim@target.tld&email=attacker@evil.tld
?code=000000&code=<the real attempt>
```

### 13. Find the shadow API — the undocumented endpoints

*"Identifying endpoints is half the battle. You must find undocumented 'hidden' variables that trigger
administrative functions."*

Routes that never appear in the UI or the docs are the least-tested part of any API, and they frequently
carry an administrative function with no role check:

- Compare the **OpenAPI/Swagger document** against what the UI actually calls — the gap is the shadow
  surface.
- Read the **JS bundle** for endpoints the current build no longer renders but still ships.
- Diff **API versions** (`/v1`, `/v2`, `/v3`) for endpoints present in an older one and absent from the
  current docs.
- Watch the application **talk to itself**: a modern SPA's own XHR/fetch traffic frequently hits internal
  APIs that no page links to. Record them from the proxy rather than the sitemap.
- Brute-force the conventional names (`/api/admin`, `/api/internal`, `/api/debug`, `/api/user/all`).

An undocumented endpoint that returns administrative data to a low-privilege token is both the discovery
and the finding.

## Payload / Script Library

Finding endpoints in the bundle:

```javascript
// grep the JS for the auth-skip list
this.unAuthPaths = [
  "/api/v1/users/active",
  "/api/v1/users/reset-password",   // <- no auth required
  "/oauth/token"
]
```

```bash
katana -u https://stage-api.target.com -jc -ef js > endpoints.txt
```

```bash
# Fast path to the whole API surface
curl -s https://target.tld/swagger.json | jq '.paths | keys'
curl -s https://target.tld/openapi.json | jq '.paths | keys'
```

GraphQL operation tampering:

```
1. Intercept the operation (e.g. briefView) with variables { workspaceId, projectId }.
2. Change both variables to another tenant's/project's values.
3. 200 OK with the response body disclosing project information.
```

```graphql
mutation { useGroupEditPageJoinPermissionMutation(input: {...}) { ... } }
# The GraphQL endpoint does not validate whether the actor has admin privileges.
```

Destructive mutation with a decodable identifier:

```
# space-deletion mutation with no ownership check
# space id is Base64-encoded -> decode, change the numeric value, re-encode
# -> an admin can delete any space, including those owned by the Owner role
```

Mass assignment probes:

```
# 1. find a POST whose RESPONSE lists many fields, then add those fields to the request
# 2. add an existing "id" to an object-creation request -> may overwrite another user's data
```

```javascript
const payload = {
  user_id: userId,
  roles_to_be_added: rolesAdded,
  roles_to_be_removed: rolesRemoved,
  status: isActive ? "active" : "disabled"
};
```

Credential-bearing URL / token reuse:

```
GET /app/api/flo/:id
https://target.com/api/flo/[alias]/invoke?clientToken=ct_xxxxxxxxxxxxxxxxxx
```

```http
POST /api/flo/sensitive-workflow-alias/invoke?clientToken=ct_xxxxxxxxxxxxxxxxxx
Content-Type: application/json

{ "action": "listUsers", "orgId": "target-org" }
```

Ownership failure on a payment endpoint (with no rate limit):

```http
PUT /api/v1/users/205246/default_payment_method/52684 HTTP/2
Host: www.example.com
X-Api-Token: <SECOND_USER_TOKEN>
Content-Type: application/json
Content-Length: 0
```

Path and version bypass set:

```
/api/v1/user/1        ->  /api/v2/user/2
/api/v4/user/1.json
/api/v4/user/
/api/v4/user/*
/api/v4/user/?page=1
/api/v4/user/1234%20
/api/v1/users/1       ->  403
/api/v1/USERS/1       ->  200
/api/v1/self/x        ->  /api/self/1234/x
```

```
| (pipe)
&
&&
..
%00
%09
//, \\
```

The correct server-side check, for comparison when writing a report:

```javascript
// ✅ SECURE: Validates user ownership.
app.get('/api/user/profile/:userId', authenticateToken, (req, res) => {
    const requestedUserId = req.params.userId;
    const authenticatedUserId = req.user.id; // From the validated JWT/session

    // 🛡️ THE CRITICAL CHECK
    if (authenticatedUserId !== parseInt(requestedUserId)) {
        return res.status(403).send('Forbidden: You cannot access this resource.');
    }

    // ... proceed with the secure database query
});
```

```python
# Example: Server-side role enforcement (FastAPI/Python)
@router.get("/admins/dashboard/stats")
async def get_admin_stats(
    current_user: User = Depends(get_current_admin_user) # Verifies role == "admin" from verified JWT
):
    return await fetch_dashboard_stats()
```

## Tools

- **Burp Suite** — the primary tool. Repeater for method/field/version changes; Intruder over IDs;
  `FindSomething` or a simple grep of the bundle for endpoint and secret extraction.
- **Browser DevTools + `Ctrl+Shift+F`** — search the whole loaded application for `/api/`. Cited as the
  first step by a verified researcher, and how an unauthenticated admin-signup endpoint was found.
- **katana** — JS-aware crawling with `-jc` (parse JS) and `-ef js` (extract JS endpoints) to build an
  endpoint list from a bundle.
- **Swagger/OpenAPI and Postman** — import the spec, run it with Burp as the proxy, and you have the
  whole API surface in a testable collection.
- **GraphQL Voyager / Apollo Studio / GraphQLmap / Clairvoyance** — schema discovery when introspection
  is disabled.
- **`jq`** — pull `.paths | keys` out of an OpenAPI document instantly.
- **A low-privilege account plus a high-privilege one** — the only way to prove BFLA.
- **Method and path-fuzzing wordlists** — for version, case, extension and separator bypasses.

## Testing Checklist

- [ ] Search the whole app (bundle included) for `/api/` — `Ctrl+Shift+F`.
- [ ] Look for an explicit `unAuthPaths`-style list in the front-end code.
- [ ] Fetch `/swagger.json`, `/openapi.json`, `/api-docs`, `/robots.txt`, `sitemap.xml` per host.
- [ ] Crawl JS with katana to extract endpoints; map the route table from the bundle.
- [ ] Identify each endpoint's required credential (cookie, token, both, neither).
- [ ] Call every endpoint with a low-privilege token; look for admin functions that pass.
- [ ] Swap identifiers on every endpoint taking an `id` (REST and GraphQL).
- [ ] Look for identifiers that act as standalone credentials (URL, `clientToken`, low-entropy IDs).
- [ ] Test mass assignment: mine the response for field names; add an existing `id` to create calls.
- [ ] Read full responses for excessive data exposure, including internal logic and prompts.
- [ ] Test the API-version, extension, case, separator and `self`-to-ID bypass set on `403`s.
- [ ] Test GraphQL mutations for missing authorization and missing ownership checks.
- [ ] Decode any Base64/encoded identifier and re-encode a modified value.
- [ ] Look for the legacy SOAP/REST service behind the modern app (WSDL, old hostnames).
- [ ] Fuzz API directories for endpoints that disclose data on a bare GET.
- [ ] Check rate limiting on any enumerable or brute-forceable endpoint.
- [ ] Verify every finding with the minimum-privilege account, and report the impact of the data reached.

## Notes & Edge Cases

- **Every endpoint is its own authorization decision.** "Create" and "edit" are usually protected;
  `DELETE`, `redeem`, `invite`, `approve`, `export` and `search` are where the checks are missing. Walk
  the destructive and logical endpoints first.
- **A valid token is not authorization.** BFLA findings are everywhere precisely because endpoints check
  *that* a JWT exists but not *what is in it*. When a report is disputed, this distinction is the
  argument.
- **Improper inventory management is under-tested.** The modern API gets all the attention. The legacy
  SOAP service with 206 unauthenticated operations was found because someone looked behind the app.
- **Response shape matters as much as status code.** A `200` on an endpoint you should not reach is the
  finding; a `403` that becomes `200` after a path tweak is the same finding with a bypass attached.
- **Mass assignment is often the *pivot*, not the bug.** The verified chain was mass assignment →
  attacker-controlled `id` → unauthorised password change. Report the chain's impact, not the field.
- **Expect the "needs email knowledge" pushback.** A verified researcher had to argue that *"the
  vulnerability is the unauthorized password change — that's already done the moment you get
  `{"status":"success"}`"*, and that email addresses are low-effort OSINT (naming conventions, public
  profiles, and the platform's own `/api/v1/users/active` endpoint). If a triager downgrades on that
  basis, answer with the CVSS-treats-direct-impact argument and point to the endpoint that leaks the
  email.
- **Missing rate limiting compounds a finding.** An ownership-free payment swap is worse when the
  endpoint has no rate limit, because it becomes a sweep rather than a one-off. Note both.
- **Chained findings in one endpoint are common and valuable.** A single request or endpoint can carry
  an authorization failure, an information leak and a logic flaw. A verified case had three in one
  request, changing only the HTTP method. Test thoroughly before moving on.
- **Decode every identifier.** Base64, hex, and "opaque" tokens frequently encode a plain numeric ID —
  and re-encoding a modified value is often the whole exploit.
- **Check the mobile and staging APIs.** They re-implement authorization and routinely miss a check the
  web API has. A verified route to finding them is the JS bundle of a *staging* subdomain.
- **API keys are keys to a safe.** They are frequently pay-per-use and frequently unscoped — note the
  monetary and data-access implications explicitly when you find one.
- **Some programs cap severity on "information disclosure" endpoints.** Escalate to the credential, the
  token, or the write operation before reporting, or expect a lower rating.
