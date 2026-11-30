---
name: bb-access-control
description: "Authorization: vertical/horizontal escalation, role matrix, 403 bypass."
---

# Broken Access Control — Bug Bounty Skill

## Overview

Access control is the mechanism that decides *who can do what*. Broken Access Control (BAC) is what
happens when that mechanism fails: a user acts outside their intended permissions.

BAC is the single most productive class in modern web and API testing, and the most-reported category
on the major platforms. It is also the umbrella under which several other files in this set sit — IDOR
and BOLA are object-level authorization failures, BFLA is function-level authorization failure, and
much of what is reported as "business logic" is an authorization decision that was never made.

**The reframing that matters, and the one this file is built around:**

> *"I changed an ID and got another user's data."* — That is IDOR. But **not every authorization
> vulnerability involves accessing another user's object.** A user reaching a function they lack the
> role for involves no object at all. Simply memorising the term "IDOR" leaves the larger problem
> unexamined, and the larger problem is where the non-duplicate bugs are.

### The three axes

**1. Vertical privilege escalation** — a lower-privileged user reaches a higher-privileged function.
A Viewer performing a write. A member reaching the admin panel. A standard user calling
`/api/v1/admins/*`.

**2. Horizontal privilege escalation** — a user at the same privilege level reaches another user's
data or actions. This is the classic IDOR/BOLA shape.

**3. Context-specific / cross-boundary escalation** — the escalation depends on context rather than a
simple role comparison. Cross-tenant access, cross-product access, acting on a *different organisation*
than the one you belong to, or across a sub-product boundary that was assumed to be isolated.

### The five failure patterns

- **Missing check** — no authorization at all on the endpoint.
- **Check on the wrong thing** — the check validates a *static path*, a *client-supplied flag*, or a
  *group filter* rather than the caller's identity and permissions.
- **Check on the wrong requests** — enforced on `GET` but not `PUT`/`DELETE`; on the web API but not
  the mobile, legacy or auxiliary one.
- **Check that does not survive a state change** — enforced at login but not re-evaluated afterwards.
- **Check that trusts a token or link as authorization** — *"possession = power"*.

## Techniques & Methodology

### 1. Build a role matrix before you test

Enumerate every role the application has (Owner, Managed Owner, Store Owner, Admin, Viewer, member,
integrator, integration, guest, free/paid tier…), then build a matrix of role × function. The
productivity of this step is disproportionate: a verified engagement on a multi-role site (Owner,
Managed Owner, Store owner, integrator) found a **privilege escalation allowing a user to demote the
organisation owner** by working through the role boundaries systematically.

For each cell, ask what the lower role *should* be able to do, then send the request anyway and see
whether the backend agrees.

### 2. Test the same request with every HTTP method

A verified lesson: *"Authorization must be checked for every HTTP method (GET, POST, PATCH, DELETE) at
the API layer, regardless of what the UI shows."*

The verified pattern: while testing a cloud platform, the researcher downgraded their own account from
Super Admin to a restricted **Logs Read-Only** role and found that a **simple method swap exposed
sensitive admin data** — the authorization check existed for one verb and not another. This is one of
the highest-yield, lowest-effort tests in the class.

```
GET    /api/admin/thing   -> 403
POST   /api/admin/thing   -> 403
PUT    /api/admin/thing   -> 200   <-- the gap
PATCH  /api/admin/thing   -> 200
DELETE /api/admin/thing   -> 200
```

### 3. Remove credentials entirely — the decisive negative test

The single most valuable habit in the class, and the most commonly skipped:

> *"The request succeeded with full data returned, with **no Authorization header and no session cookie
> whatsoever**. This confirmed the endpoint performs no authentication check at all — the earlier IDOR
> 'failure' wasn't a working ownership check, it was simply that a valid session happened to already
> match a conversation I had access to; the real problem was that no session was required in the first
> place."*

Do this on every endpoint you test. Strip the cookie, strip the `Authorization` header, strip both, and
replay. You will periodically discover a completely unauthenticated endpoint that you would otherwise
have recorded as "properly protected" because your IDOR attempt returned 403.

### 3b. Sweep the administrative surface with a low-privilege token

Rather than guessing one admin endpoint at a time, enumerate the conventional patterns and administrative
functions with a **regular user's token**, and treat any response that is not `401`/`403`/`404`/`405` as a
candidate:

```python
import requests

BASE_URL = "https://target-api.example.com"
regular_user_headers = {"Authorization": "Bearer <regular_user_token>"}

ADMIN_PATH_PATTERNS = [
    "/api/v1/admin", "/api/v1/admin/users", "/api/v1/admin/settings",
    "/api/v1/admin/config", "/api/v1/admin/logs", "/api/v1/admin/dashboard",
    "/api/v1/admin/billing", "/api/v1/manage", "/api/v1/management",
    "/api/v1/internal", "/api/v1/internal/users", "/api/v1/system",
    "/api/v1/system/health", "/api/v1/console", "/api/v1/users/admin",
    "/api/v1/roles", "/api/v1/permissions", "/api/v1/audit",
    "/api/v1/audit/logs", "/api/internal/", "/admin/api/",
    "/management/api/", "/backoffice/api/",
]

for path in ADMIN_PATH_PATTERNS:
    for method in ["GET", "POST", "PUT", "DELETE", "PATCH"]:
        r = requests.request(method, f"{BASE_URL}{path}",
                             headers=regular_user_headers, timeout=5)
        if r.status_code not in (401, 403, 404, 405):
            print(f"{method} {path} -> {r.status_code} ({len(r.content)} bytes)")
```

The functions worth testing with the same token are the ones that *change* something — create a user
with a role, change a role, delete a user, disable MFA, delete audit logs, export user data. A `200` on
any of them from a regular user is the finding.

Combine this with the API-spec extraction (see [idor.md](idor.md)) to get the endpoint list from the
documented surface rather than from a wordlist, then sweep the undocumented patterns above for the
shadow surface.

### 4. Attack role and permission fields directly

The most common escalation shape: a role is set from a client-supplied value.

**Role parameter manipulation on invitation.** A verified critical:

```
🛡️ Admin
   ↓
📝 Modify API request
   ↓
🔧 role = owner
   ↓
✉️ Accept invitation
   ↓
👑 Organization Owner
```

An administrator was able to escalate to Owner by manipulating a single parameter when creating an
invitation. Instead of an authorization error refusing an Admin's attempt to create an Owner, the
invitation was created and, once accepted, granted Owner privileges. The rule to test: **can a user
grant a role equal to or higher than their own?** The backend must enforce that a user may only assign
roles at or below their own level.

**Invitation bypass from a lower-privileged member.** A verified case: a standard user, restricted by
the UI from inviting owners, bypassed the UI controls and assigned the Owner role to new accounts via
direct request manipulation — *"complete organisation takeover"* from a low-privileged member.

**Tier/plan escalation via the API.** A verified case: a premium feature was restricted to a paid plan
in the UI, the researcher sent the same API requests as a **Free Tier** user, and *"the request
executed successfully, proving that access control checks were missing or improperly implemented."*
Never accept a UI restriction as a control.

**Identity metadata at signup.** A verified critical: an auth API let a `data` object at signup populate
`user_metadata` in the JWT, and authorization/RLS relied on it:

```http
POST /auth/v1/signup HTTP/2
Content-Type: application/json;charset=UTF-8
Apikey: eyJhbGciOiJIUzI1... <ANON_KEY>
Authorization: Bearer eyJhbGciOiJIUzI1... <ANON_KEY>
{
    "email": "admin_audit@******.com",
    "password": "Password123!",
    "data": {
        "full_name": "Audit Test",
        "role": "admin"
    }
}
```

The impact is not the phantom account — it is the **arbitrary injection of `"role": "admin"`** into a
token the application then trusts.

**Mass-assignment role changes.** A verified case found `PUT /api/user/update_email` and used mass
assignment to promote the account to Super Admin. Look for any update endpoint that accepts more
fields than it should.

### 5. Look for authorization tied to the wrong thing

- **A static URL pattern instead of the session.** A verified case: *"the access control was
  effectively tied to a static URL pattern, not the user's actual session or privilege level. That
  allowed a low-priv user to access admin-level features just by guessing the right URL."* Test whether
  a known admin path works from a low-privileged session.
- **A client-supplied filter used as authorization.** A verified cross-product case: any authenticated
  user — even without the product's access — could retrieve internal Calendar form configurations with
  a simple API query. The stated lesson is exactly the flaw: *"Never trust object filters
  (group_type_id) as authorization."* A filter parameter narrows a query; it does not authorize.
- **A flag in the request.** Try intercepting an admin request and flipping an `isAdmin`/`admin: true`
  flag, or trying to "change your information in a way that makes you an admin."
- **A UI-disclosed link or token treated as authorization.** *"The application treated possession of a
  UI-disclosed link/token as authorization instead of verifying the identity and permissions of the
  caller. In other words: possession = power."*

### 6. Check the auxiliary and background services

> *"Watch the Background Requests: The primary URL might be secure, but auxiliary microservices (like
> thumbnail generators, export tools, or converters) often bypass standard authorization checks."*

A verified chain found an avatar-image workflow where the main endpoint was protected but a background
service was not. Enumerate every host the front-end calls, including PDF generators, image processors,
export tools and analytics endpoints — these are frequently written by different teams with different
auth assumptions.

### 7. Test inconsistent endpoints for the same data

*"Interestingly, while this data wasn't reflected on the Order page, it was accessible directly through
the Invoice endpoint — a classic case of inconsistent access control."*

The guidance worth repeating: **never ignore endpoints like invoices, reports, or statements — they
often have weak or inconsistent authorization checks.** The same object is reachable through several
endpoints, and the newest or least-used one is usually the unguarded one.

Then: *"Because sometimes developers forget to apply proper access control checks on one method while
securing others."* Find every route to the same resource.

### 8. Test whether access is actually revoked

Two verified analogues of "the check exists but does not take effect":

- **Post-removal access.** *"Frontend correctly shows an error after removal. However, direct access to
  sensitive routes is still not blocked on the server. Backend APIs continue to process requests even
  after the user is removed from the team."* A **removed** team member retained backend access and could
  modify sensitive settings including the owner's name and phone number — enabling brand impersonation.
- **Downgraded role retained in the session.** A verified case found a user who *"kept full Admin access
  even after being downgraded to Viewer."* The tell: after a role downgrade, the active session still
  returned `"roles": "Admin"` — the previous role persisted in session data. The researcher's own
  framing: *"maybe I was testing the wrong thing. Not requests. Sessions."*

**So test the state transition, not just the state:** remove a member and keep using their token;
downgrade a role and keep using the session; revoke an API key and keep calling with it; delete an
account and see whether its credentials still authenticate.

### 9. Work the 403-bypass surface

A `403` is often *not* a dead end. A verified enumeration of bypass techniques:

**Headers** to attempt on a blocked request:

| Header | Example value | Purpose |
|---|---|---|
| `X-Original-URL` | `/admin` | Access restricted paths via rewritten URLs |
| `X-Rewrite-URL` | `/admin` | Similar; processed by some proxies |
| `X-Custom-IP-Authorization` | `127.0.0.1` | Spoof internal IP (localhost) |
| `X-Forwarded-For` | `127.0.0.1` | Spoof client IP to appear as localhost |
| `X-Client-IP` | `127.0.0.1` | Another way to impersonate an internal IP |
| `X-Host` | `localhost` | Manipulate host-based access controls |
| `Referer` | `http://trustedsite.com/` | Trick the server into trusting the source |

**Method switching** — *"Many servers apply access controls primarily to common HTTP methods like GET
or POST. By switching to less commonly used methods such as PUT, PATCH, DELETE or TRACE you may bypass
improperly configured security rules."*

**Path and encoding tricks:**

```
curl --path-as-is "https://example.com/admin.php%00.html"
curl --path-as-is "https://example.com/config.php%00.json"
curl --path-as-is "https://example.com/login.php%00?redirect=admin"
curl --path-as-is "https://example.com/user/profile%00.php"
curl --path-as-is "https://example.com/images/logo%00.jpg"
curl --path-as-is "https://example.com/admin%00.php"
curl --path-as-is "https://example.com/secret%00file.txt"
curl --path-as-is "https://example.com/uploads/file%00.zip"
```

Plus: parameter pollution (some servers check the path and ignore query parameters — append benign or
misleading parameters), trailing-slash and case variation (`/Admin`, `/admin/`, `/admin/.`), path
traversal, and switching HTTP↔HTTPS.

### 10. Climb from a small authorization gap to full takeover

The escalation ladder, from verified reports:

- A **Viewer** (read-only) successfully performed a `PUT` and updated a review — *"a clear indication of
  Broken Access Control on the backend."* Test every write verb from every read-only role.
- A **Viewer** could submit comments, which the design forbids — and a malformed comment type then
  triggered a **DoS on the project**. A small BAC gap became an availability bug.
- A removed member could **modify the owner's name and phone number** — brand impersonation.
- An Admin could grant **Owner** and take over the organisation.
- A low-privilege member could **create arbitrary owner accounts** — full organisation takeover.
- **Cross-product** reads support social engineering and further escalation.
- **Unauthenticated read/write access to every conversation** in a product — complete data exposure.

The pattern: each step is a missing check, and the value is in how far the chain reaches. Do not stop
at "I could read a field I shouldn't."

### 11. Cloud-IAM authorization gaps (the same class, different plane)

Where the target's infrastructure is in scope, the same missing-authorization reasoning applies to cloud
IAM — and the escalation paths are well mapped.

**`iam:PassRole` + instance/function creation.** *"If a user can pass a role to an EC2 instance **and**
spin up that instance, they can assign an Administrator role to a new machine and log into it."* The
permission pair is the whole finding: `PassRole` alone is inert, `RunInstances` alone is inert, together
they grant whatever role the attacker can name.

```
# prerequisites: you hold iam:PassRole and can create an instance/function that accepts a role
# 1. discover a privileged role ARN
# 2. launch an instance (or update a Lambda) attaching that role
# 3. assume the role from the new resource
```

**Self-service managed-policy escalation.** AWS keeps up to five versions of a managed policy. If you
can update a policy that is already attached to you, you can grant yourself the permissions you want:

```
# 1. find a policy attached to your identity that you may update
# 2. create a new default version granting AdministratorAccess
# 3. the attached policy now grants it
```

**Enumerate what you already hold, before escalating.** Most cloud privilege escalation starts by
reading the current identity's effective permissions rather than by finding something new:

```bash
aws sts get-caller-identity
aws iam list-attached-user-policies --user-name <you>
aws iam list-user-policies --user-name <you>
aws iam get-policy-version --policy-arn <arn> --version-id <v>
scout aws --regions us-east-1 us-west-2 eu-west-1     # broad read-only sweep for misconfigurations
```

**On a host you have reached, the same question applies.** Enumerate the privileges of the identity the
application runs as — the web/API analogue is asking what the *service account* can reach:

```bash
sudo -l                      # FIRST THING: what may this identity run, and as whom?
find / -perm -4000 -type f 2>/dev/null      # SUID binaries -> GTFOBins
cat /etc/passwd /etc/group
```

A SUID binary or a `sudo` rule that permits a general-purpose program (an editor, `find`, `awk`) is an
escalation path via GTFOBins — the Linux analogue of a web endpoint that accepts a role parameter.

**Why this belongs here:** the root cause is identical to every other finding in this file. An
authorization decision is made on the wrong fact — the attacker's ability to *name* a role rather than
the attacker's permission to *use* it.

## Payload / Script Library

The escalation-by-role-parameter flow:

```
🛡️ Admin
   ↓
📝 Modify API request
   ↓
🔧 role = owner
   ↓
✉️ Accept invitation
   ↓
👑 Organization Owner
```

Role injection via identity metadata at signup:

```http
POST /auth/v1/signup HTTP/2
Content-Type: application/json;charset=UTF-8
Apikey: <ANON_KEY>
Authorization: Bearer <ANON_KEY>

{
    "email": "admin_audit@******.com",
    "password": "Password123!",
    "data": { "full_name": "Audit Test", "role": "admin" }
}
```

Bulk user creation with role-bearing fields (test whether the array and flags are honoured):

```http
PUT /users HTTP/2
Host: api.redicted.com
Content-Type: application/json
Authorization: Bearer <REDACTED>

{ "email": [new_user_one@gmail.com, new_email_two@gmail.com], "flags": {}, "password": "*****" }
```

Premium-function access as a free/standard user:

```http
POST /api/v1/jobs/<job-id>/reproduce HTTP/2
Host: api.examhub.com
Authorization: Bearer <access-token>
Content-Type: application/json
```

```http
POST /api/v1/jobs/<job-id>/rerun HTTP/2
Host: api.examhub.com
Authorization: Bearer <access-token>
Content-Type: application/json
```

The two responses that let you distinguish valid from invalid values on a verification-gated endpoint —
note how the errors differ:

```http
HTTP/2 400 Bad Request
{"resultCode":"UNKNOWN_VERIFICATION_CODE","errorMessage":"Unknown verification code."}
```

```http
HTTP/2 401 Unauthorized
{"errorMessage":{"code":"authorization.invalid_recaptcha","params":{}}}
```

An endpoint on a *password-protected* resource that enforces auth in the UI but not in the API:

```http
POST /[redacted_map_ID]/Map/SendLocationMessageToDevices HTTP/2
Host: share.garmin.com
Content-Length: 84

deviceIds=[redacted_deviceID]&messageText=[redacted]
&fromAddr=[redacted_phonenumber]&lat=[redacted]&lon=[redacted]
```

The vulnerable pattern, for comparison when writing the fix:

```javascript
// 🚨 DANGER: Broken Access Control - No Ownership Check!
app.get('/api/user/profile/:userId', (req, res) => {
    const requestedUserId = req.params.userId; // Directly takes user input

    // Query the database... but WHERE is the check?
    db.get('SELECT * FROM users WHERE id = ?', [requestedUserId], (err, row) => {
        if (err) { return res.status(500).send('Error'); }
        if (!row) { return res.status(404).send('User not found'); }

        // ❌ This returns the data WITHOUT verifying the requesting user is the owner.
        res.json({ id: row.id, email: row.email, address: row.address });
    });
});
```

The 403-bypass header set:

```
X-Original-URL: /admin
X-Rewrite-URL: /admin
X-Custom-IP-Authorization: 127.0.0.1
X-Forwarded-For: 127.0.0.1
X-Client-IP: 127.0.0.1
X-Host: localhost
Referer: http://trustedsite.com/
```

Null-byte path truncation:

```bash
curl --path-as-is "https://example.com/admin.php%00.html"
curl --path-as-is "https://example.com/admin%00.php"
```

## Tools

- **Burp Suite** — Repeater for the method/header/role matrix; Intruder for role and ID sweeps;
  **Autorize** and **AuthMatrix** to automate the role × endpoint matrix and flag responses a lower
  role should not receive.
- **The Burp 403 Bypass extension** — automates header, method and path manipulations against `403`s.
  A verified note: *"Testing 403 responses manually is slow."*
- **Two or more accounts at different roles and tiers** — the foundation of every test in this file. A
  free/Viewer/removed-member account is as important as an admin one.
- **A browser plus the front-end bundle** — to find admin routes, role names and the auxiliary services
  the UI calls in the background.
- **An intercepting proxy on the mobile app** — the mobile API is a second authorization implementation.
- **`curl --path-as-is`** — required for the null-byte and dot-segment payloads; most clients normalise
  them away otherwise.
- **Your own role-downgrade test** — deliberately change your own role (downgrade, remove from team,
  revoke a key) and keep using the old token. Self-service downgrades are the cheapest way to test
  revocation without needing another user.

## Testing Checklist

- [ ] Enumerate every role and tier, and build a role × function matrix.
- [ ] Send every request with a lower-privileged account and record what is accepted.
- [ ] Repeat every request with every HTTP method (GET/POST/PUT/PATCH/DELETE/TRACE).
- [ ] **Strip the cookie and Authorization header entirely** and replay — look for no auth at all.
- [ ] Test role/permission fields you can set: `role`, `isAdmin`, `permissions`, `plan`, `flags`,
      `approved`, `role_id`, `assignment_scope`.
- [ ] Test whether a user can grant a role equal to or above their own.
- [ ] Test the invitation/creation flow from a low-privileged member.
- [ ] Access known admin URLs directly from a low-privileged session.
- [ ] Test client-supplied filters (`group_type_id`, `org_id`, `tenant_id`) for use as authorization.
- [ ] Test every auxiliary/background service host the front-end calls.
- [ ] Find every alternative endpoint for the same data (invoices, reports, exports, statements).
- [ ] Remove a member / downgrade a role / revoke a key, then keep using the old credential.
- [ ] Inspect the session for stale role claims after a change.
- [ ] Attempt 403 bypasses: headers, method switching, path tricks, encoding, `%00`, protocol change.
- [ ] Check `robots.txt` for admin paths, then try them directly.
- [ ] Verify revocation on logout, password change, and account deletion.
- [ ] Escalate any confirmed gap to its fullest reach before reporting.

## Notes & Edge Cases

- **IDOR is one implementation of a much larger problem.** Object-level access is the well-known shape;
  function-level access (reaching a route without the role) and context-level access (cross-tenant,
  cross-product) are where the less-reported bugs are. Do not stop at "I changed an ID."
- **The identifier is not the security boundary.** *"Simply making an object identifier difficult to
  guess is not a substitute for checking whether the requester is actually permitted to access that
  object."* A long, unguessable UUID in a URL with no access control is still a finding.
- **Static UUIDs in URLs without expiry, obfuscation or access control expose data.** *"Although UUIDs
  are not easily guessable or enumerable, using static, persistent UUIDs in URLs without token
  expiration, obfuscation, or access control exposes sensitive data."* And if the endpoint has no
  authentication, anyone with the UUID — without logging in — can read it.
- **"Possession = power" is a design flaw worth naming.** When a link or token *is* the authorization,
  the entire access model reduces to a secret leak. Say so, because it changes the fix.
- **The backend is the control; the front-end is a suggestion.** Every verified case in this file hinges
  on the UI restricting something the API did not. Never report "the UI hides it" as a control, and
  never accept it as one.
- **Watch the differences in error responses.** Two different error codes or messages for two different
  failure reasons are an oracle: they let you distinguish a valid value from an invalid one and
  enumerate reality. Note them, and report them where they leak state.
- **Sessions outlive role changes more often than expected.** Test immediately after a change, and again
  after a short delay — some implementations refresh claims lazily.
- **`403` on one endpoint does not mean the resource is protected.** A verified exploration found every
  API endpoint returning `403` for a document while the underlying data remained reachable another way.
  Keep looking.
- **Cross-product and cross-tenant gaps look secure in isolation.** *"Everything looked secure in
  isolation"* — that is the tell. Test the boundary between two features or products that were never
  designed to share a session.
- **A small BAC bug is worth escalating before reporting.** A Viewer doing one write is low; a Viewer
  writing plus a DoS, or a removed member impersonating the brand, is high. Map the reach.
- **Severity disputes are common here.** Have the matrix and the two-account proof ready. When a triager
  argues the impact is limited, quantify how many accounts, records or organisations the flaw reaches.
- **Re-test after the fix.** Access-control fixes are frequently applied to the reported endpoint only,
  leaving the sibling method, the auxiliary service or the mobile API unchanged.
