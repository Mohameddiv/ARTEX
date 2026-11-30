---
name: bb-idor
description: "Object-level authz (BOLA): identifier swaps, two-account method, tenant leaks."
---

# IDOR — Bug Bounty Skill

## Overview

Insecure Direct Object Reference — BOLA (Broken Object Level Authorization) in API vocabulary — is an
access-control failure where the application identifies an object using a client-supplied identifier
but never verifies that the requester is entitled to that object. The server authenticates *who you
are*, then trusts *what you asked for*.

This is a missing authorization check, not a missing input filter. That distinction drives the whole
methodology: there is no payload to bypass, only a question to ask of every object reference —
**would this work if the ID belonged to someone else?**

**The identifier is not the security boundary.** Making an object identifier hard to guess is not a
substitute for checking whether the requester may access that object. A UUID that "cannot be
guessed" is still an IDOR when its ownership is never validated — and the UUID is often recoverable
from somewhere else in the application anyway.

Where IDOR appears:

- REST path segments and query parameters carrying numeric IDs, UUIDs, slugs or hashes.
- Request bodies (JSON, form-encoded) containing `userId`, `accountId`, `orderId`, `tenantId`.
- GraphQL arguments, including nested and batch operations.
- File and document identifiers in download, export and delete endpoints.
- Cookies — identifiers stored client-side and trusted on subsequent requests.
- Indirect references the application resolves itself — a "profile" endpoint mapping an ID to a
  record, or a redirect that fetches the object server-side.

### Sub-types worth naming

- **Object-ID based** vs **user-ID based** — `invoiceID=1` accesses a record; `userId=1` accesses an
  identity. The second is frequently the escalation path.
- **Horizontal** — same privilege level, different user (`user 100` reading `user 200`'s data). This
  is the classic IDOR.
- **Vertical** — a lower-privileged user reaching a higher-privileged function by changing an ID
  (reaching an admin's object, or editing a role field).
- **Primary** — the access control lives in one system that simply fails to check.
- **Secondary** — multiple systems each handle access control and the authorization context is not
  passed to the downstream system, so the second system trusts the request blindly.
- **Multi-tenancy / cross-tenant** — one server, many clients. Accessing another tenant's data is the
  most business-dangerous form, carrying legal and reputational weight as well as technical severity.

Impact runs from PII disclosure (read) to account takeover (write). The most valuable escalation is
turning a read-only object reference into a **credential-changing or role-changing write against
another user's account**.

## Techniques & Methodology

### 1. Create two accounts and compare identifiers

The canonical setup. Register two accounts and inspect the identifiers the application assigns.

- Sequential numeric IDs are the strongest signal: every other object is guessable, and — critically —
  you can *prove* access to a specific victim's object rather than inferring it.
- If IDs are UUIDs, note them anyway; the value is not in guessing but in finding where else the same
  UUID appears.
- Note the IDs of both accounts and use one as attacker, one as victim.

### 2. Intercept a request that references your own object

Find a feature that acts on something you own — update profile, view order, download invoice, delete
item — and capture it in the proxy. Examine **every** identifier in the request: path segment, query
parameter, body field, and **cookies**. Applications routinely validate the obvious one and forget
another.

The Burp workflow that finds every candidate: **Proxy → HTTP History → right-click → "Find
references"**, searching for each identifier-shaped name:

```
id=
user_id=
uid=
account_id=
order_id=
invoice_id=
doc_id=
file_id=
post_id=
comment_id=
tenant_id=
clinic_id=
organizationId=
```

### 3. Swap the identifier while keeping your own session

Replace your ID with the other account's ID while keeping **your own** session cookie and CSRF token.
The request is fully authenticated as you, but names someone else's object. Prioritise methods that
change state, since writes yield the highest impact.

If the response is also returned, you can confirm the victim's data directly rather than inferring
success from a status code. Duplicate records are a frequent benefit — if your change created a
second copy, you have proof either way.

### 4. Probe every identifier, not just the primary one

- Change one ID at a time and observe which one governs access.
- Where several IDs appear (e.g. `category_id`, `user_id` and `customer_id` in one request), test each
  independently and in combination — mismatches reveal which check is missing.
- Test the same object through different endpoints: the UI may gate a read while a mobile, legacy or
  internal API for the same object does not.

A verified case: a request carried `category_id`, `user_id` and `customer_id` together; changing the
identifier that was *not* the obvious one produced the unauthorised access.

### 5. Test every HTTP method against the same ID

Most hunters test IDOR by editing IDs in GET requests. Test the same endpoint with POST, PUT, PATCH and
DELETE too. Method-level authorization gaps are extremely common: a GET that is properly authorised
does not mean the corresponding PUT or DELETE is.

A verified case found **three** separate issues in a single request by changing only the method — an
IDOR, a broken access control issue, and a race condition.

### 6. Break the ownership check, not the identifier

When swapping an ID fails, the check may be elsewhere. Try:

- **Remove the ownership-scoping parameter** entirely and see whether the object is returned.
- **Add a second copy of the identifier** — parameter pollution. A verified technique: adding an
  additional `user_id=` value to a cookie produced `user_id=attacker&user_id=victim`, and because the
  application's parser preferred the *later* value, the victim's data was returned and the checks were
  bypassed.
- **Send the request with a different `Content-Type`** so it is routed to a handler that skips the
  check.
- **Strip every auth header and cookie** and resend. This is the highest-value negative test in the
  whole class: a verified case found that an IDOR attempt "failed" not because ownership was enforced
  but because a valid session happened to match a conversation the attacker already had access to —
  and when the request was sent with **no Authorization header and no session cookie at all**, it
  still succeeded with full data. The endpoint performed no authentication check whatsoever.
  Distinguish "the ownership check held" from "no check exists" before moving on.

### 7. Chase UUIDs through the application

Do not treat a UUID as unexploitable. Test UUIDs specifically, because developers assume they are
unguessable. The UUID of an object is frequently returned elsewhere in the application — in a download
link, a redirect URL, a WebSocket handshake, an email, a JSON response for a sibling object. Replay
that UUID against the endpoint that matters.

A verified pattern: creating a post returned both the new `post_id` and the `author_id` of the
creator. That leaked `author_id` is a usable object reference for any endpoint keyed on user ID:

```
POST /api/create-post
{
  "post_id": "550e8400-e29b-41d4-a716-446655440000",
  "author_id": "7c9e6679-7425-40de-944b-e07fc1f90ae7"   <- LEAKED
}

GET /api/user/profile?user_id=7c9e6679-7425-40de-944b-e07fc1f90ae7
```

An unauthenticated IDOR on a UUID endpoint is also possible: a verified case exposed any user's KYC
session and PII with only a valid UUID and **no login at all**, because the endpoint had no
authentication, no session validation and no access control.

### 8. Test combinations, not single values

When two identifiers appear together, Burp Intruder across the matrix of positions will find the
combination that leaks:

```
Position 1: user_id=§100§
Position 2: message_id=§456§

user_id=100, message_id=456    (yours, works)
user_id=100, message_id=457    (someone else's -> works = IDOR)
user_id=200, message_id=456
```

### 9. Enumerate at scale when IDs are guessable

With sequential IDs, a range sweep turns one IDOR into a mass data exposure. Watch for length
differences to distinguish records that exist from those that do not, and for a rate limit — a
verified case used Burp Intruder to brute-force a card ID with no rate limiting on the endpoint at all.

```bash
# sweep a numeric range with your own token; keep the 200s
ffuf -u "https://target.tld/api/v1/users/FUZZ/profile" \
  -w <(seq 1 500) \
  -H "Authorization: $TOKEN_A" \
  -mc 200 -t 10 -rate 20 \
  -o valid-users.json -of json
```

The `<(seq 1 500)` process substitution generates the wordlist inline — no file needed for a quick
range test. Keep `-rate` low enough that you are demonstrating the flaw rather than hammering the
service.

**Build the test list from the API specification.** Rather than guessing which endpoints take
identifiers, extract every path/query parameter from the OpenAPI document — the spec enumerates the
attack surface precisely:

```bash
curl -s https://target.tld/api/docs/swagger.json | python3 -m json.tool
```

```bash
curl -s https://target.tld/api/docs/swagger.json | \
  python3 -c "
import json, sys
spec = json.load(sys.stdin)
for path, methods in spec.get('paths', {}).items():
    for method, details in methods.items():
        if method in ('get','post','put','patch','delete'):
            params = [p['name'] for p in details.get('parameters',[]) if p.get('in') in ('path','query')]
            if params:
                print(f'{method.upper()} {path} -> params: {params}')
"
```

That gives you the full list of identifier-bearing operations to test with the two-account swap.

**Two-token automation at scale.** Automate the differential across the whole extracted list, using
each account to identify its own objects and then crossing them. Record the response status and length
for each combination so the pass/fail signal is visible in the output rather than judged by eye.

### 10. Escalate to account takeover

The chain to look for: an IDOR that exposes an **email**, combined with an IDOR that lets you **write**
to the account. A verified case found two related IDORs sharing the same six-digit ID — one let you
change another user's password (useless alone, because you did not know the victim's email and did not
know the old password), and a second leaked customer records *including the email*. Together they
completed the chain.

Other escalation routes:

- An IDOR on a profile-update endpoint that accepts the `CurrentUserBE.Email` parameter — changing it
  re-points the victim's account at an address you control. A verified case confirmed the victim's
  email was changed this way, which is an account-takeover primitive on its own.
- An IDOR into privilege/role fields, letting you grant yourself a role in a target organisation.
- An IDOR combined with stored XSS: overwrite other users' content with a persistent payload, wait for
  victims to view it, and exfiltrate their sessions for mass account takeover.

### 11. Do not stop at the first finding — audit the whole model

Finding a simple IDOR is easy; understanding an application's entire access-control model is not. Once
one IDOR is confirmed on a feature, test the sibling features. A verified engagement produced "5
IDORs — users, admins, developers, companies" across a single application, and another produced six
reports (one information disclosure covering all URLs, plus five BAC/IDOR findings) from one company.
Every object reference in an API is a potential authorization decision.

## Payload / Script Library

Baseline swap, keeping your session:

```http
# as yourself
GET /api/orders/view?order_id=67219 HTTP/2
Cookie: session=<YOUR_SESSION>
```

```http
# same session, victim's object
GET /api/orders/view?order_id=67218 HTTP/2
Cookie: session=<YOUR_SESSION>
```

Multiple identifiers in one request — test each independently:

```
GET /[REDACTED]?
    category_id=[CATEGORY_ID]&
    user_id=[USER_IDENTIFIER]&
    customer_id=[MY_CUSTOMER_ID]
```

Cookie parameter pollution (the later value wins in the application's parser):

```
# attempt 1 (fails): replace the value
user_id=<VICTIM>

# attempt 2 (succeeds): append a second parameter
Cookie: sessionid=...; userid=<ATTACKER>; userid=<VICTIM>; ...
```

Nested resource paths where either segment may be unchecked:

```
GET /marketplace/users/{user_id}/accounts/{account_id}/workspaces
GET /api/v2/managers/12345?userId=[VICTIM_ID]
GET /api/message?user_id=100&message_id=456
```

Blind IDOR on a delete, verified by logging into the victim account:

```http
# Logged in as user 100
DELETE /api/photos/delete
{"photo_id": "456"}        # This is user 200's photo

# Check by logging in as user 200
# Is photo 456 gone? -> Blind IDOR confirmed
```

Write-based IDOR against a victim's account settings:

```
We tried to test IDOR on this function by modifying the value of
"CurrentUserBE.Email" parameter. After confirming the verification sent to
the email, we found that the victim's email was changed.
```

BOLA via an import or bulk feature (a write disguised as a convenience function):

```http
# As an admin, add a user through the import feature, intercept the request,
# and replace the admin session token with a lower-privileged user's.
# The import succeeds -> BOLA/IDOR at minimum.
```

Intruder matrix across two identifier positions:

```
Position 1: user_id=§100§
Position 2: message_id=§456§

Test all combinations:
user_id=100, message_id=456
user_id=100, message_id=457
user_id=200, message_id=456
...
```

**Triage the identifier type before investing.** The format of the ID tells you which test to run first:

```
Sequential numeric ID   -> iterate a range; high chance of IDOR
UUID/GUID               -> check whether it is v1 (time-based, predictable) or v4 (random)
                           and hunt for the same UUID elsewhere in the app
Base64 encoded          -> decode it, modify the decoded value, re-encode
Hash / slug             -> look for the same value in other responses
```

The Base64 case is the one most often dismissed: an "opaque" token that decodes to a plain numeric ID
with no ownership check is an ordinary IDOR.

**Automating the sweep.** A script that iterates a range with your own session while a second account's
token confirms the boundary is faster and more reproducible than clicking through Intruder. The shape
that matters is two tokens and an ID loop:

```python
import requests

BASE_URL = "https://target-api.example.com/api/v1"

# two real accounts: act as A, prove against B
user_a_token = "Bearer <ACCOUNT_A_JWT>"       # the attacker's session
user_b_token = "Bearer <ACCOUNT_B_JWT>"       # the victim's, used only to verify

headers_a = {"Authorization": user_a_token}
headers_b = {"Authorization": user_b_token}

# A's own object, then A naming B's object with A's session
r_self = requests.get(f"{BASE_URL}/documents/<A_OBJECT_ID>", headers=headers_a)
r_other = requests.get(f"{BASE_URL}/documents/<B_OBJECT_ID>", headers=headers_a)

assert r_self.status_code == 200
assert r_other.status_code == 200        # A read B's object -> IDOR
```

For a sequential range, replace the single other-ID request with a loop over the range and keep the
responses that are distinguishable from the "not found" case (by status, length, or a marker field).
Stop as soon as you can prove the boundary — a mass sweep pulls other users' records, which is a scope
risk, not a stronger report.

The two-account differential, as a procedure:

```
1. Logged in as Attacker (user_id=100):
   Create object -> Note its ID
2. Logged in as Victim (user_id=200):
   Create object -> Note its ID
3. Logged in as Attacker again:
   Request the victim's object ID with your own session
4. Confirm the returned data belongs to the victim, not you
```

## Tools

- **Burp Suite** — the primary tool. `HTTP history` plus right-click **"Find references"** to locate
  every use of an identifier; `Repeater` for the swap; `Intruder` for identifier ranges and the
  multi-position matrix.
- **Two accounts** (ideally on the same tenant, plus a second tenant if one exists) — the only way to
  prove horizontal and cross-tenant access.
- **Authorize / AuthMatrix** (Burp extensions) — build a matrix of endpoints × roles and flag cells
  that return data to a role that should not have it. Efficient for auditing a whole model rather than
  one endpoint.
- **A browser with a second profile** — to confirm the change landed in the victim's session, which is
  how you verify a blind write IDOR.
- **Your proxy history, grepped for identifier names** — the `id=`, `user_id=`, `account_id=`,
  `tenant_id=` vocabulary above.
- **A UUID/ID extractor over archived and live responses** — to harvest identifiers leaked elsewhere.

## Testing Checklist

- [ ] Create two accounts (and a second tenant if available) and record their IDs.
- [ ] Grep proxy history for every identifier-shaped parameter name.
- [ ] For each object-reference endpoint, swap the ID while keeping your own session.
- [ ] Test every identifier in a multi-ID request independently and in combination.
- [ ] Test cookie-stored identifiers, including parameter pollution (append rather than replace).
- [ ] Test POST/PUT/PATCH/DELETE, not just GET, against the same resource.
- [ ] Test the same object through mobile/legacy/internal API variants.
- [ ] Remove the ownership-scoping parameter and see whether the object is still returned.
- [ ] Strip **all** auth headers and cookies and resend — distinguish "ownership enforced" from "no
      authentication at all".
- [ ] Chase every UUID found anywhere in the app against ID-keyed endpoints.
- [ ] Test unauthenticated access on UUID endpoints (no login at all).
- [ ] Sweep sequential ID ranges and use length differences to find live records.
- [ ] Test write/delete operations for blind IDOR and confirm from the victim account.
- [ ] Look for leaked emails, then pair with a write IDOR for the takeover chain.
- [ ] Test role/privilege fields for vertical escalation.
- [ ] Once one IDOR is found, audit the sibling features of the same app.

## Notes & Edge Cases

- **A swapped ID returning `403` may still be a finding elsewhere.** Try removing the parameter, adding
  a duplicate, changing the method, or using a different endpoint for the same object.
- **Distinguish "the check held" from "there is no check."** This is the most valuable habit in the
  class and the most commonly missed. A failed IDOR attempt may mean the endpoint happened to return
  your own data regardless of the ID you supplied. Send the request with no credentials at all to
  establish which situation you are in — a verified case discovered a completely unauthenticated
  endpoint this way after an IDOR attempt "failed".
- **UUIDs are not a security control.** The bug is not that UUIDs are guessable; it is that ownership
  of a referenced UUID is never validated. And the UUID is usually obtainable from a sibling response.
- **An IDOR that changes a password is not necessarily exploitable.** Without the victim's email and
  without the old password, a password-change IDOR can be unusable. Do not report it as account
  takeover — find the companion IDOR that leaks the missing field, and then report the chain.
- **Not every authorization bug is an IDOR.** Access control failures that involve no other user's
  object (reaching a function you lack the role for, or a state change with no object at all) are BAC
  findings. Describing them as IDOR puts the report in the wrong category and can invite a dispute.
- **Same identifier, different severity depending on the object.** An IDOR on `order_id` is PII
  disclosure; the identical flaw on `organizationId` is cross-tenant billing access. Judge by the
  object, not by the pattern.
- **Multi-tenancy IDOR carries consequences beyond the technical.** Cross-client access in a shared
  environment implies data leaks, unauthorised actions, and potentially corporate espionage. Say so in
  the impact statement — it changes how the program prioritises the fix.
- **Duplicates are common on obvious endpoints.** If an IDOR is behind an endpoint every scanner
  touches, expect duplicate. Look for an independent path, or escalate the impact until it stands on
  its own.
- **Rate limits change what is reportable.** An IDOR that requires brute-forcing a large space may be
  downgraded or closed as informational if no rate limit issue exists. Note whether enumeration is
  practical.
- **Sweeping real user data is a scope risk.** Enumerating sequential IDs pulls real users' records.
  Stop at the minimum proof, and use your own two accounts wherever possible.
- **Watch for the ID you did not change.** The most common miss is the second identifier in the body
  while you focus on the one in the path. Read the whole request.
