---
name: bb-business-logic
description: "Workflow abuse: price, coupon and step-skipping flaws, refund invariants."
---

# Business Logic — Bug Bounty Skill

## Overview

A business logic flaw is a way of using an application's *legitimate* processing flow that produces a
negative consequence for the organisation. The code works as written; the design is wrong. Nothing
crashes, no payload is rejected, no error appears — the application does exactly what it was told,
and the result is that you get something you should not.

This is the defining characteristic and the reason these bugs are missed:

> *Unlike technical bugs (buffer overflow, SQL injection), they happen because the application's logic
> — the rules that define what users can do — is wrong or inconsistent.*

Most hunters learn XSS, SQLi and SSRF — things with a payload. You paste something weird into a box and
something breaks. Business logic is the opposite: **you don't paste anything weird.** You use the app
normally — except you skip a step, repeat a step too fast, change who you're pretending to be, or add a
field the UI never showed you. No payload. No alert box. Just a rule that was supposed to hold, and
didn't.

The golden question, contrasted with SSRF's "who makes this request?":

> **"What was the rule supposed to be, and what happens if I break just that rule?"**

Why automated tools cannot find these: a scanner lacks the application's context and cannot
differentiate a legitimate user from a business-logic abuser. It has no model of intent.

### Where the rules live

Every limit, price, entitlement, uniqueness constraint and workflow step is a rule:

- **Entitlements** — plan tiers, feature gates, member/seat limits, quota, project counts.
- **Money** — cart totals, discounts, coupons, currency, quantity, fractional or negative amounts.
- **Verification** — email/phone confirmation, OTP, identity checks, trial eligibility.
- **Workflow order** — steps that must happen in sequence, states that must not be reachable.
- **Uniqueness** — one account per email, one vote per user, one trial per identity.

### The two structural root causes to look for

1. **The client enforces the rule and the server does not.** A verified case: premium (Pro/Enterprise)
   features were unlocked by manipulating HTML elements in the browser with Developer Tools, because
   feature restrictions existed only in the UI and were never validated at the backend. Any constraint
   you can see in the front-end is a candidate — remove it and see whether the server agrees.
2. **The server enforces the rule *per request* instead of over the aggregate.** A verified case:
   instead of validating duplicates in a cart payload, the backend *summed the quantities*, letting a
   purchase limit be bypassed by listing the same product twice. The application behaved correctly
   technically — each entry was processed independently — while failing the intended business rule.

## Techniques & Methodology

### 1. Start with business logic, not payloads

*"Whenever I approach a new program, I don't start with payloads — I start with business logic."* Read
the product's own copy first: the pricing page, the plan comparison, the FAQ, the terms. Every sentence
about what a user "can" or "cannot" do is a rule you can test.

### 2. Write down the intended rules as assumptions, then attack each one

The most productive methodology, from a verified engagement: *"I grabbed a piece of paper and started
listing assumptions based on the intended business logic of the feature."*

For a voting feature, the researcher wrote:

- A single user should only be able to cast **one** vote.
- When privacy settings are configured, only **authorized** users should access or interact with the poll.
- An authorized user should only vote according to the **selected poll mode**.

Then each assumption was tested independently, which surfaced three separate vulnerabilities (an access
control issue, an information leakage, and a race condition enabling double voting) **in the same
request, changing only the method**. Listing assumptions on paper is what converts a vague "logic bugs
are everywhere" into a test plan.

### 3. Attack the money path

The highest-density area for logic flaws, and the easiest to prove impact on:

- **Quantity manipulation** — negative quantities (a verified case: an error from the server on negative
  numbers, revealing that validation existed for fractions but not for negatives), fractional
  quantities (`0.5` items at a 50% reduced price), and integer overflow.
- **Duplicate line items.** The verified aggregate flaw:
  ```
  # single entry (limit respected)
  {"lines":[{"id":"ITEM_ID","product_sku":"SKU_ID","quantity":10,"isMaxDiscountedReached":false}]}

  # same SKU twice -> limits bypassed
  {"lines":[{"id":"ITEM_ID","product_sku":"SKU_ID","quantity":10,"isMaxDiscountedReached":false},
            {"id":"ITEM_ID","product_sku":"SKU_ID","quantity":10,"isMaxDiscountedReached":false}]}
  ```
  The backend does not validate the **total quantity per SKU**; it aggregates entries after processing
  them individually.
- **Currency swapping.** A verified case manipulated the currency field in the order request, changing
  it from the local currency to USD, and paid less for the order.
- **Price and discount fields the client controls** — any `price`, `amount`, `discount`,
  `isMaxDiscountedReached`, `isEmployee`, or `isCorporate` the client supplies. Test each: an
  `isEmployee`/`isCorporate` flag is worth reaching for precisely because it sometimes yields a discount.
- **Payment-provider test cards.** A verified case purchased a premium subscription using the standard
  test card `4242 4242 4242 4242`, an arbitrary future expiry and a random CVV — the application
  accepted it and granted premium. Always check whether the test/sandbox provider path is live in
  production.
- **Subscription ID tampering.** A verified pattern: a payment-init endpoint took a `subscriptionId`
  (e.g. `25`), and substituting a different plan's ID (`1041`) produced a **hidden subscription** —
  a $850 plan with a $0 balance and premium access. The lesson is not just "change the ID" but that a
  mismatch between *what was paid for* and *what was granted* is the flaw.

### 4. Attack registration and entitlements with mass assignment

Registration and profile endpoints accept more fields than the UI sends. A verified set against a single
`/api/v1/register` endpoint:

```http
POST /api/v1/register
{"username":"freeloader","email":"free@example.com","plan":"pro","password":"Password1!"}

POST /api/v1/register
{"username":"freeloader","email":"free@example.com","subscription_id":9999,"password":"Password1!"}

POST /api/v1/register
{"username":"freeloader","email":"free@example.com","is_premium":true,"password":"Password1!"}

POST /api/v1/register
{"username":"freeloader","email":"free@example.com","trial_ends_at":"2050-01-01T00:00:00Z","password":"Password1!"}
```

Read the API documentation and the JS bundle for the field names the backend actually accepts, then
add them to a request the UI does not send. Entitlement, role, verification and expiry fields are the
ones that matter (`role`, `isAdmin`, `isVerified`, `is_premium`, `plan`, `trial_ends_at`, `credits`,
`balance`, `owner`).

### 5. Bypass limits by finding the aggregate rule

Where a limit exists, ask how it is counted:

- **Count only at acceptance, not at creation.** A verified case on an invite system: the member count
  did not increase until the invitee accepted, so you could send 10 invitations and then have all 10
  accepted.
- **Per-call rather than per-account.** *"Free plan users could create endless projects, completely
  ignoring the limits set by the platform."*
- **Per-session rather than per-identity.** Logging out and back in, or using a second session, resets
  the count.
- **Per-endpoint rather than per-feature.** A limit enforced on one endpoint but not on the mobile or
  legacy endpoint that performs the same action.
- **Skipped step in a workflow.** The feature is gated in the UI but the API call succeeds without the
  plan check — a verified case invited members and accessed premium features by sending the API call
  directly with a no-plan user's session token.

### 6. Abuse trial and verification semantics

- **Trial farming via email change.** A verified case: changing the account email granted a **new
  30-day trial** to the new address while the original user permanently lost their entitlement —
  enabling unlimited free trials and locking legitimate users out of theirs.
- **Trial re-entry.** Cancel and re-register, or change a field, to re-qualify.
- **Verification without owning the address.** A verified case confirmed any email address without
  owning it — *"a logic flaw in email verification that let me confirm any email address without
  owning it."*
- **OTP verification bypassed by a captured success response.** A verified finding: replaying a single
  captured *success* response let the attacker bypass OTP verification indefinitely. Where the client
  trusts the response rather than the server enforcing state, replay is enough.
- **Response manipulation.** *"Don't Trust the Response"* — a verified case bypassed an entire
  subscription system by manipulating the response the client acted on, because the enforcement lived
  client-side. Where a client decides entitlement from a response, changing that response changes the
  entitlement.

### 7. Break the workflow order

Map the intended state machine, then reach states out of order:

- Skip a step (create without verifying).
- Repeat a step (double acceptance, duplicate submission).
- Reach a terminal state directly (delete before shipping).
- Perform a privileged action at a moment it should be blocked.

A verified escalation: a **privilege escalation that let a researcher reduce an Owner's privileges to
View Only** — found through standard business-logic testing on the role-management flow.

**Skip a step by calling the endpoint that follows it.** The most direct test of a linear flow is to
request the *last* step directly, holding a session that never completed the middle ones:

```python
import requests

# Step 1: /cart  ->  Step 2: /shipping  ->  Step 3: /payment  ->  Step 4: /download
# Attack: skip steps 2 and 3, request step 4 directly
SESSION = requests.Session()
SESSION.headers["Authorization"] = "Bearer <TOKEN>"

r = SESSION.get("https://target.tld/download/<ORDER_ID>")
print(r.status_code, len(r.text))     # 200 -> the flow was bypassed
```

The same shape covers email verification, account approval, KYC and onboarding: register, then call the
post-verification endpoint with the unverified token.

```bash
# instead of: register -> verify email -> access dashboard
curl -s -H "Authorization: Bearer $UNVERIFIED_TOKEN" \
  "https://target.example.com/api/dashboard"
```

**Self-referral and self-invitation.** A referral, invite or credits feature usually pays the referrer
for a *new* identity. Test whether you can be both parties:

```bash
curl -s -X POST -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"referral_email": "myown@email.com"}' \
  "https://target.example.com/api/referral"
```

The same test applies to inviting yourself to a workspace (seat/credit farming), referring your own
alias (`you+1@mail`), and accepting your own invitation. The rule being broken is "the referrer and the
referred must be different identities" — check whether the backend compares anything at all.

### 8. Treat nothing as "too simple to be vulnerable"

> *"Many bug hunters might skip this flow, thinking it's too simple to be vulnerable. But that
> simplicity made it easy to overlook — and devastating if exploited."*

A verified finding came from changing **letters from lowercase to uppercase only** — a case-sensitivity
mismatch in an organisation-slug change request. Another from an OTP flow that "looked" hardened. If a
flow feels trivial, that is often why nobody has tested it.

### 9. Do not trust the front-end's data model

> *"Modern front-end applications often fetch full data objects from the backend and filter/render only
> specific parts for the end-user. However, returning raw backend data model fields directly to the
> client can lead to sensitive business logic exposure."*

Read the full response of a "small" endpoint — the fields the UI ignores may include entitlement flags,
internal costs, other users' identifiers, or the server's own validation rules. An AI-powered query API
leaking its internal prompt (schema, column constraints, filtering rules) is the same class of exposure
in a modern wrapper.

## Payload / Script Library

Duplicate-line-item aggregate bypass:

```json
{"lines":[{"id":"ITEM_ID","product_sku":"SKU_ID","quantity":2,"isMaxDiscountedReached":false}]}
```

```json
{"lines":[{"id":"ITEM_ID","product_sku":"SKU_ID","quantity":2,"isMaxDiscountedReached":false},
          {"id":"ITEM_ID","product_sku":"SKU_ID","quantity":2,"isMaxDiscountedReached":false}]}
```

Mass-assignment field injection against a registration endpoint:

```json
{"username":"freeloader","email":"free@example.com","plan":"pro","password":"Password1!"}
{"username":"freeloader","email":"free@example.com","subscription_id":9999,"password":"Password1!"}
{"username":"freeloader","email":"free@example.com","is_premium":true,"password":"Password1!"}
{"username":"freeloader","email":"free@example.com","trial_ends_at":"2050-01-01T00:00:00Z","password":"Password1!"}
```

Subscription-ID tampering against a payment-init endpoint:

```http
POST /en/user/billing/payment/stripe/init HTTP/2
Content-Type: application/x-www-form-urlencoded

subscriptionId=25
```

```
# substitute another plan's id
subscriptionId=1041
```

The resulting state mismatch:

```
Payment fails
      ↓
No subscription
```

```
Hidden subscription
      ↓
$850 plan
      ↓
$0 balance
      ↓
 Premium access
```

Quantity and price edge values to try on any cart or order API:

```
quantity=1
quantity=0
quantity=-1
quantity=-100
quantity=0.5
quantity=1e3
quantity=999999999
price=0
amount=0.01
discount=100
currency=USD          # vs the local currency
isMaxDiscountedReached=false
isEmployee=true
isCorporate=true
```

Test-card payment (proves a sandbox path is live in production):

```
card:   4242 4242 4242 4242
date:   10/23
cvv:    333
```

Checklist questions to run against any limited feature:

```
- Is the limit counted at creation or at acceptance?
- Is it per-request or per-account aggregate?
- Is it enforced on every endpoint, or only the web one?
- Does the UI enforce it while the API does not?
- Does changing an identifier (email, slug, plan) reset the entitlement?
- Does the client decide the outcome from a response it can modify?
```

## Tools

- **Burp Suite** — the primary tool. Repeater to change one field at a time; Intruder to walk plan IDs,
  quantities and prices; the proxy history to find a response the client trusts.
- **Browser Developer Tools** — to remove client-side restrictions (disable buttons, unhide premium UI,
  edit hidden fields) and to read the full API response the UI only partially renders.
- **The API documentation / Swagger / OpenAPI** — the fastest source of field names for mass assignment,
  and of endpoints the UI never calls.
- **The JS bundle** — reveals the API used for a feature and the client-side enforcement of the rule.
- **Two accounts, on different plans** — to diff entitlements and confirm what a lower tier can reach.
- **A paid plan of your own where justified.** In live hacking events, paying $20–$100 for a Pro/Plus
  tier frequently pays off with a single valid bug, because the premium surface is where the rules are.
- **A notes page for the rules you have written down** — assumptions, and which you have tested.

## Testing Checklist

- [ ] Read the pricing page, plan comparison and FAQ; write down every stated rule as an assumption.
- [ ] Test each assumption independently with normal-looking requests.
- [ ] For every UI-enforced restriction, remove it client-side and reissue the request from the API.
- [ ] Check every plan/premium endpoint with a lower-tier session and a direct API call.
- [ ] Test duplicate line items for aggregate-vs-per-entry validation.
- [ ] Test negative, zero and fractional quantities, and extreme values.
- [ ] Test currency, price, amount and discount fields for client control.
- [ ] Test whether validation lives in the client (response manipulation) rather than the server.
- [ ] Test the payment path for live sandbox/test-card acceptance.
- [ ] Tamper with subscription/plan IDs and compare what is paid for against what is granted.
- [ ] Add entitlement fields (`role`, `is_premium`, `plan`, `trial_ends_at`, `credits`) to requests.
- [ ] Test every limit's counting method: creation vs acceptance, request vs aggregate, session vs identity.
- [ ] Test trial semantics: email change, re-registration, cancellation.
- [ ] Test verification: confirm an address you do not own; replay a captured success response.
- [ ] Walk the workflow out of order and reach invalid states.
- [ ] Change case, whitespace and encoding on identifiers (slug, email, name).
- [ ] Read full API responses for fields the UI does not display.

## Notes & Edge Cases

- **No payload is not the same as no bug.** If you find yourself typing `<script>` into a field, you may
  have left the class you are testing. In business logic the "exploit" is often an ordinary request
  with one field changed.
- **"The application behaved correctly from a technical perspective"** is the signature of this class.
  When your test produces a *successful* response where the business rule says it should fail, that is
  the finding — not an error message.
- **A front-end gate is not a control.** Reaching a premium feature by editing the DOM is only the
  first half; the finding is that the backend never validated the entitlement. Confirm the API call
  succeeds with a low-privilege token.
- **Error messages reveal where validation lives.** A server error for a negative quantity but a
  client-side error for a fractional one told a verified researcher exactly which path was unguarded.
  Read the source of each error.
- **These bugs are often rated lower than they feel.** A cart-limit bypass may be closed as
  informational, while the same flaw enabling an $850 plan for $0 is critical. Quantify the monetary or
  entitlement impact explicitly in the report.
- **Some programs consider "abusing intended functionality" out of scope.** Read the policy. If the
  rules are excluded, aim for the version that is an access-control or payment failure rather than a
  discount trick.
- **Duplicate and "intended behaviour" closures are common.** Be ready to distinguish *the rule as
  documented* from *the rule as implemented*. Cite the program's own documentation when arguing the
  rule exists.
- **Chain to raise severity.** A verified case: an IDOR plus a logic flaw that set an invalid state
  **permanently bricked user accounts**. Neither half was severe alone; the chain was a high-impact,
  hard-to-reverse outcome. Look for the irreversible consequence.
- **Watch the fix, not just the bug.** Logic fixes are frequently partial — a limit added to one
  endpoint while a sibling endpoint still accepts the unbounded request. Re-test after a fix.
- **Case, whitespace and collation mismatches are a recurring root cause.** Uppercase/lowercase slugs,
  trailing spaces, `%00`, dot-variants and collation equivalence all defeat uniqueness and matching
  rules in the same way. Test them on every identifier.
- **States that cannot be undone deserve priority.** A trial loss, a deleted entitlement, a bricked
  account or an orphaned organisation is far more valuable than a reversible discount, because the
  victim cannot recover without support intervention.
