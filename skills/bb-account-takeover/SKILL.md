---
name: bb-account-takeover
description: "Proving ATO: reset/OTP flaws, session fixation, OAuth and SSO linking flaws."
---

# Account Takeover — Bug Bounty Skill

## Overview

Account takeover is not a vulnerability class in the way XSS or SSRF are — it is the *impact* that many
classes converge on. This file covers the takeover primitives themselves: the sequences that end in
control of someone else's account, and the reasoning that finds them.

**The organising insight.** Almost every account takeover goes through the **account-recovery surface**,
because recovery is the one flow that must work *without* the user's credentials. It therefore has to
trust something else — an email address, a token, a phone number, a security answer — and that
something is what you attack.

```
Can the request be forged?
        ↓
Is a CSRF token required?
        ↓
Can security-sensitive fields be changed?
        ↓
Does the changed field affect authentication?
        ↓
Does it affect password recovery?
        ↓
Can the issue be chained into account takeover?
```

The single most common chain, out of a dozen variations:

```
Authenticated victim
        ↓
CSRF request (or IDOR, or unvalidated email change)
        ↓
Email changed to an attacker-controlled address
        ↓
Password recovery
        ↓
Password controlled by attacker
        ↓
Account takeover
```

Stated as a formula worth keeping:

```
CSRF  +  Profile modification  +  Email-based account recovery  =  Account takeover
```

**Therefore: the highest-value target in any application is whatever can change, add, or remove the
recovery email — and whether the new address must be proven owned.**

### The primitives

- **Email-change without ownership verification** — the base primitive.
- **Unverified or reusable email-confirmation links.**
- **Password-reset flaws** — host-header poisoning, `returnUrl` abuse, token reuse, token leakage.
- **OTP flaws** — leaking, reuse, response manipulation, brute force, prediction.
- **Response manipulation** — the client trusts a response it can edit.
- **OAuth/OIDC misconfiguration** — `redirect_uri`, missing `state`, identity confusion.
- **Pre-ATO** — squatting the identity before the victim exists, so their first login merges into your
  account.
- **Deeplink, WebView and mobile IPC abuse** — the mobile app re-implements auth and misses a check.
- **Token weaknesses** — a crackable JWT signing key, a session value that is just the user ID,
  a cross-product token accepted on the wrong product.

## Techniques & Methodology

### 1. Map the recovery surface first

Before anything else, enumerate every path that can touch the account's identity:

- Change email, add secondary email, make secondary primary, **remove** the old email.
- Forgot password / reset password.
- Change password (with and without the old password).
- Forgot OTP / resend OTP / verify phone.
- Enable, disable or reset 2FA; regenerate recovery codes.
- Linked accounts, SSO, social login.
- Invitations and account merging.

The richest target is the **email-change flow plus its confirmation**, because everything else can be
recovered from it.

### 2. Attack the email-change primitive

The core question for every email-change flow: **must the new address prove ownership before the change
applies?**

- **Unverified email change.** A verified finding: the system failed to validate ownership of the new
  email before assigning it to the account, letting an attacker associate any arbitrary address — and
  thus take over the account through recovery. Report it as the primitive with the recovery chain
  spelled out.
- **Change the address, then walk the reset.** Send the change to your own address, then use forgot
  password. If the reset link goes to the address you set, the chain is complete.
- **Send the reset *before* confirming.** Some flows generate the reset token against the *pending* new
  address. Test whether the reset email arrives at your unconfirmed address.
- **Remove the old address and keep the reset pointed at it.** A verified and very clean chain:

```
Create Account
      ↓
Add & Verify Secondary Email
      ↓
Make Secondary Email Primary
      ↓
Remove Old Email
      ↓
Forgot Password
      ↓
Enter Current Email
      ↓
Reset Link Sent to Removed Email
      ↓
Change Password
      ↓
Account Takeover
```

The flaw is that the reset lookup still resolves the **removed** address and mails the link there. If
the removed address is one you control (because the victim changed it to yours, or because you were
allowed to set it), the reset lands in your inbox.

- **Confirmation link reuse.** A verified case: a **reusable email-confirmation link with sensitive GET
  parameters** — clicking the same link again later still changed the state. Replay every confirmation
  link, and check whether its parameters alone are sufficient.

### 3. Attack the confirmation-link cross-account case

A verified and frequently-overlooked case: *"what if the email verification link, instead of being
clicked by the intended user, is clicked by another user? Will it update the other user's mail?"*

Procedure:

1. In account A, change the email to an address you control that also belongs to / can be reached from
   account B.
2. Open the confirmation link while logged in as **account B**.
3. Observe whether the confirmation applies to the *session* (B) or to the *token*'s owner (A).

If it applies to whatever account is logged in, you can bind an arbitrary, attacker-controlled address
to a victim by getting the victim to click the link — or, more usefully, bind a victim's address to your
account. The generalised advice worth applying everywhere: **identify every link that changes your
account state, then use that link from your other account and see whether it changes something.**

### 4. Use response manipulation

When the client decides the outcome of a step from a response it can edit, the step is bypassable.

- **Capture a genuine success response and replay it.** A verified case achieved full account takeover
  with **no user interaction** by saving the correct response of a normal request and replaying it for
  the victim's account. The server never validated the step; the client did.
- **Flip the status/field on the OTP or verification response.** `{"status":"failed"}` → `{"status":"success"}`,
  `"verified":false` → `true`, `"error":...` → removed. This is the same primitive as the verified "OTP
  verification bypassed indefinitely using a single captured success response."
- Watch for the client deciding a *subscription*, *plan*, or *verification* state from the response —
  response manipulation then bypasses the whole enforcement, not just one step.

The test: perform the step legitimately once, save the raw response, then repeat the step with a value
that should fail and substitute the saved response in the proxy. If the application proceeds, the
enforcement is client-side.

### 5. Work the OTP surface

- **OTP leaking through a cookie.** A verified case: the OTP was exposed in a cookie, enabling takeover
  of any account knowing only the mobile number. Check every response header and cookie during the OTP
  request and verify flow for the code, a hash of it, or a token that validates it.
- **OTP reuse / non-expiry.** Replay a previously-valid OTP for a different account or later session.
- **OTP prediction.** Sequential, time-derived, or low-entropy codes; and codes shared between
  identities when raced (see the race-condition file).
- **Brute force.** No lockout, or a lockout that resets on the right condition. A verified ATO came from
  **broken brute-force protection with multiple credentials per request** — supplying several
  credential pairs in a single request, with the valid one in the middle, defeated a per-request attempt
  counter:

```
I added the valid email to the middle of the list and then tried it out.
And yes it worked, which led to ATO
```

- **Response-based skip.** See response manipulation above — the most common OTP bypass.

### 6. Chain 2FA bypass into takeover

A verified business-logic ATO: a two-factor flow was bypassed by exploiting an application feature,
escalating to full account takeover. Related variants:

- Logging in via OAuth skips the 2FA prompt.
- A password can be **set** on an OAuth-only account, then used to log in directly — bypassing OAuth and
  its protections entirely. (This is the `Pre-ATO` note below, in reverse: setting a password *is*
  creating a second, weaker credential.)
- Confirm-phone or confirm-email bugs used to disable 2FA on an account.
- The 2FA reset window: a verified pattern where a reset took effect only after a delay unless the
  victim cancelled, so security degraded on inaction.

### 7. Exploit pre-ATO (coexisting credentials, squatted identity)

**Pre-account takeover** is when the attacker can establish credentials on an identity before or
alongside the victim, so that both parties hold access.

A verified case produced **two coexisting passwords for the same account**:

> *"If Attacker can still log in to user using the old password `passwdAttacker` → This means: Attacker
> achieved Account Takeover, or more accurately that is Pre-Account Takeover."*

Test: after every password change or reset, attempt to log in with the *previous* password. If the old
credential still authenticates, the change did not invalidate it, and any previously-compromised
credential remains live.

**Squatting variants** (see the OAuth file for the uniqueness-bypass zoo):

- Register the victim's email before they sign up; their later OAuth login merges into the account you
  control.
- Invite with a "blank" email, then fill it in afterwards to claim the identity.
- Pre-enable 2FA or create API keys on the squatted account — they survive the victim's arrival.
- Loopback/alias variants: case differences, dots, trailing spaces, `%00`, `%0a`, homoglyphs.

### 8. Attack deeplinks, WebViews and mobile IPC

The mobile app is a second authentication implementation, and it frequently trusts its own container.

- **Deeplink → session append.** A verified one-click takeover in a popular social app: the deeplink
  handling logic decided whether to append the session to a WebView request, and the flaw let an
  attacker cause a victim to land in a session the attacker controlled. Note the honest severity
  reasoning from that write-up: *"If the logic on whether to append session is flawed, I am still able
  to achieve a two-click account takeover; albeit the severity will be downgraded. However, if the logic
  is not flawed, there is no security implication other than providing a potential attack vector for
  phishing. Phishing is not seen as a vulnerability."*
- **Intent / IPC redirection.** A verified Android chain:

```
Undeclared WRITE_CONFIG Permission
        ↓
Permission Squatting
        ↓
Unauthorized ContentProvider Write
        ↓
API Endpoint Manipulation
        ↓
Authenticated Traffic Redirection
        ↓
Bearer Token Exposure
        ↓
Token Replay
        ↓
Account Takeover
```

  The pattern to look for: an exported component, a provider, or an intent redirection that lets you
  intercept or redirect the app's authenticated traffic so a bearer token is exposed.

- **WebView identity: prove it came from the app.** A verified one-tap takeover relied on the request
  carrying the real in-app WebView's `User-Agent` and `X-Requested-With`, which the server trusted.
  Spoof the app's headers from outside the app and see whether the server accepts the request as
  legitimate.

### 9. Follow a token across products and environments

- **One token, many products.** A verified case: a JWT specific to the company's main domain could
  retrieve a `user_id` and token for Product 1, and the **same JWT** could be exchanged for an
  `accessToken` for Product 2 — the same takeover on a different website. Test whether a token minted
  for one product is accepted by its siblings.
- **A token with the wrong audience.** ID tokens accepted without checking which client they were issued
  for let a token minted for *your* OAuth client authenticate against the victim's application.
- **Session value that is the user ID.** `PROD_CAS_SESSION=1234` — changing the number changes the user.
- **Crackable JWT signing key.** A verified case: the researcher cracked the JWT and got account
  takeover from it. Check for weak HMAC secrets (`flask-unsign` on Flask, `jwt_tool` / hashcat on
  others), `alg: none`, and RS→HS confusion (verify the signature using the public key as an HMAC
  secret).
- **Cross-environment reuse.** A staging JWT that works on production, or a mobile token accepted by
  the web API, extends every other finding.

### 10. Brute force and enumerate the reset path

- **User ID enumeration.** A verified case: Burp Intruder was used to test different user IDs until a
  significant number of accounts for which takeover was possible had been identified. A reset endpoint
  keyed on a sequential ID is a mass-takeover primitive.
- **No rate limit** on the OTP or reset endpoint.
- **Enumerable, low-entropy reset tokens.**
- **Token leakage into logs, `Referer`, or responses.**

### 11. Reach takeover through adjacent classes

Because takeover is an impact, arrive at it from whichever class is available:

- **CSRF** on the email-change endpoint (the chain at the top of this file).
- **IDOR** that reveals the victim's email, combined with an IDOR that writes the password.
- **XSS** that reads a CSRF token and performs the change from the victim's own session, or that steals
  a non-`HttpOnly` token.
- **CORS misconfiguration** on a token-returning endpoint — a verified case escalated a routine CORS
  finding into full ATO once `/api/auth/session` was found to return the access token.
- **Open redirect / OAuth `redirect_uri`** to capture an authorization code.
- **Host-header poisoning** in password reset to point the reset link at the attacker.
- **IDOR + stored XSS** for *mass* takeover: plant the payload on content other users will view, and
  harvest sessions at scale.

## Payload / Script Library

The canonical email-change chain:

```
CSRF
  ↓
Email address changed
  ↓
Password reset requested
  ↓
Reset link sent to attacker-controlled address
```

The removed-email reset chain:

```
Create Account
      ↓
Add & Verify Secondary Email
      ↓
Make Secondary Email Primary
      ↓
Remove Old Email
      ↓
Forgot Password
      ↓
Enter Current Email
      ↓
Reset Link Sent to Removed Email
      ↓
Change Password
      ↓
Account Takeover
```

Response manipulation procedure:

```
1. Perform the step legitimately and SAVE the raw success response.
2. Repeat the step with a value that should fail.
3. Substitute the saved response in the proxy.
4. If the application proceeds -> the enforcement is client-side.
```

Multiple credentials in one request (per-request brute-force counter bypass):

```
I added the valid email to the middle of the list and then tried it out.
And yes it worked, which led to ATO
```

Pre-ATO check after every credential change:

```
# after a password change or reset, attempt login with the OLD password
# if it still authenticates: two coexisting credentials -> Pre-ATO
```

Second-product / second-environment token reuse:

```
# JWT minted for example.com
I can use the JWT to retrieve a user_id and token for Product 1 [example1.com].
Now I can access the same account but on a different website [Product 1].   {ATO}
I can use the same JWT to connect with the endpoint responsible for retrieving
an accessToken for Product 2 [example2.com].                                 {ATO}
```

Android IPC chain (seek the first link; the rest follows):

```
Undeclared WRITE_CONFIG Permission
               |
               v
      Permission Squatting
               |
               v
Unauthorized ContentProvider Write
               |
               v
     API Endpoint Manipulation
               |
               v
 Authenticated Traffic Redirection
               |
               v
      Bearer Token Exposure
               |
               v
        Token Replay
               |
               v
      Account Takeover
```

Mass takeover via IDOR + stored XSS:

```
1. Enumerate job IDs via available API endpoints
2. Use IDOR to overwrite job postings owned by other users
3. Inject a malicious XSS payload into multiple job entries
4. Wait for victims to view the job listings
5. When victims access the manipulated job details page, their session cookies are
   automatically exfiltrated, allowing the attacker to hijack their accounts.
```

WebView trust — spoof the app's headers from outside the app:

```
User-Agent: <the in-app WebView's UA>
X-Requested-With: <the value the app sends>
```

## Tools

- **Burp Suite** — Repeater to replay and edit responses; Intruder to enumerate user IDs, OTPs and
  reset tokens; the proxy history to find every link that changes account state.
- **Two or more accounts** — mandatory. Most primitives here require a victim account you control.
- **A mail provider you control with catch-all addresses** — needed to receive confirmation and reset
  mail for the addresses you set, and to test the cross-account confirmation case.
- **jwt_tool / hashcat / flask-unsign** — for weak JWT secrets, `alg: none`, RS→HS confusion and
  Flask session cracking.
- **An Android/iOS test device or emulator** — deeplink, intent, WebView and IPC testing requires the
  real app. `adb` and a proxy (with the app's certificate pinning handled) are the basics.
- **An OOB listener** — to catch reset links, tokens and WebView callbacks delivered to you.
- **Browser DevTools** — to observe what the client does with a response, which is where response
  manipulation lives.
- **A notes record of every account-state-changing link** — the raw material for the cross-account
  confirmation test.

## Testing Checklist

- [ ] Enumerate every path that can change the account identity (email add/change/remove, password,
      OTP, 2FA, linked accounts, invites).
- [ ] Test whether an email change requires proving ownership of the new address.
- [ ] After changing the email, run forgot-password and see where the reset lands.
- [ ] Test whether a reset can be triggered against a *pending* or *removed* address.
- [ ] Replay every email-confirmation link, including later and from another account.
- [ ] Test the cross-account confirmation case (click A's link while logged in as B).
- [ ] Attempt response manipulation on every verification/OTP/reset step.
- [ ] Replay a captured success response against the victim's account.
- [ ] Check cookies and headers for a leaked or hashed OTP.
- [ ] Test OTP reuse, prediction, and brute force, including multiple credentials per request.
- [ ] Test whether OAuth login skips 2FA, and whether a password can be set on an OAuth-only account.
- [ ] After every password change/reset, test whether the **old** password still works (Pre-ATO).
- [ ] Test account squats: register the victim's email first, then observe the merge on their login.
- [ ] Test deeplink handling and whether the session is appended to an attacker-controlled WebView.
- [ ] Test whether the server trusts app-only headers (`User-Agent`, `X-Requested-With`) from outside
      the app.
- [ ] Test whether a token minted for one product/environment works on another.
- [ ] Inspect and attempt to crack JWT signing keys; test `alg: none` and RS→HS.
- [ ] Check whether any session value is simply the user ID.
- [ ] Enumerate user IDs on reset endpoints and check for rate limiting.
- [ ] Reach takeover from CSRF / IDOR / XSS / CORS / OAuth where those are available.

## Notes & Edge Cases

- **Account takeover is an impact, not a class.** When you report it, name the primitive (unverified
  email change, CSRF on the profile endpoint, IDOR on the reset) and then the chain. A report that only
  says "ATO" invites a severity dispute.
- **The recovery email is the crown jewel.** Any bug that can change, add or remove it is
  takeover-adjacent regardless of how minor it looks in isolation. Treat it as high priority.
- **A profile-update CSRF does not automatically prove takeover.** A verified write-up was explicit:
  the chain depends on how the application validates email changes, verifies ownership of the new
  address, and handles password recovery. State the chain you actually proved.
- **Distinguish Pre-ATO from ATO in the report.** Two coexisting credentials is a real and serious
  finding, but it is not the same claim as "I logged in as the victim." Precision here protects the
  report's credibility.
- **Response manipulation reveals a design flaw, not just a bypass.** If the client decides the
  outcome, then *every* step guarded that way is bypassable — test the whole flow, not just the step
  where you noticed it.
- **An OTP that leaks in a cookie is worse than a bypass.** It is a direct takeover for anyone who
  knows the identifier (e.g. a mobile number). Check cookies and headers on every OTP response.
- **Old credentials surviving a change is a recurring, under-reported bug.** Test the previous password
  after every change. If it works, anyone who ever knew it retains access.
- **Mobile is a second implementation.** Deeplinks, intents, WebViews and custom schemes re-implement
  auth and miss checks the web app has. Test the app if it exists.
- **Trusting app headers is a design error.** `User-Agent` and `X-Requested-With` are attacker-
  controlled; a server that grants privileges based on them can be impersonated from a browser.
- **Chained low-impact bugs are the standard route to a high rating.** A verified case: three bugs
  (one medium, two with no standalone impact) chained into a **zero-click mass ATO**. Do not discard a
  "none" finding — record it and look for the join.
- **Beware the *deactivation* false positive.** A bug that lets you lock a victim out (or deactivate
  their account) is not an account takeover. A verified write-up was explicit: *"this bug is not an
  ATO, this is only deactivating any victim account."* Report it for what it is.
- **Phishing alone is not a vulnerability** to most programs. If your chain degrades to "the attacker
  could phish the victim", expect it to be closed. Find the token, the session, or the credential.
- **A cross-product or cross-tenant token is a multiplicative finding.** One weak token accepted by
  several products is a takeover on each; enumerate the siblings before reporting.
- **Validate the fix, not just the bug.** Takeover fixes are frequently partial — the reported endpoint
  is patched while the sibling endpoint, the mobile API or the legacy flow still accepts the same
  request.
