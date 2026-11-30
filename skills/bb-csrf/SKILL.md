---
name: bb-csrf
description: "CSRF: token gaps, SameSite holes, JSON and GraphQL CSRF, the forged action."
---

# CSRF — Bug Bounty Skill

## Overview

Cross-Site Request Forgery makes a victim's browser send a request the victim did not intend, using
the credentials the browser attaches automatically. The attacker never reads the response. The
attack succeeds because the application cannot distinguish a request the user meant to make from one
another site caused their browser to make.

The mechanism: cookies are attached to requests based on the *destination*, not the *origin*. A page
on `evil.com` that submits a form to `target.com` gets the victim's `target.com` session cookie
attached by the browser. If `target.com` performs a state change without any other proof that the
request came from its own UI, the action happens.

**Where the value is.** Modern frameworks ship CSRF tokens, so a plain missing-token finding on a
minor feature is usually low severity and often closed as informational. The findings that pay are:

- CSRF on a **security-sensitive attribute** — the account email, the password, MFA settings, linked
  identities. These chain to account takeover.
- **Inconsistent enforcement** — a token is required for one request format and ignored for another.
- **Weak token validation** — the server checks that a token is *present* rather than that it is
  *valid*, or accepts a fixed/dummy value, or accepts a token that belongs to a different user.
- **Login CSRF** — forcing a victim into an attacker's session, so anything they do is recorded in the
  attacker's account.
- **OAuth/OIDC without `state`** — a CSRF-shaped account-linking attack on the authentication flow.

The reportable question is never "is there a token?" It is: **can I make a victim's browser submit a
request that the application accepts, and what does that request change?**

## Techniques & Methodology

### 1. Model the chain before you test

CSRF's severity is almost entirely determined by what the affected endpoint changes. Work the chain
backwards from account takeover:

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

The same endpoint that rates "low" for changing a display name rates "critical" for changing an
email, because an email change plus a password reset equals takeover:

```
CSRF
  ↓
Email address changed
  ↓
Password reset requested
  ↓
Reset link sent to attacker-controlled address
```

### 2. Find candidate endpoints by looking for state changes

Browse the application normally and note every request that changes something. Prioritise:

- Profile / account settings (email, phone, name, address).
- Email and phone-change confirmation flows.
- Password change and password reset request.
- MFA enable/disable, recovery-code regeneration.
- Linked accounts, OAuth connections, API key generation.
- Invitations, role changes, team/org membership.
- Anything the UI presents as a destructive action.

Then, for each: does it need a token, and does it work without one?

### 3. Test the token properly — removal is only the first probe

Token presence and token *validation* are different. Run the full battery:

- **Remove the token entirely.** If the request succeeds, that is CSRF. If you get `401` or an
  explicit `CSRF token missing or incorrect`, move on to the validation tests.
- **Empty / null / array values** — `csrf=`, `csrf=0`, `csrf[]=0`, `csrf[]=`, and omitting the header
  while leaving the parameter. Type-confusion in a token check is common.
- **Substitute a different user's token.** Tokens that are validated for *format* but not bound to
  the session are forgeable.
- **Substitute a dummy value in both the cookie and the header.** A real bypass: with the token
  present in a cookie *and* a header, setting both to an arbitrary dummy caused the server to accept
  the request and apply an unauthorised role change. The server checked that the two matched each
  other, not that either was legitimate.
- **Check whether the token is fixed.** A token that never changes across sessions, users, or devices
  is not a token. If it changes only when you log in from a different device, it is bound to IP/
  device/time, not to the request — understand the binding before concluding it is weak.
- **Attempt to derive it.** If the client JavaScript appears to compute the token, recover the
  algorithm from the bundle. If it cannot be recovered, test whether an *unused* token is accepted
  (see the drop trick below).

### 4. The capture-but-drop trick for one-time tokens

When a token is single-use and consumed on first submission, a naive replay fails. The bypass:

1. Generate a fresh token by starting the action (e.g. an update-email request).
2. **Capture the token and drop the request** — never let it reach the server, so the token is never
   consumed.
3. Embed that still-valid token in your CSRF PoC.

The server considers the token unused and valid, so the forged request succeeds. This turns a
one-time token from a mitigation into a delay. Test it whenever the app rotates tokens aggressively.

### 5. Attack the enforcement gap, not the token

Tokens are often enforced *per code path* rather than per endpoint. Look for a second path into the
same logic:

- **Content-Type switching.** A real finding: the profile-update endpoint behaved differently when
  the request's `Content-Type` changed, and processed the update without the expected CSRF token in
  the tested format. The server enforced CSRF for `application/json` but not for the form-encoded
  variant — or the reverse.
- **Method confusion.** The same operation reachable via `GET`, or via a `POST` that the framework
  routes to a handler with no CSRF check. A verified case: removing the token parameter plus
  converting the request from `POST` to `GET` produced a working CSRF.
- **JSON endpoints via `text/plain`.** A JSON body sent with
  `enctype="text/plain"` from an HTML form is a valid cross-site request that many "JSON-only"
  endpoints accept, because the body is not actually parsed as JSON but the handler reads it
  leniently.
- **Alternative endpoints** — mobile/legacy/internal APIs performing the same state change without
  the token the web UI requires.

### 6. Check the SameSite and Origin/Referer layer, but do not rely on it

`SameSite=Lax` and `SameSite=Strict` are meaningful mitigations, not total defences:

- `Lax` still sends cookies on top-level **GET** navigations. If the state change is reachable by GET,
  `Lax` does not save it.
- `Strict` blocks cross-site sends but is frequently relaxed for the app's own OAuth redirects.
- Neither protects against a same-site attacker (a subdomain, an XSS on a sibling origin).
- Origin/Referer checks are bypassable with a `Referer`-suppressing `<meta name="referrer"
  content="no-referrer">` on the PoC page, or by hosting the PoC on a URL that matches a sloppy
  prefix/suffix check.

Test with the browser defaults first; only then reason about whether a SameSite attribute changes
exploitability, and say which you observed.

### 7. Build the PoC as a browser would send it

This is where most CSRF reports fail. "I removed the token in Burp and it worked" is **not** CSRF —
it proves the endpoint lacks a server-side check, not that a victim's browser can be made to send
that request. The practical question is whether an attacker can cause a victim's authenticated
browser to submit a request the application accepts. So:

- Build an actual auto-submitting HTML form (or `fetch` with the right `Content-Type`), host it, and
  run it against a **second, real account** in a browser.
- Confirm the state change by refreshing the victim account in a separate browser profile.
- Only then claim CSRF. If the request only works from Burp, report it as a missing server-side
  authorisation check, not as CSRF — a different finding with a different severity.

```html
<!-- auto-submitting form PoC -->
<html><body onload="document.forms[0].submit()">
  <form action="https://target.tld/account/email" method="POST">
    <input name="email" value="attacker@evil.tld">
  </form>
</body></html>
```

For a JSON endpoint:

```html
<form action="https://target.tld/api/account/email" method="POST" enctype="text/plain">
  <input name='{"email":"attacker@evil.tld","x":"' value='"}'>
</form>
```

### 8. Login CSRF

Force the victim to log into an account you control. A real case: the login form had no CSRF
protection, so an auto-submitting form logged the victim into the attacker's account. Everything the
victim then types on the site — including data they consider private — is written to the attacker's
account.

Test: capture the login POST, strip any token, and submit it from a page in a different origin while
already logged out. If the victim ends up in your session, that is the bug.

### 9. OAuth/OIDC `state` and account linking

A missing `state` parameter turns the authorization flow into a CSRF vector. Start a flow yourself,
capture the authorization URL, and check whether `state` is present and validated. If it is absent,
the authorization response is not bound to the session that started it, so a victim completing your
initiated flow can get their account **linked to your identity** — a CSRF-style account-linking
attack that is often more valuable than the CSRF itself.

## Payload / Script Library

Token-removal and token-value probes:

```
# remove the token
X-Csrf-Token: (deleted)
csrf=(deleted)

# empty / null / array
csrf=
csrf=0
csrf[]=0
csrf[]=

# dummy value in BOTH cookie and header (bypasses a match-each-other check)
Cookie: csrf-token=abc123
X-Csrf-Token: abc123
```

Auto-submitting form PoC (works with default `SameSite=Lax` for top-level POST navigations the app
does not check):

```html
<html><body onload="document.forms[0].submit()">
  <form action="https://target.tld/account/settings" method="POST">
    <input name="email" value="attacker@evil.tld">
  </form>
</body></html>
```

JSON body via `text/plain` form encoding:

```html
<form action="https://target.tld/api/profile" method="POST" enctype="text/plain">
  <input name='{"email":"attacker@evil.tld","junk":"' value='"}'>
</form>
```

GET-based CSRF (defeats `SameSite=Lax` because it is a top-level navigation):

```html
<img src="https://target.tld/account/email/change?email=attacker@evil.tld">
```

**Setting your own token through CRLF.** Some anti-CSRF designs put the token in a *cookie* and compare
it to a value in the body or a header — the double-submit pattern. If a CRLF injection exists in a
parameter that reaches a `Set-Cookie`, you can set both halves yourself and satisfy the comparison:

```
/?search=test%0d%0aSet-Cookie:+csrfKey=YOUR_KEY
```

Test this whenever the token is a cookie rather than a server-side session value: the check is only as
strong as the attacker's inability to set that cookie.

The account-takeover chain, spelled out:

```
CSRF (change email to attacker-controlled)
  -> request password reset
  -> reset link delivered to attacker
  -> set new password
  -> account takeover
```

Login CSRF PoC:

```html
<form action="https://target.tld/login" method="POST" id="f">
  <input name="username" value="attacker@evil.tld">
  <input name="password" value="attackerpassword">
</form>
<script>document.getElementById('f').submit()</script>
```

Referrer suppression for environments that check `Referer`:

```html
<meta name="referrer" content="no-referrer">
```

## Tools

- **Burp Suite** — `Repeater` for token-variant testing, `Generate CSRF PoC` (right-click a request)
  to produce the auto-submitting form, and `HTTP history` to review every third-party request for
  tokens leaking in the `Referer` header.
- **A second browser profile or container** — mandatory for genuine verification; the same browser
  reuse will silently supply the wrong cookies.
- **A hosting endpoint for the PoC** (beeceptor, a VPS, an interactive collaborator page) — the PoC
  must be served from a *different origin* than the target or it proves nothing.
- **Browser devtools "Copy as cURL"** — to confirm what a real browser sends, versus what you typed
  into Burp.
- **A referer-suppression snippet** — needed when the app checks `Referer` and you must test past it.
- **Your proxy history, grepped for tokens in URLs** — reset tokens and CSRF tokens leaked into the
  `Referer` header to a third party (analytics, ads, external images) are their own finding.

## Testing Checklist

- [ ] Enumerate every state-changing endpoint, prioritising account/email/password/MFA/linking.
- [ ] For each, test whether it functions with the token removed.
- [ ] Test empty, null and array-valued tokens.
- [ ] Test a different user's token, and a dummy value in both cookie and header.
- [ ] Determine whether the token is fixed across sessions, users and devices.
- [ ] Try the capture-but-drop trick against any single-use token.
- [ ] Test alternative paths: other `Content-Type`s, `GET` vs `POST`, form-encoded vs JSON, legacy or
      mobile endpoints performing the same action.
- [ ] Check `SameSite` and `Origin`/`Referer` handling; note whether `Lax` is defeated by a GET
      navigation.
- [ ] Build a real cross-origin PoC and verify against a **second account in a separate browser**.
- [ ] Confirm the state change by refreshing the victim session independently.
- [ ] Trace whether the changed field feeds password recovery or another auth flow — that is where the
      severity is.
- [ ] Test the login form for login CSRF.
- [ ] Test every OAuth/OIDC flow for a missing or unvalidated `state` parameter.
- [ ] Grep proxy history and logs for tokens leaking into `Referer` or URLs.

## Notes & Edge Cases

- **"Token removed and it worked in Burp" is not CSRF.** This is the most common over-claim. If a
  real browser cannot be made to send the request, you have a missing server-side check, which is a
  different (often lower) finding. Verify in a browser or label it accurately.
- **A successful profile-update CSRF does not automatically prove account takeover.** The chain
  depends on how email changes are validated, whether the new address must be confirmed, and how
  password recovery behaves. State the chain you actually proved and stop there.
- **A missing token on a minor feature is often informational.** Most hunters skip it and the
  triager will too — unless it chains. Either complete the chain or report something else.
- **Tokens that "never change" may still be bound.** Before declaring a fixed token worthless, check
  whether it varies by account, IP, device or time — a token regenerated per device can still defeat
  a naive reuse, and understanding the binding is what lets you say whether it is bypassable.
- **SameSite is invisible in a proxy.** Burp does not model cookie-scoping. A request that works in
  Repeater may be blocked by the browser entirely because the cookie is never attached. Always
  confirm cross-site behaviour in a browser, not in the proxy.
- **`SameSite=Lax` does not save GET-reachable state changes.** If the operation can be expressed as
  a top-level navigation, `Lax` still sends the cookie.
- **CSP is not CSRF protection.** A strict CSP blocks injection, not forged requests. Do not let the
  presence of a CSP discourage CSRF testing.
- **The `Origin` header is your friend and the app's friend.** If the server validates `Origin`
  correctly on *every* accepted format, the finding may be genuinely closed — test the other formats
  before concluding.
- **Subdomain CSRF is real CSRF.** If an attacker can host content on a subdomain of the target, the
  request may be same-site and bypass `SameSite` entirely. A subdomain takeover plus CSRF on a
  security-sensitive endpoint is a strong chain.
- **Chaining is the point.** Many CSRF findings only become high severity in combination — with an
  IDOR that supplies the victim's `user_id`, with an XSS that defeats a token requirement, or with a
  logic flaw that makes the state change irreversible.
