---
name: bb-clickjacking
description: "UI redressing: missing frame protections, double-click and drag-drop abuse."
---

# Clickjacking — Bug Bounty Skill

## Overview

Clickjacking (UI redressing) makes the victim click something they did not intend, by loading the real
site in a frame and positioning a decoy over the action. The victim believes they are clicking the
attacker's page; the click lands on the framed application.

**The bug is a missing or permissive framing policy, not the overlay.** A page that refuses framing by
untrusted origins cannot be redressed no matter how good the decoy is. So the test is a header test
first, and only then an overlay test.

Two conditions make it serious:

1. **The framed page has a sensitive, state-changing action** — money, permissions, data deletion,
   account connection, email/password change.
2. **That action is one click, and its confirmation is fakeable under an overlay.**

Both matter. A framable page whose highest-value action requires a real confirmation the overlay cannot
fake is not exploitable — that is the false-positive killer.

Beyond clicks, the same missing protection enables **input redressing**: framing that permits
drag-and-drop or keystroke capture lets an attacker fill a sensitive form field on the framed site with
input the user meant for the decoy.

## Techniques & Methodology

### 1. Test the framing policy before building anything

Read the headers on each sensitive page:

```bash
# X-Frame-Options
curl -s -I "https://target.example.com/" | grep -i "x-frame-options"
# DENY        -> blocks all framing
# SAMEORIGIN  -> allows same-origin framing only
# ALLOW-FROM https://trusted.com  (deprecated, limited browser support)

# CSP frame-ancestors
curl -s -I "https://target.example.com/" | grep -i "content-security-policy"
# frame-ancestors 'none'  == DENY
# frame-ancestors 'self'  == SAMEORIGIN
```

`frame-ancestors` is the modern control and **overrides** `X-Frame-Options` in browsers that support it.
If only `X-Frame-Options` is present, note the difference — some browsers ignore a malformed value.

Immediately after, **test whether the page actually frames**. Protecting the landing page but not the
action page is the common gap. Sweep the sensitive pages:

```bash
for page in / /account/settings /account/delete /transfer \
            /admin/dashboard /change-password /change-email; do
  echo -n "$page: "
  headers=$(curl -s -I "https://target.example.com$page")
  xfo=$(echo "$headers" | grep -i "x-frame-options" | tr -d '\r')
  csp=$(echo "$headers" | grep -i "content-security-policy" | grep -o "frame-ancestors[^;]*" | tr -d '\r')
  if [ -z "$xfo" ] && [ -z "$csp" ]; then echo "no protection"; else echo "$xfo $csp"; fi
done
```

### 2. Build the overlay PoC

Host a page on a different origin that frames the target and positions decoy UI over the real control.
The classic construction uses opacity and absolute positioning so the victim sees the decoy while the
click reaches the iframe:

```html
<style>
  iframe { position:relative; width:800px; height:600px; opacity:0.0001; z-index:2; }
  .decoy { position:absolute; top:300px; left:200px; z-index:1; }
</style>
<div class="decoy">Click here to claim your prize</div>
<iframe src="https://target.example.com/account/delete"></iframe>
```

Two-step actions are targeted by placing the decoy over the specific confirming control rather than
relying on pagination.

### 3. Handle JavaScript frame-busting

If the application uses JS (rather than headers) to break out of frames, test the standard bypasses:

- `sandbox="allow-forms allow-scripts"` **without** `allow-top-navigation` stops a frame-buster from
  navigating the top window.
- `sandbox="allow-same-origin"` removed, or added, changes which busters work.
- A `data:` or `blob:` iframe can defeat some naive `top !== self` checks.
- An `onbeforeunload` handler that cancels the navigation.

Header-based protection cannot be bypassed this way — which is why a JS-only defence is a finding.

### 4. Check the confirmation step honestly

The question that decides severity: **can the overlay hide, cover, or auto-satisfy the confirmation?**
A step-up prompt (re-enter password, MFA, a native browser dialog, a CAPTCHA that a human must solve
fresh) is generally not fakeable, and a finding that ignores it will be downgraded. Say which it is.

### 5. Test the input-redressing variants

Less-reported and often still exploitable on the same missing headers:

- **Drag-and-drop**: frame a page with a draggable element and a sensitive input, and get the victim to
  drag a value the attacker controls into the framed field.
- **Keystroke capture**: the victim types into what they believe is the attacker's page while the
  keystrokes land in the framed site's field.
- **Cursor-jacking**: a cursor that jumps between attacker and target controls.

These are worth testing because triagers value them higher than a plain click decoy, and because they
survive some confirmations a click does not.

### 6. Consider the double-framing and combined-control cases

- A page behind a framing-permissive page (a "wrapper" that is itself framable) can inherit the gap.
- A weak framing policy plus a **self-XSS** or a permissive `X-Frame-Options: ALLOW-FROM` that browsers
  ignore can compound.
- Where a page sets `frame-ancestors` for one path but not a sibling path that performs the same
  action, the sibling is the finding.

## Payload / Script Library

Header inspection:

```bash
curl -s -I "https://target.example.com/" | grep -i "x-frame-options"
curl -s -I "https://target.example.com/" | grep -i "content-security-policy"
```

Overlay PoC (attacker origin), using opacity to hide the frame:

```html
<style>
  iframe { position:relative; width:800px; height:600px; opacity:0.0001; z-index:2; }
  .decoy { position:absolute; top:300px; left:200px; z-index:1; }
</style>
<div class="decoy">Click here to claim your prize</div>
<iframe src="https://target.example.com/account/delete"></iframe>
```

Sandbox attribute tricks against JS frame-busters:

```html
<iframe sandbox="allow-forms allow-scripts" src="https://target.example.com/..."></iframe>
<iframe sandbox="allow-same-origin allow-scripts" src="https://target.example.com/..."></iframe>
```

## Tools

- **`curl -I`** — the entire header test; this is the primary tool, and no browser is needed to find the
  bug.
- **A browser** — required to confirm the page actually frames and that the decoy lands on the control.
- **A local web server** (`python3 -m http.server`) — to host the PoC from a different origin.
- **Burp Suite** — to inspect headers and, with its clickjacking PoC generator, produce the overlay HTML
  from a captured response.
- **HTML/CSS knowledge** — the decoy is a layout problem; positioning is the whole technique.
- **Browser DevTools** — confirm the click coordinates reach the iframe and not the decoy.

## Testing Checklist

- [ ] Inventory the sensitive, state-changing actions per page.
- [ ] Read `X-Frame-Options` and CSP `frame-ancestors` on each sensitive page.
- [ ] Check *every* page that performs a sensitive action, not just the landing page.
- [ ] Confirm the page actually frames from an attacker origin.
- [ ] Test JS-based frame-busting bypasses (sandbox, `data:`/`blob:`, `onbeforeunload`).
- [ ] Determine whether the sensitive action is one click.
- [ ] Determine whether its confirmation is fakeable under an overlay.
- [ ] Test drag-and-drop and keystroke input redressing.
- [ ] Check sibling paths that perform the same action for a missing policy.
- [ ] Rate the finding on the action's impact, not on the framing alone.

## Notes & Edge Cases

- **A missing `X-Frame-Options` alone is usually informational.** The finding is framing plus a
  sensitive one-click action. Report the pair.
- **`frame-ancestors` overrides `X-Frame-Options`.** If CSP is present and correct, a legacy
  `X-Frame-Options` header being absent does not matter — check the CSP first.
- **`ALLOW-FROM` is deprecated and largely unsupported.** Treat it as no protection in modern browsers,
  but verify rather than assuming.
- **JS frame-busting is not a defence.** It is bypassable with sandbox attributes; only a header is a
  control. A JS-only implementation is a legitimate finding.
- **A fakeable confirmation is the deciding factor.** A step-up prompt, MFA, or a native dialog that a
  human must satisfy fresh means the overlay cannot complete the action — say so, or expect a
  downgrade. Conversely, if the confirmation is an in-page button, the overlay covers it and the finding
  holds.
- **Do not frame the real site against a real user's session.** Use test accounts and your own harness.
  The whole point is that a framed authenticated action executes, so the risk is real.
- **Protection on the wrong pages is the most common real-world gap.** The settings page is often
  protected while the delete-confirm or OAuth-consent page is not.
- **Chain it.** Clickjacking plus a CSRF-able action, or plus an OAuth consent screen, is materially
  more valuable than a bare frame — and the consent-screen case is the highest-value variant because
  it grants persistent access.
- **Some programs exclude clickjacking as a standalone class.** Check the policy, and if it is in scope,
  aim at the highest-impact action you can reach.
