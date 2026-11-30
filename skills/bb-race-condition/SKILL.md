---
name: bb-race-condition
description: "TOCTOU gaps: single-packet techniques, races in coupon/balance/invite flows."
---

# Race Conditions — Bug Bounty Skill

## Overview

A race condition exists when an application checks a condition at one moment and acts on it at
another, and something can change the state in between. The window between the check and the use is
the bug. Concurrency is how you widen or hit that window.

This is TOCTOU — Time Of Check To Time Of Use. The system checks a condition (does this user already
have 300 profiles? is there already an Owner? has this coupon been redeemed?) but does not lock or
re-check it at the moment it performs the action. Two requests that arrive close enough together both
pass the check before either has written its result, and both succeed.

**Where races live: everything with a limit or a one-time factor.** The mental trigger is any rule
the application enforces against a counter or a uniqueness constraint:

- Rate limits and attempt caps (OTP attempts, password resets, login tries).
- Quantity and inventory limits (cart items, plan seats, workspace members, browser profiles).
- One-time-value redemption: coupons, vouchers, gift cards, promo codes, referral codes.
- Uniqueness checks: account creation with the same email, duplicate organisation names, unique
  usernames, profile names.
- State machines with a precondition: "cancel an order that has not shipped", "accept an invite",
  "upgrade a plan", "withdraw a balance".
- Verification flows: email/phone OTP generation, where racing can hand out the *same* OTP to two
  different identities.
- Anything that must always retain at least one privileged holder: "at least one Owner must exist",
  "the last admin cannot be removed".

Impact ranges from a duplicated discount to full organisational takeover. The two most valuable
outcomes: **bypassing a payment or entitlement limit** (free subscriptions, unlimited seats) and
**breaking a governance invariant** (removing every Owner, leaving an organisation orphaned and
unrecoverable).

## Techniques & Methodology

### 1. Hunt for the invariant, not the endpoint

Do not look for "race conditions". Look for *rules that reference a shared counter*. Read the
application's own copy: "you can create up to N", "only one Owner", "this coupon has already been
used", "maximum three attempts", "one account per email". Each of those sentences describes a check
that may not be atomic.

Write the invariant down as a sentence, then ask what two simultaneous violations would look like.

### 2. Confirm the window exists before building tooling

The cheapest probe is two requests sent close together. Send them in two Burp Repeater tabs, or use
Burp's **"Send group in parallel (last-byte sync)"** on a grouped set. If two parallel requests both
succeed where the second alone would fail, you have a race. Only invest in Turbo Intruder once the
two-request case works.

### 3. Verify you are hitting the window, not just sending duplicates

This is the single most important methodological point: **repeated requests alone do not prove a race
condition.** Many endpoints are simply idempotent, or accept duplicates as intended behaviour, or
have no limit at all. Before claiming a race you must demonstrate an *inconsistent state caused by
concurrent processing*:

- Run the same N requests **sequentially** first. If the sequential run also succeeds beyond the
  limit, there is no race — the limit is simply absent, and the finding is a missing check.
- Then run them concurrently. The difference between the two runs *is* the race.
- Record the resulting state (the count, the two records, the double credit) as evidence, not the
  request log.

### 4. Use last-byte sync for HTTP/1.1

HTTP/1.1 serialises requests over a connection, so sending them "at the same time" from a script still
arrives spread out. The fix is to send each request but withhold its **final byte** until all are
queued, then release them together — they land in the same TCP window, and the server processes them
concurrently. Burp calls this "last-byte sync".

- In Repeater: group the requests and choose **Send group in parallel (last-byte sync)**.
- In Turbo Intruder: use the `gate` argument (see the script in the payload library).
- A warning sign that you are too early: a **negative timestamp** in the response means the server
  replied before the request was complete — a signal that the sync is working and the backend is
  interleaving.

### 5. Use the single-packet attack for HTTP/2

HTTP/2 multiplexes many requests over one connection, so the strongest technique is the
**single-packet attack**: wrap all requests into one network frame so the server must process them in
the same millisecond. This strips out network jitter and reliably collapses the window.

In Burp, group the requests and select **Send group in parallel (single-packet attack)**. In Turbo
Intruder, set `engine=Engine.BURP2` with `concurrentConnections=1`.

This is the technique that reliably produces results on modern targets where last-byte sync is not
enough.

### 6. Tune the burst

- **Number of requests**: start with 2 to prove the concept, then burst 20–50 to win the race
  reliably. Some servers need many attempts because the window is a few microseconds wide.
- **Threads**: raise `concurrentConnections` and `requestsPerConnection` when the server tolerates it.
- **Repeat**: a race is probabilistic. Run the burst several times and keep the run that produced the
  inconsistent state; do not conclude "not vulnerable" from a single failed burst.
- **Watch for a partial win**: sometimes only 2 of 50 requests land inside the window. That is still a
  successful exploit — one extra unit beyond the limit is proof.

### 7. Work the verification and OTP flows

Verification flows are unusually rich:

- **Same-OTP race.** Send the "request OTP" for your own number and the victim's number at the same
  instant. If the backend generates the code from a shared, unsynchronised source, both identities
  can receive the *same* OTP — so the code delivered to you is valid for the victim. A verified case
  obtained the identical OTP for two different phone numbers this way.
- **Reset-token race.** Fire several forgot-password requests at the exact same moment to race the
  token generation or the validity check. A disclosed report used this to obtain another user's reset
  token with zero interaction from the victim.
- **Email-verification race.** Race two concurrent registrations with the same address; if both pass
  the uniqueness check, you may get two verification links and two accounts sharing one email.

### 8. Chain the race with the rest of the app

Races are frequently half of a stronger finding:

- **Race + verification bypass**: obtain the OTP, verify the victim's email or phone as your own.
- **Race + IDOR**: race a UID-generating endpoint so two uploads land in the same identifier window,
  collapsing the search space for a brute-force.
- **Race + broken access control**: a race on a profile update combined with a privilege
  misconfiguration produced a full account takeover on a real target.
- **Race + invite logic**: racing an invite acceptance against a second request *moves* a user between
  organisations rather than creating a new membership — and doing it to the Owner leaves the original
  organisation with no Owner at all.

### 9. Escalate to the governance invariant

The highest-impact race is the one that breaks an invariant the business depends on. "At least one
Owner must exist" is enforced by a check that is not safe against concurrency: send the
remove-owner requests simultaneously and every Owner is removed in the same window. The organisation
is left with members and no administrative role — nobody can delete it, change roles, remove members,
manage billing, or recover ownership. It still exists; nobody owns it. That is an irreversible state
caused by a race, and it is far more valuable than a duplicated discount.

## Payload / Script Library

Turbo Intruder — canonical gated burst for the single-packet attack (HTTP/2):

```python
def queueRequests(target, wordlists):

    # if the target supports HTTP/2, use engine=Engine.BURP2 to trigger the single-packet attack
    # if they only support HTTP/1, use Engine.THREADED or Engine.BURP instead
    # for more information, check out https://portswigger.net/research/smashing-the-state-machine
    engine = RequestEngine(endpoint=target.endpoint,
                           concurrentConnections=1,
                           engine=Engine.BURP2
                           )

    # the 'gate' argument withholds part of each request until openGate is invoked
    # if you see a negative timestamp, the server responded before the request was complete
    for i in range(50):
        engine.queue(target.req, gate='race1')

    # once every 'race1' tagged request has been queued
    # invoke engine.openGate() to send them in sync
    engine.openGate('race1')

def handleResponse(req, interesting):
    table.add(req)
```

Turbo Intruder — threaded variant with more connections, for HTTP/1.1 targets:

```python
# Find more example scripts at https://github.com/PortSwigger/turbo-intruder/blob/master/resources/examples/default.py
def queueRequests(target, wordlists):
    engine = RequestEngine(endpoint=target.endpoint,
                           concurrentConnections=30,
                           requestsPerConnection=30,
                           pipeline=False
                           )
# the 'gate' argument blocks the final byte of each request until openGate is invoked
    for i in range(30):
        engine.queue(target.req, target.baseInput, gate='race1')
# wait until every 'race1' tagged request is ready
    # then send the final byte of each request
    # (this method is non-blocking, just like queue)
    engine.openGate('race1')
engine.complete(timeout=60)
def handleResponse(req, interesting):
    table.add(req)
```

A representative invite-limit target, to show the shape of the request worth racing:

```http
POST /api/store/seller/staff HTTP/2
Host: api.target.io
Content-Type: application/json

{
  "email":"my@mail.com",
  "name":"Abhishek Gupta",
  "role":"staff"
}
```

```http
HTTP/2 202 Accepted

{
  "status_code":202,
  "status":"success",
  "details":"",
  "data":{
      "message":"Invitation Sent Successfully"
  }
}
```

Racing an invite acceptance against a second invite, to move a member — and then an Owner — between
organisations:

```
Request #1 -> invite brand-new email
Request #2 -> invite A@gmail.com        (sent at the same instant)

Result: the A@gmail.com invitation is created, and accepting it MOVES
        the user out of the original organisation into the new one.
```

Racing removal of the last privileged holder, to break the governance invariant:

```
Send both "remove owner" requests at the same time (single-packet attack)
-> all Owners removed simultaneously
-> organisation left with members and no Owner
```

Password-change race, to test for last-write-wins inconsistency:

```
Send multiple password change requests simultaneously.
Test conflicting password updates.
Verify final password consistency.
```

A compact checklist for limit-style races:

```
[] Test staff, team, or workspace limits across plans
[] Send concurrent requests on "add", "invite", or "resend" actions
[] Check whether limits are enforced server-side
[] Test idempotency of invite and reset endpoints
[] Look for missing rate limiting
[] Always re-test after a fix
```

## Tools

- **Burp Suite Repeater — "Send group in parallel"** with either **last-byte sync** (HTTP/1.1) or
  **single-packet attack** (HTTP/2). This is the fastest path from idea to result and needs no code.
- **Turbo Intruder** — Burp's extension for high-concurrency bursts. The `gate` argument is the
  mechanism that implements sync; `Engine.BURP2` selects the single-packet attack.
- **PortSwigger's "Smashing the State Machine" research** — the reference for how the single-packet
  attack works and why HTTP/2 makes it possible.
- **A custom Python/Go burst script** — when you need more control than Turbo Intruder offers (raw
  sockets, custom framing, precise timing).
- **A second account of your own** — needed for two-account races (uniqueness checks, invitation
  movement, ownership transfer).
- **A state-recording step** — a screenshot or API call that shows the post-race count. Evidence of
  the inconsistent state is what makes the report accepted; request logs alone are not proof.
- **A sequential baseline run** — send the same N requests one after another to show the limit *is*
  enforced, isolating the race as the cause.

## Testing Checklist

- [ ] Enumerate every rule that references a counter, a limit, a uniqueness constraint or a one-time
      value.
- [ ] Write each invariant down as a sentence and design the two-request violation.
- [ ] Run N requests **sequentially** to establish the baseline — the limit must exist and hold.
- [ ] Run the same N requests **concurrently** and compare.
- [ ] Use last-byte sync (HTTP/1.1) or the single-packet attack (HTTP/2); do not rely on a plain loop.
- [ ] Start with 2 requests to prove the window, then burst 20–50 to win it reliably.
- [ ] Repeat the burst several times; races are probabilistic.
- [ ] Record the resulting inconsistent state as evidence, not just the requests.
- [ ] Test coupon/voucher/promo redemption, gift cards and referral codes.
- [ ] Test quantity, seat, member and profile-creation limits.
- [ ] Test account creation with a duplicate email (two verification links, two accounts).
- [ ] Test OTP generation and validation for a shared-code race.
- [ ] Test password-reset token generation at the same instant from two sessions.
- [ ] Test removal of the last privileged holder (Owner/admin) for governance breakage.
- [ ] Test invite accept/decline races, especially where acceptance *moves* rather than adds a user.
- [ ] Re-test after any fix — a partial fix often leaves the window open for a different pair.

## Notes & Edge Cases

- **Duplicate requests are not a race condition.** This is the single most common false positive.
  If sequential requests also exceed the limit, the limit does not exist. Demonstrate the
  sequential-versus-concurrent difference or do not call it a race.
- **Negative timestamps are informative, not errors.** They indicate the server responded before the
  request finished — evidence that your sync is working and requests are genuinely overlapping.
- **HTTP/1.1 pipelining is not enough on modern stacks.** Without withholding the final byte, requests
  arrive spread over milliseconds and the window is missed. Use last-byte sync or move to HTTP/2.
- **The window can be truly tiny.** On a fast backend, requests sent even a few hundred microseconds
  apart miss it. This is exactly why the single-packet attack exists — network jitter of any kind
  will defeat a naive burst.
- **Some targets need thousands of attempts.** If 50 requests fail, try 500 before concluding
  anything; a race that succeeds 1 in 1000 times is still exploitable.
- **Races are frequently marked out of scope or informational**, especially when the impact is a
  duplicated low-value action, or when the program considers the required account state as
  disqualifying. One real case was closed as out of scope because it required a compromised account,
  and the race itself was judged incidental. Escalate to a durable, business-relevant impact
  (payment bypass, orphaned organisation, account takeover) or expect a low rating.
- **Fixes often only cover the reported request.** Re-test with a different pair of requests — a
  second endpoint performing the same state change, or a different HTTP method on the same endpoint.
- **Idempotency is not a fix.** An endpoint that returns the same result for a duplicate request
  prevents duplication but does not necessarily prevent the check-then-act race from writing two
  distinct records.
- **The same endpoint can hide multiple bugs.** A verified case found an IDOR, a broken access control
  issue *and* a race in one request by changing only the HTTP method — with only the first two
  accepted. Test the same request through several methods; the method itself can change which check is
  missing.
- **Watch for the "moved instead of duplicated" surprise.** When racing an invite acceptance, the
  result may not be a duplicate membership but a *transfer* — the user leaves the original
  organisation. Trace the actual state change rather than assuming duplication, because a silent
  ownership transfer out of an organisation is a much stronger finding.
- **Concurrency bugs are easiest to find where money or entitlement is counted.** If the application
  charges per seat, per credit, per transaction, or per redemption, that counter is a race target by
  definition.
