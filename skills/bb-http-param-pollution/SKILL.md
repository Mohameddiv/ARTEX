---
name: bb-http-param-pollution
description: "Ambiguous parameters: server vs client precedence, HPP in WAF bypass."
---

# HTTP Parameter Pollution — Bug Bounty Skill

## Overview

HTTP Parameter Pollution (HPP) exploits the fact that **different components parse duplicate or
array-shaped parameters differently**. Send the same parameter twice and one component may take the
first occurrence, another the last, another concatenate them, another expose them as an array, and
another reject the request.

The bug appears where a value is **checked by one component and used by another**: the check approves one
occurrence while the sink acts on the other.

**The false-positive killer:** if every component on the path resolves duplicates *identically*, the
checked value and the used value are always the same and there is no pollution bug. **Name at least two
components whose resolution differs** before proceeding.

## Techniques & Methodology

### 1. Map the components and their duplicate-resolution rules

For each hop a request crosses (edge, WAF, gateway, application framework, ORM), determine how it
resolves a repeated parameter:

| Resolution | Meaning |
|---|---|
| first wins | the component uses the first occurrence |
| last wins | the component uses the last occurrence |
| concatenation | the occurrences are joined (`a,b`) |
| array exposure | they become an array |
| error | the duplicate is rejected |

The **popularity-contest** method: submit `?a=1&a=2` to many endpoints and observe which value is acted
on — this maps the application's default resolution empirically.

### 2. Find parameters that are both checked and used

For each parameter, ask whether the checking component and the sink read the **same occurrence**. This is
where the bug lives.

### 3. Test the check-versus-sink split

Send one benign occurrence and one attack occurrence, and observe whether the check approves while the
sink acts on the attacker's:

```
# the check reads the first, the sink reads the last
?amount=1&amount=9999
?role=user&role=admin
?id=<YOURS>&id=<VICTIM'S>
?redirect=/safe&redirect=https://attacker.tld
```

### 4. Test the WAF-delivery variant

Where a WAF or gateway inspects one occurrence and passes the request, a second occurrence carrying the
payload may reach the backend unexamined. HPP is then a **delivery mechanism** for another injection
whose payload was smuggled past the inspector.

```
?search=benign&search=<SQLi PAYLOAD>
?q=benign&q=<script>alert(1)</script>
```

### 5. Test the array-coercion variant against comparison logic

Where a parameter can be forced into an array form (`param[]=a`, or a repeated key parsed as an array by
the framework), a comparison can be defeated or a length check confused. This overlaps with the
type-juggling class:

```
?role[]=user&role[]=admin
?password[]=anything
?id[]=1&id[]=2
```

### 6. Test the ORM / framework layer

A parameter-level check in the application may not survive the layer below. A framework that builds a
`WHERE id IN (...)` from a repeated parameter, or an ORM that takes the last value, can be driven by a
duplicate the application never validated.

### 7. Check the defence that holds

- The framework **rejects duplicates** outright.
- The check and the sink read the **same parsed value** (one parse, shared).
- Schema validation with an explicit cardinality (scalar versus array) for every parameter.

## Payload / Script Library

Repeated-parameter shapes:

```
?a=1&a=2
?a=1&a=2&a=3
?amount=1&amount=9999
?role=user&role=admin
?id=<YOURS>&id=<VICTIM>
?redirect=/safe&redirect=https://attacker.tld
```

Array-shaped forms (where the framework coerces):

```
?a[]=1&a[]=2
?role[]=user&role[]=admin
?password[]=anything
?id[]=1&id[]=2
```

Encoded separator variants (when the framework splits on a delimiter):

```
?a=1%26a=2
?a=1%3Ba=2
?a=1,a=2
```

WAF-delivery shape (benign first, payload second):

```
?search=benign&search=<ATTACK PAYLOAD>
?q=benign&q=<ATTACK PAYLOAD>
```

## Tools

- **Burp Suite** — Repeater for the manual check-versus-sink comparison; Intruder to sweep which
  occurrence an endpoint honours.
- **The popularity-contest map** — submit `?a=1&a=2` across the endpoint list and record which value is
  reflected or acted on.
- **The framework documentation** — the authoritative source for how a given stack resolves duplicates.
- **A proxy history review** — to find parameters that are both validated and used.

## Testing Checklist

- [ ] Map every component a request crosses.
- [ ] Determine each component's duplicate-resolution rule (first, last, concat, array, error).
- [ ] Name at least two components whose resolution differs before pursuing a finding.
- [ ] Identify parameters that are both checked and used.
- [ ] Send a benign and an attack occurrence and observe which the check and the sink each read.
- [ ] Test array-shaped forms against comparison and length logic.
- [ ] Test the WAF-delivery variant.
- [ ] Test the ORM/framework layer below the application check.
- [ ] Confirm the framework does not reject duplicates outright.

## Notes & Edge Cases

- **Two differing parsers are the precondition.** If every component resolves duplicates identically,
  there is no bug — establish the difference before reporting.
- **The finding is the split, not the duplicate.** A repeated parameter that both components read the
  same way is harmless; the bug is a check reading one and a sink reading the other.
- **HPP is often a delivery mechanism, not the impact.** Its highest value is smuggling a payload past a
  WAF or gateway — report it as part of the injection it delivers.
- **Array coercion overlaps with type juggling.** Forcing a scalar into an array can defeat a comparison
  or a length check; the two classes share the primitive.
- **The framework layer can undo an application check.** A parameter validated at the application layer
  may be re-parsed below; test the ORM and framework, not just the request handler.
- **Probe with benign values.** A confirming request can bypass an access control or reach a privileged
  action — observe which occurrence is honoured rather than exercising the bypass against real data.
- **Which occurrence wins is framework-specific and worth mapping once.** The popularity-contest result
  for a given stack applies across the whole application, so the mapping is reusable.
