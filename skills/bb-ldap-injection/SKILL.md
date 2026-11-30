---
name: bb-ldap-injection
description: "LDAP query input: filter injection, blind/error-based proof, DN manipulation."
---

# LDAP Injection — Bug Bounty Skill

## Overview

LDAP underpins a great deal of enterprise authentication and directory lookup, and it has two distinct
injection-shaped failures.

1. **Filter and DN injection.** When a request value is spliced into a search filter or a distinguished
   name (DN) without escaping the directory's metacharacters, the attacker rewrites the filter's logic —
   turning a scoped match into a **match-anything** clause — or redirects the search to a different
   subtree.
2. **Bind-trust failure.** LDAP permits anonymous and unauthenticated binds. A login flow that binds with
   an **empty password**, or that treats an anonymous bind as success, authenticates an attacker who
   supplied no valid credential at all.

You find these by tracing untrusted input into filter and DN construction, and by reading the bind logic
for the empty-credential and anonymous cases.

**The false-positive killer:** a filter assembled entirely from fixed structure with properly escaped
values, and a bind that rejects empty credentials, is not vulnerable. Name the search and bind sinks
first.

## Techniques & Methodology

### 1. Establish the filter, DN and bind sinks

Inventory every LDAP search (its filter and its base DN) and every authentication bind. Only then judge
the input.

### 2. Trace untrusted input into filter construction

If a value is concatenated into the filter string without escaping the LDAP special characters, the
attacker can close the intended predicate and add a match-anything condition, or alter the boolean
logic. Check each interpolated value for filter escaping.

The LDAP filter metacharacters are `*`, `(`, `)`, `\` and the null byte. The classic injection closes
the predicate and adds an always-true clause.

### 3. Test the DN injection variant

A DN is a comma-separated path, so an injected value can **redirect the search to a different subtree**
or to a different user's entry. Test the value that becomes part of the DN separately from the value
that becomes part of the filter.

### 4. Read the bind logic for anonymous and empty-credential acceptance

LDAP treats a bind with a **valid DN and an empty password** as an *unauthenticated* bind that can still
return success. A login flow that binds and checks only for the *absence of an error*, without rejecting
empty passwords and without distinguishing an authenticated bind, accepts a no-credential login.

Confirm the flow:

- requires a non-empty password,
- treats anonymous binds as failure,
- treats unauthenticated binds as failure,
- and does not decide success purely from "no exception was raised".

### 5. Map what the injection reaches

Once structure is controllable, determine how much of the directory the query can walk: whether an
always-true predicate returns the first entry, whether the base DN can be redirected, and whether entry
attributes and counts can be inferred. Blind enumeration is possible one character at a time when only
success/failure is reflected.

## Payload / Script Library

Filter injection shapes for a login or lookup:

```
*
)(&
*)(uid=*
*)(|(uid=*
)(cn=*
admin)(&)
admin)(|(password=*)
*))%00
```

Reading the search context: the value usually sits inside a filter like
`(&(uid=<INPUT>)(password=<INPUT>))` — closing the parens lets you append your own clause.

Empty-password and anonymous-bind probes:

```
username=admin&password=                  # empty password
username=admin&password=*                 # wildcard
username=&password=                       # anonymous-style
username=*)(uid=*))(|(uid=*&password=x
```

Blind enumeration concept (when only success/failure is reflected):

```
# a true predicate returns the first entry, a false one returns nothing
INPUT=admin)(|(description=a*
INPUT=admin)(|(description=b*
# bisect one character at a time
```

## Tools

- **Burp Suite** — Repeater for the filter and DN injections; Intruder for blind character enumeration.
- **`ldapsearch` / `ldapwhoami`** — to reproduce the query and bind behaviour directly against a
  directory you are authorised to test.
- **An allowlist of LDAP metacharacters** — to check each interpolated value against what should have
  been escaped.

## Testing Checklist

- [ ] Enumerate every LDAP search (filter and base DN) and every authentication bind.
- [ ] Trace each request value into filter construction; check for metacharacter escaping.
- [ ] Test filter injection: close the predicate and add an always-true clause.
- [ ] Test DN injection: redirect the search to another subtree or entry.
- [ ] Test an empty password on the bind.
- [ ] Test whether an anonymous bind is treated as success.
- [ ] Check whether success is decided from "no exception" rather than an authenticated bind.
- [ ] Attempt blind enumeration if only success/failure is reflected.
- [ ] Identify which control is missing (filter escaping, empty-password rejection, bind distinction).

## Notes & Edge Cases

- **An empty password is the highest-value probe and the easiest to overlook.** LDAP's unauthenticated
  bind semantics make it succeed, and a flow that only checks for the absence of an error will accept it.
- **Escaping must cover the filter context.** A value escaped for a DN is not escaped for a filter, and
  vice versa — check each interpolation against the context it lands in.
- **The base DN is a separate injection point** from the filter, and redirecting it reaches a different
  subtree rather than widening a match.
- **A blind injection is still real.** Inferred one character at a time from a success/failure difference
  is a confirmed finding.
- **Bind tests touch authentication**, so use test accounts and keep the probe benign.
- **A confirming filter can enumerate entries outside the intended scope.** Probe structurally (a
  true/false predicate) rather than bulk-extracting directory data.
