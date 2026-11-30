---
name: bb-type-juggling
description: "Loose comparison: PHP magic hashes, strcmp gaps, HMAC coercion."
---

# Type Juggling — Bug Bounty Skill

## Overview

Type juggling is an authentication and authorization bypass that exploits **loose type comparison**.
When a value of one type is compared to another with a permissive operator, the language coerces one to
match the other — and a value the attacker controls can end up equal to a secret they do not know.

It is most associated with PHP's `==` and its `strcmp`/`in_array` behaviour, but the same class appears
wherever a loosely-typed comparison guards a security decision.

**The pattern:** a secret is compared with `==` rather than `===`, or a value is passed where a string
is expected but the attacker supplies a different type.

## Techniques & Methodology

### 1. Find the loose comparisons guarding security decisions

Look for `==` (not `===`) on passwords, tokens, hashes, PINs, OTPs, role names, and any
authorization-relevant string. Also look for `strcmp`, `in_array` without the strict flag, `array_search`,
and `switch` on a numeric-looking string.

### 2. Test the boolean bypass

Where a password or token is compared loosely, supplying a **boolean** can satisfy the comparison:

```json
{"password": true}
```

`true == "<any non-empty string>"` is true under PHP's loose comparison, so a password check passes
without knowing the password.

### 3. Test the magic-hash collision

Two strings whose hashes both render as `0e` followed by only digits compare **equal** under loose
comparison, because both are coerced to the float `0`. If the stored secret is such a hash and the
comparison is loose, a known magic input authenticates:

```
240610708        # md5 -> 0e462097431906509019562988736854
QNKCDZO          # md5 -> 0e830400451993494058024219903391
```

The practical test: send a value whose hash is a magic hash where the application compares hashes
loosely.

### 4. Test the array bypass (strcmp and similar)

Several string functions **return null and emit a warning** when handed an array instead of a string. A
comparison like `if (strcmp($input, $secret) == 0)` where `$input` is an array evaluates `null == 0`,
which is true — bypassing the check.

```http
POST /login
password[]=anything
```

```json
{"password": ["anything"]}
```

### 5. Test the numeric-conversion bypass

Where an integer is expected, supplying `0`, `"0"`, an empty string, or `null` can satisfy a comparison
against a value that also coerces to zero — relevant to PIN and OTP checks where the code compares
loosely:

```json
{"code": 0}
{"code": true}
{"code": null}
```

### 6. Test role and flag escalation

Where a role or permission string is compared loosely, a boolean can match any non-empty role:

```json
{"role": true}
```

This is the same primitive as the password bypass, applied to authorization rather than authentication —
and it is often easier to reach because roles are compared casually.

### 7. Check the defence that holds

- **Strict comparison** (`===`, `!==`) everywhere a security decision is made.
- **Explicit type casting** before comparison.
- **Constant-time, type-safe comparison** for secrets (`hash_equals`).
- Schema validation that enforces the expected type at the boundary.

## Payload / Script Library

Boolean bypasses:

```json
{"password": true}
{"role": true}
{"isAdmin": true}
{"token": true}
```

Magic-hash inputs:

```
240610708        # md5 -> 0e462097431906509019562988736854
QNKCDZO          # md5 -> 0e830400451993494058024219903391
aabg7XSs
aabC9RqS
```

Array bypass (against `strcmp` and similar):

```
password[]=anything
username[]=admin&password[]=x
```

```json
{"password": ["anything"]}
```

Numeric and null coercion:

```json
{"code": 0}
{"code": true}
{"code": null}
{"code": ""}
```

```
?code=0&token=0
```

## Tools

- **Burp Suite** — Repeater for changing the JSON type of a value; the key move is switching a string to
  a boolean, array, or number.
- **A local PHP instance** — to confirm the comparison behaviour of a specific operator before claiming
  it on a target.
- **Magic-hash tables** — for `md5`/`sha1` values that coerce to zero.

## Testing Checklist

- [ ] Find every security-relevant comparison in the request path.
- [ ] Determine whether it uses a loose (`==`) or strict (`===`) operator.
- [ ] Test a boolean in every string-typed credential field.
- [ ] Test an array in fields compared with `strcmp` and similar functions.
- [ ] Test `0`, `null`, `""` and `true` in integer-typed fields (PIN, OTP, code).
- [ ] Test magic-hash inputs where hashes are compared loosely.
- [ ] Test role and permission fields with a boolean.
- [ ] Check whether the input type is validated at the boundary.

## Notes & Edge Cases

- **The operator is the bug.** `==` on a secret is the finding; `===` closes it. Establish which is in
  use rather than assuming.
- **A boolean matching any non-empty string is the single most common shape.** It applies equally to
  passwords, tokens, roles and flags — test it in all of them.
- **Arrays defeat the string functions that warn.** `strcmp` returning null on an array, compared
  loosely to zero, is a bypass that is easy to miss because it relies on a warning path.
- **Magic hashes only matter if the stored value is compared loosely.** If the application compares
  hashes strictly, or compares the plaintext, this vector does not apply.
- **The same primitive escalates differently per field.** A boolean in a password field is
  authentication bypass; the same boolean in a role field is privilege escalation. Test both.
- **Type confusion at an API boundary is the modern version.** A JSON body that expects a string but
  accepts a number, boolean, array, or object is the same class in a different stack.
- **Fix is strict comparison plus type enforcement**, not escaping — say so, because a sanitizer does not
  address it.
