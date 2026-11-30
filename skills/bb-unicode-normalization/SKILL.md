---
name: bb-unicode-normalization
description: "Normalization: NFC/NFKC mismatches, homoglyph bypass, overlong UTF-8."
---

# Unicode Normalization & Canonicalization Bypass — Bug Bounty Skill

## Overview

A security check compares a string against a rule: this path stays under the root, this name is not on the
denylist, this identifier equals the owner's. The comparison is only sound if **the string being checked is
the same string the sink will act on**.

Text has many representations, and systems transform it constantly — they normalize Unicode, decode
percent- or entity-encoding, and fold case, often *after* the check has already passed. When a transform
runs between the check and the sink, an attacker submits a form that looks safe to the check and becomes
dangerous at the sink.

**The bug is an ordering bug: canonicalize after you check.**

Three consequences:

- A denied word slips through in a composed form that normalizes back to it.
- An identity check passes because two different code points fold to the same letter.
- A homoglyph domain or username reads as the real one.

**The false-positive killer:** a system that canonicalises input to a single form and then *both checks and
acts* on that form is not bypassable. One that checks the raw or partly-decoded input and transforms it
afterwards is. Name the order of check and transform before crafting input.

## Techniques & Methodology

### 1. Establish the order of check and transform

For each security decision, determine:

- the **representation the check inspects** (raw bytes, partly decoded, already normalized),
- the **representation the sink acts on**,
- and whether any normalization, decoding or case-folding happens **between** them.

Trace where input is: normalized to a Unicode form, percent- or entity-decoded (and whether more than
once), lowercased or case-folded, and where separators or hosts are parsed.

### 2. Normalization collisions

A composed and a decomposed sequence can normalize to the same string, as can a compatibility character
and its base. A denylist checked **before** normalization is therefore incomplete.

The canonical example: a reserved-name filter compares the submitted value exactly, then the account store
normalizes usernames before saving. A registration using a **decomposed** form of the reserved name passes
the filter, normalizes to the reserved name at the store, and collides with the privileged account.

Test with the four Unicode normalization forms — NFC (composed) and NFD (decomposed) are the pair that most
often collide:

```
é  as  U+00E9          (NFC, precomposed)
e + U+0301             (NFD, e + combining acute)   -> normalizes to the same string
```

Also test compatibility mapping: fullwidth ASCII (`ａｄｍｉｎ`), mathematical alphanumerics, and circled
letters, which NFKC folds onto their plain equivalents.

### 3. Decoding depth

A single decode plus a check on the result is beaten by **double encoding**. The canonical form must be
fully decoded to a fixed depth before any check:

```
%252e%252e%252f        -> decodes once to %2e%2e%2f, twice to ../
%25%32%65              -> double-encoded '.'
&#x2e;                 -> HTML entity
%c0%ae                 -> overlong UTF-8
```

If the filter decodes once and the sink decodes again, the filter sees a harmless string.

### 4. Case-folding is not lowercasing

Locale-specific and compatibility case-folding maps characters onto each other in ways naive lowercasing
misses, enabling identifier and allowlist collisions.

The classic root-cause example: a **case-sensitivity mismatch in a slug change** — an organisation slug
that was unique by lowercase comparison but not by the store's collation, found by changing letters from
lowercase to uppercase only.

Other folding collisions worth testing:

```
Kelvin sign  K (U+212A)  vs  k
Turkish dotless i  ı (U+0131)  vs  i
Greek final sigma  ς  vs  σ
German ß  vs  ss   (under some foldings)
MySQL collation: à = a, and case-insensitive defaults
```

### 5. Homoglyphs and mixed-script identifiers

Mixed-script identifiers that look identical to a trusted value pass a *human* check and — without
canonical comparison and script restrictions — a machine one too.

```
аdmin      with Cyrillic а (U+0430) looks like admin
раypal     with Cyrillic characters
```

Test on usernames, display names, domain names and any name that is later compared or displayed. Where the
application allows registration of a homoglyph of an existing user or a trusted brand, that is the finding
— and it chains to [account_takeover.md](account_takeover.md) via the pre-ATO squatting path.

### 6. Where this class reaches

Canonicalization bypass is a *primitive*, not a class with its own impact. It reaches:

- **Path traversal** — containment checked before decoding or normalization.
- **XSS** — a filter bypassed by an encoded or normalized form that reconstitutes in the output context.
- **Open redirect / SSRF** — host allowlists defeated by encoded or homoglyph hosts.
- **Authorization** — identifier collisions from case-folding or normalization making one principal's
  identifier match another's.
- **Denylist filters generally** — any blocklist compared on the raw form.

Say which of these your bypass reaches; the bypass alone is usually low.

## Payload / Script Library

Normalization collisions (composed vs decomposed):

```
é            ->  e + U+0301
U+00E9       ->  U+0065 U+0301
```

Compatibility folding (NFKC):

```
ａｄｍｉｎ      fullwidth ASCII
𝐚𝐝𝐦𝐢𝐧         mathematical alphanumeric
ⓐⓓⓜⓘⓝ         circled letters
```

Decoding depth:

```
%252e%252e%252f
%25%32%65
&#x2e;
%c0%ae
%uff0e%uff0e%u2215
```

Case-fold collisions:

```
K   (U+212A Kelvin)   vs  k
ı   (U+0131 dotless)  vs  i
ς   (U+03C2 final sigma) vs  σ
```

Homoglyphs (visually identical, different code points):

```
аdmin      (Cyrillic а U+0430)
раypal     (Cyrillic р, а)
```

## Tools

- **A Unicode normalizer** — Python's `unicodedata.normalize()` is the fastest way to check whether your
  crafted form folds to the target value:

```python
import unicodedata
s = "e\u0301"                      # decomposed
print(unicodedata.normalize("NFC", s))   # -> "é"
print(unicodedata.normalize("NFKC", "ａｄｍｉｎ"))  # -> "admin"
```

- **`unicodedata.name()`** — confirm which code point you are actually sending when two characters look
  alike.
- **A homoglyph table / confusable-character reference** — for building mixed-script lookalikes.
- **Burp Suite** — send the crafted bytes in Repeater; the proxy preserves them exactly, which the browser
  may not.
- **`xxd` / a hex view** — verify the bytes on the wire; a terminal will happily display two different
  strings identically.

## Testing Checklist

- [ ] Enumerate every security decision that compares a string (denylist, allowlist, equality, containment).
- [ ] For each, determine the representation checked and the representation the sink acts on.
- [ ] Identify every normalization, decode and case-fold step between them.
- [ ] Test NFC/NFD collisions against denylists and uniqueness checks.
- [ ] Test NFKC compatibility forms (fullwidth, mathematical, circled).
- [ ] Test double- and entity-encoding where the sink decodes again.
- [ ] Test case-fold collisions (Kelvin, dotless i, final sigma, collation equivalents).
- [ ] Test homoglyph/mixed-script identifiers against uniqueness and display.
- [ ] Determine whether the application canonicalizes once, up front, and checks the canonical form.
- [ ] Check whether input that changes under a second normalization pass is rejected.
- [ ] Identify which downstream class your bypass reaches, and report the chain.

## Notes & Edge Cases

- **It is an ordering bug.** The vulnerability is transforming *after* checking; the same transform done
  before the check, once, closes it. Look for the order, not the transform.
- **"We block that value" blocks one representation.** A composed, decomposed or encoded form that
  normalizes or decodes back to it passes unless the check runs on the canonical form.
- **"We lowercase the input" is not full case-folding**, and ignores normalization and encoding entirely.
  Distinct code points still fold or normalize together at the sink.
- **"The two usernames look different" is not a comparison.** They may fold or normalize to the same value
  at the store, or be homoglyphs that read as one. Compare on the canonical form, not the raw bytes.
- **"We decode the input" — once is not enough** if a later stage decodes again. Canonicalize fully to a
  fixed depth, and reject anything that changes on a second pass.
- **"Unicode is an edge case" is wrong.** Identifiers, paths and hosts are all text, and the transforms that
  reorder check and sink run on every request.
- **A terminal will lie to you.** Two different byte sequences can render identically; verify with a hex
  view before concluding that a payload was rejected rather than transformed.
- **The bypass itself is usually low severity.** Its value is the class it reaches — traversal, XSS,
  redirect, or an authorization collision. Report the chain.
- **Collation is a separate layer from normalization.** A database whose collation treats `à` and `a` as
  equal creates collisions that no amount of application-layer normalization closes.
