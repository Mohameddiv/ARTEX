---
name: bb-nextjs-server-actions
description: "Next.js: server-action discovery, missing action auth, middleware bypass."
---

# Next.js Server Actions & Framework-Specific SSRF — Bug Bounty Skill

## Overview

Modern JavaScript frameworks expose server-side entry points that do not look like classic routes:
Next.js **Server Actions**, Nuxt server routes, Remix loaders and actions, and SvelteKit form actions.
These are invoked through a framework-specific protocol (an opaque POST to the page URL with an action
identifier, rather than a clean REST path), which means they are frequently **excluded from the
allowlist of paths a WAF or an authorization middleware inspects**.

**The class-specific risk: an action that fetches a URL is an SSRF endpoint that no scanner recognises as
one**, because the fetch argument travels inside the framework's serialised payload rather than as a
visible `?url=` parameter.

### Two distinct findings

1. **Server-side fetch inside an action** — the action fetches a user-supplied URL, giving SSRF.
2. **Missing authorization on an action** — the action is reachable without the check the corresponding
   page performs, because the control was written for the route and not for the action protocol.

## Techniques & Methodology

### 1. Identify the framework and its action surface

- **Next.js** — POST requests to a page path carrying a `Next-Action` header (or a server-reference ID in
  the body). The response is a streamed React Flight payload rather than JSON.
- **Nuxt** — POSTs to `/_nuxt/` or `api/_content` style paths.
- **Remix** — form POSTs to a route with an `action` export.
- **SvelteKit** — POSTs to a route with `?/actionName` in the form body.

In every case, the distinguishing feature is that the request goes to a **page URL** with a
framework-specific marker, and the parameters are serialised inside the body.

### 2. Enumerate the actions

Read the client bundle for action references and the forms that invoke them. Every `<form>` with a server
action, and every client component that imports a server function, is an entry point. Record the action
identifier and the argument shape.

### 3. Test the fetch-inside-an-action SSRF

Where an action accepts a URL (import, preview, fetch, generate-from-url), supply an internal address and
watch for the same signals you would use on any SSRF:

```
url: http://169.254.169.254/latest/meta-data/
url: http://127.0.0.1:8080/
url: http://localhost/admin
```

Use an OOB listener first to confirm the fetch is server-side. The reason this is worth testing
specifically is that **the URL parameter is invisible to a scanner built around query strings** — it
lives inside the serialised action payload.

### 4. Test authorization on the action

The common gap: the page that renders a form checks whether you may use it, but the action itself does
not. Call the action **directly** with a low-privilege session and see whether it performs the privileged
operation.

Also test:

- **Calling the action from a different route.** The action identifier is not usually bound to the page
  it was served from.
- **Calling it without the page's CSRF token**, since framework actions frequently carry their own
  protection that may be weaker than the route's.
- **Calling a *build-time* action ID** that is no longer in the UI.

### 5. Test the serialisation boundary

Framework action payloads are serialised structures, which brings two classical risks:

- **Prototype pollution** — an action that merges its input object into something.
- **Type confusion** — supplying a different type (array, object, boolean) where a scalar is expected,
  the same primitive as the type-juggling class.
- **Deserialisation** — the framework's own serialisation is a sink if you can influence the reference
  it resolves.

### 6. Check the cache and rendering layer

Next.js in particular has framework-specific caching behaviour:

- A response cached by the framework or the CDN where the action's output depends on the caller — the
  cache-poisoning analysis applies with a framework-shaped key.
- Server-side rendering of user content into a page that other users load — the stored-XSS analysis
  applies at the render sink.

## Payload / Script Library

Recognising a Server Action request:

```http
POST /dashboard HTTP/1.1
Host: target.tld
Next-Action: <action-id>
Content-Type: text/plain;charset=UTF-8

["<serialised-arguments>"]
```

Internal addresses to supply to a fetch-shaped action:

```
http://169.254.169.254/latest/meta-data/
http://169.254.169.254/latest/meta-data/iam/security-credentials/
http://127.0.0.1:8080/
http://localhost/admin
http://[::1]/
```

Type-confusion probes inside an action payload:

```
{"url": ["http://127.0.0.1/"]}          # array where a string is expected
{"__proto__": {"polluted": true}}
{"count": true}                           # boolean where a number is expected
```

Authorization probes:

```
# call the action directly with a low-privilege session
# call the same action-id from an unrelated route
# replay the action POST without its framework CSRF token
```

## Tools

- **Burp Suite** — the action POST is interceptable like any other request; Repeater is enough to call an
  action directly and to change the serialised arguments.
- **The client bundle** — where the action identifiers and argument shapes are found.
- **An OOB listener** — to confirm a fetch inside an action is server-side.
- **The framework's documentation** — for the exact protocol shape of each action type; the marker header
  and body format differ per framework and version.

## Testing Checklist

- [ ] Identify the framework and how its server actions are invoked.
- [ ] Enumerate action identifiers and argument shapes from the bundle.
- [ ] Identify every action that accepts a URL.
- [ ] Confirm the fetch is server-side with an OOB listener.
- [ ] Test internal addresses (loopback, private ranges, metadata) in a URL argument.
- [ ] Call each privileging action directly with a low-privilege session.
- [ ] Call an action from an unrelated route.
- [ ] Replay the action POST without the framework's CSRF token.
- [ ] Test prototype pollution and type confusion inside the serialised payload.
- [ ] Check framework/CDN caching of a caller-dependent action response.
- [ ] Check whether rendered user content reaches a page other users load.

## Notes & Edge Cases

- **A URL argument inside an action is invisible to a scanner.** This is the whole reason the class is
  worth testing specifically — the fetch surface does not look like one.
- **The action is not the route.** Authorization written for the page does not automatically cover the
  action; test them separately.
- **Action identifiers are frequently not bound to the page that served them.** Try calling one from an
  unrelated route, and try a stale build-time identifier.
- **Framework CSRF protection may be weaker than the route's.** Replay the action POST without its token
  rather than assuming the framework handles it.
- **Serialised payloads bring classical risks.** Prototype pollution and type confusion apply exactly as
  they do elsewhere; the transport is just less familiar.
- **The response is a streaming flight payload, not JSON.** Read the raw stream — like any streamed
  response, it may carry more than the rendered result.
- **Test the render sink for stored XSS.** A framework that server-renders user content into a page other
  users load is the ordinary stored-XSS analysis at a new sink.
