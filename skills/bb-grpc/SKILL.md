---
name: bb-grpc
description: "gRPC and protobuf: reflection discovery, method enumeration, auth gaps."
---

# gRPC — Bug Bounty Skill

## Overview

gRPC is a remote-procedure-call framework that runs over **HTTP/2** with a binary protocol-buffer payload.
Two facts shape every test:

1. **It is not REST.** There are no paths that map to resources in the way you expect; a call is
   `package.Service/Method`. Enumerating it requires either **server reflection** or the `.proto` files.
2. **It is HTTP/2, and the trailers carry the status.** A gRPC response's real result is in a
   `grpc-status` **trailer**, not an HTTP status code — which is why a bogus method still returns something
   identifiable, and why HTTP tools that ignore trailers mislead you.

The security issues are the familiar ones — authorization, injection, information disclosure — applied to a
transport most testers do not speak. That gap is the opportunity.

## Techniques & Methodology

### 1. Find and fingerprint the service

Common ports, plus the fact that gRPC can be TLS-fronted on 443 or plaintext (h2c) on high ports:

```bash
nmap -sV -p 50051,50052,443,9090,8080,8443,6565,9000 $TARGET | grep open
```

**ALPN must negotiate `h2`** — gRPC cannot run over HTTP/1.1, so confirming h2 is the first filter:

```bash
echo | openssl s_client -alpn h2 -connect $TARGET:443 2>/dev/null | grep -i "ALPN.*h2"
```

**The reliable fingerprint** is the `grpc-status` trailer: an HTTP/2 POST to a nonsense method still returns
a gRPC trailer (`12` = `UNIMPLEMENTED`) rather than a generic 404, which tells you the endpoint is gRPC even
when every path is wrong:

```bash
curl --http2-prior-knowledge -s -X POST "http://$TARGET:9090/x.Y/Z" \
  -H "content-type: application/grpc" -o /dev/null -D - | grep -i grpc-status
```

```bash
# TLS-fronted h2 on 443
curl --http2 -s -X POST "https://$TARGET/grpc.health.v1.Health/Check" \
  -H "content-type: application/grpc-web+proto" -o /dev/null -D - | grep -i "grpc-status\|content-type"
```

### 2. Enumerate the services

Server **reflection** is to gRPC what introspection is to GraphQL — when enabled, it lists every service and
method:

```bash
grpcurl -plaintext $TARGET:50051 list      # h2c
grpcurl -insecure  $TARGET:443   list      # self-signed TLS
grpcurl $TARGET:443 list                   # valid TLS
```

A typical reflection-on output includes `grpc.reflection.v1.ServerReflection` itself. Then describe a
service to get its methods and message shapes:

```bash
grpcurl -plaintext $TARGET:50051 describe <package.Service>
grpcurl -plaintext $TARGET:50051 describe <package.Service.Method>
```

**When reflection is off**, recover the schema from the `.proto` files shipped in client applications —
mobile apps, desktop clients, and front-end bundles frequently embed them. Extract from an APK/IPA or a
bundle and you have the full method list.

### 3. Test authorization per method

This is the analogue of BFLA and it is where gRPC services are weakest, because the gateway or interceptor
that guards the REST surface frequently does not cover the gRPC surface at all.

For every method discovered, call it with a **low-privilege** token and an **absent** token:

```bash
grpcurl -plaintext -H "authorization: Bearer $LOW_PRIV_TOKEN" \
  -d '{}' $TARGET:50051 <package.Service>/<Method>
```

Watch specifically for:

- Methods with no authentication at all (reflection often exposes admin services too).
- Methods that authenticate but do not authorize (a valid token for any user works).
- **Interceptor gaps** — a service reached on a different port or a different listener that bypasses the
  interceptor applied to the main one.
- **`grpc-web` on 443** reaching a service the native port protects, or vice versa.

### 4. Test message-level input handling

A protobuf message field reaches the same sinks as an HTTP parameter. Once you have the schema, the fields
are named and typed — which makes targeted injection easier than black-box REST testing:

- **SQL/NoSQL injection** in a string field used to build a query.
- **Path traversal** in a field used as a filename or path.
- **Command injection** where a field reaches a spawned process.
- **SSRF** where a field is a URL the server fetches.
- **Mass assignment** where a request message accepts fields a client should not set (protobuf will accept
  them if they exist in the schema).

The binary encoding means a WAF inspecting HTTP bodies sees protobuf, not the payload — check whether the
filtering layer can even read the message.

### 5. Check disclosure and metadata

- **Reflection itself** is a finding when it exposes internal or admin services on a public endpoint.
- **Error messages** — a gRPC error carries a status code, a message, and sometimes details that disclose
  internal hostnames, stack frames, or schema.
- **Health and admin services** (`grpc.health.v1.Health`, channelz, admin) are frequently exposed alongside
  the application service.

### 6. Consider the gateway boundary

Where a REST gateway (Envoy, grpc-gateway, an API-management layer) fronts the gRPC service, the two
surfaces frequently differ in authorization and input validation:

- The REST path may be guarded while the gRPC path is not.
- The gateway may transform the request in a way that bypasses a filter.
- HTTP/2-specific issues (`h2c` upgrade smuggling, header handling) apply at the boundary — see
  [request_smuggling.md](request_smuggling.md).

## Payload / Script Library

Fingerprint by trailer:

```bash
# plaintext h2c
curl --http2-prior-knowledge -s -X POST "http://$TARGET:9090/x.Y/Z" \
  -H "content-type: application/grpc" -o /dev/null -D - | grep -i grpc-status

# TLS-fronted
curl --http2 -s -X POST "https://$TARGET/grpc.health.v1.Health/Check" \
  -H "content-type: application/grpc-web+proto" -o /dev/null -D - | grep -i "grpc-status\|content-type"
```

ALPN check:

```bash
echo | openssl s_client -alpn h2 -connect $TARGET:443 2>/dev/null | grep -i "ALPN.*h2"
```

Port scan:

```bash
nmap -sV -p 50051,50052,443,9090,8080,8443,6565,9000 $TARGET
```

Enumerate with reflection:

```bash
grpcurl -plaintext $TARGET:50051 list
grpcurl -plaintext $TARGET:50051 describe
grpcurl -plaintext $TARGET:50051 describe <package.Service>
```

Call a method with a low-privilege token:

```bash
grpcurl -plaintext -H "authorization: Bearer $LOW_PRIV_TOKEN" \
  -d '{"id":"1"}' $TARGET:50051 <package.Service>/<Method>
```

Call with no token, to find unauthenticated methods:

```bash
grpcurl -plaintext -d '{}' $TARGET:50051 <package.Service>/<Method>
```

Mirror the REST surface onto gRPC (the interceptor-gap test):

```
# take a REST call that requires admin, find the equivalent gRPC method,
# and call it with a non-admin token
grpcurl -plaintext -H "authorization: Bearer $USER_TOKEN" \
  -d '{"userId":"<OTHER_USER>"}' $TARGET:50051 admin.UserService/DeleteUser
```

## Tools

- **`grpcurl`** — the primary tool. `-plaintext` for h2c, `-insecure` for self-signed TLS. Lists, describes
  and calls methods, and takes headers for token testing.
- **`grpcui`** — a browser UI over reflection, useful for exploring a schema interactively.
- **`nmap`** — port and service discovery for the common gRPC ports.
- **`openssl s_client`** — the ALPN check that confirms h2 is negotiated.
- **`curl --http2`** — fingerprinting via the `grpc-status` trailer, and reaching a TLS-fronted service.
- **A `.proto` extractor** — pull schemas from client applications when reflection is disabled.
- **`protoc` / `buf`** — to compile a recovered `.proto` into something grpcurl can drive.
- **Burp Suite** — with HTTP/2 support, to intercept and edit calls on 443.

## Testing Checklist

- [ ] Scan the common gRPC ports and confirm h2 via ALPN.
- [ ] Fingerprint with a `grpc-status` trailer probe.
- [ ] Attempt server reflection; list and describe every service.
- [ ] If reflection is off, extract `.proto` files from a client application.
- [ ] Enumerate every method and message type.
- [ ] Call each method with a low-privilege token.
- [ ] Call each method with **no** token.
- [ ] Test the interceptor gap: same method on a different port or via grpc-web.
- [ ] Mirror the protected REST surface onto its gRPC equivalent.
- [ ] Test message fields for SQLi, traversal, command injection, SSRF, mass assignment.
- [ ] Check error messages and trailer details for disclosure.
- [ ] Test health, channelz and admin services for exposure.
- [ ] Check whether the gateway/WAF can inspect the binary payload at all.

## Notes & Edge Cases

- **The real status is in the trailer.** A `200 OK` with a `grpc-status: 7` (PERMISSION_DENIED) means
  denied; a `200` with `grpc-status: 0` means the call succeeded. Reading only the HTTP status will
  mislead you in both directions.
- **Reflection is the enumeration control.** When it is on and public, you have the whole schema —
  including internal services. When it is off, the `.proto` in a client app is your route in.
- **The interceptor gap is the highest-yield finding.** A gRPC service behind an authorization interceptor
  on one listener but not another (plaintext vs TLS port, native vs grpc-web) is the gRPC form of a
  missing authorization check.
- **WAFs frequently cannot read the payload.** Protobuf is binary, so signature-based body inspection often
  does not apply — meaning a payload that would be blocked on the REST surface passes here.
- **Authorization is per method, exactly as in GraphQL.** Enumerate methods and test each; the newest or
  least-used method is usually the unguarded one.
- **`grpc-web` is a different code path.** The browser-compatible variant goes through a proxy that
  transforms the call, and the transformation is a place checks are lost.
- **A gateway does not guarantee parity.** REST and gRPC surfaces behind the same gateway frequently differ
  in both authorization and validation; test both.
- **Do not assume "no reflection" means "closed".** The schema is in every client build you can obtain.
