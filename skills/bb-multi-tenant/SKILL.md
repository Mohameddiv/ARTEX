---
name: bb-multi-tenant
description: "Multi-tenant apps: tenant-ID tampering, cross-tenant access, cache leakage."
---

# Multi-Tenant Isolation — Bug Bounty Skill

## Overview

When one system holds many tenants' data, isolation is an **invariant that must hold everywhere at
once**: every query, cache read, storage access, search, and background job must be scoped to the tenant
the request is authenticated as — and to no other.

**A single unscoped operation is not one bug but a whole class** of cross-tenant access at that point,
because every row reachable through it is exposed. This is the systemic view, distinct from asking
whether one object reference is owner-checked: here the question is whether the boundary is *enforced by
construction* across the codebase.

**The decisive false positive is a central, invisible enforcement** — a global scope or a database
row-level policy. Establish the enforcement model before flagging anything.

## Techniques & Methodology

### 1. Establish the enforcement model first

Determine how tenant scoping is *meant* to be enforced:

- a **mandatory global scope** or base query that injects the tenant on every call,
- a **database row-level policy** bound to a per-request tenant,
- or **per-query discipline**, where each query must add its own predicate.

Which model is in force decides what an unscoped-looking query means. Under a global scope, a query
without an explicit tenant predicate may be perfectly safe; under per-query discipline, it is the bug.

### 2. Find the tenant value at each data operation and trace it back

For every query, cache read, storage path, search call and job, find the tenant value and ask:

- Does it come from the **authenticated session**, or from something the **client controls**?
- Is there a mandatory scope that covers this path at all?

A client-supplied tenant value (`orgId`, `tenantId`, `workspaceId`) used without reconciliation against
the session is the classic shape — and it overlaps with the IDOR and access-control classes.

### 3. Test cross-tenant reads and writes

With two accounts in different tenants:

- Name another tenant's object ID, and show the read succeeds.
- **Influence** a resource rather than only reading it — a write across the boundary is worse.
- Test the same operation through a sibling endpoint (mobile, legacy, internal) that may skip the scope.

### 4. Look for the async and privileged paths where scoping is forgotten

This is where isolation most often breaks:

- **Background jobs and scheduled reports** that query across all tenants.
- **Exports and analytics** that aggregate without a tenant filter.
- **Privileged or admin connections** that run under credentials which *bypass* the mandatory scope.
- **Queue consumers** that process a message without re-establishing the tenant context.
- **Cache keys and search keys** built without a tenant segment (see below).

### 5. Find the shared keys and the boundary-crossing jobs

- A **cache, storage, or search key built without a tenant segment**, so one tenant's value serves or
  poisons another's. A shared cache key for a per-tenant page is a cross-tenant leak the moment the
  second tenant requests it.
- A **background job** that runs under a privileged connection and therefore sees every tenant.

### 6. Confirm and record

Confirm by acting as tenant A, naming or influencing a resource, key, or job belonging to tenant B, and
showing the operation reads or writes B's data.

## Payload / Script Library

Client-supplied tenant identifiers to test for reconciliation against the session:

```
?orgId=<OTHER_TENANT>
?tenantId=<OTHER_TENANT>
?workspaceId=<OTHER_TENANT>
X-Org-Id: <OTHER_TENANT>
X-Tenant: <OTHER_TENANT>
```

Cross-tenant probes in a request body:

```json
{"orgId": "<OTHER_TENANT>", "userId": "<SELF>"}
{"workspace_id": "<OTHER_TENANT>", "resource_id": "<OTHER_TENANTS_RESOURCE>"}
```

Cache and storage key shapes to inspect for a missing tenant segment:

```
cache key:  page:<path>                 # no tenant -> shared across tenants
expected:   page:<tenant>:<path>

storage:    /uploads/<file>
expected:   /uploads/<tenant>/<file>
```

## Tools

- **Two accounts in different tenants** — mandatory; nothing here is testable with one account.
- **Burp Suite** — swap the tenant identifier while keeping your own session; Autorize/AuthMatrix to
  automate the cross-tenant matrix across endpoints.
- **The application's data model** — knowing where the tenant column lives is what lets you reason about
  which queries are scoped.
- **An inventory of background jobs and integrations** — the async paths are where scoping is forgotten.

## Testing Checklist

- [ ] Establish the enforcement model (global scope, row-level policy, or per-query discipline).
- [ ] For each data operation, find the tenant value and trace its source.
- [ ] Test client-supplied tenant identifiers for reconciliation against the session.
- [ ] Test cross-tenant reads and writes with two accounts.
- [ ] Test sibling endpoints (mobile, legacy, internal) for a skipped scope.
- [ ] Audit background jobs, reports, exports and queue consumers for a missing tenant filter.
- [ ] Check for privileged connections that bypass the mandatory scope.
- [ ] Inspect cache, storage and search keys for a missing tenant segment.
- [ ] Confirm a cross-tenant read or write as tenant A against tenant B's data.

## Notes & Edge Cases

- **Establish the enforcement model before flagging anything.** A query without an explicit tenant
  predicate is the bug under per-query discipline and normal under a mandatory global scope.
- **One unscoped operation is a whole class.** Quantify the reach — every row at that point — rather
  than reporting it as a single record exposure.
- **Cross-tenant writes are worse than reads.** Influencing another tenant's resource implies data
  integrity loss and often a supply-chain angle (their users consume your content).
- **The async paths are where isolation breaks.** A job or export that runs under a privileged
  connection with no tenant filter is the systemic version of the bug.
- **A shared key is a leak and a poisoning vector.** A cache key without a tenant segment both serves
  another tenant's data and lets one tenant poison another's entry.
- **Prefer read-then-influence.** Probe structurally first; a write across a tenant boundary can affect
  real customers.
- **This class overlaps IDOR and access control deliberately.** The difference is scope: those check one
  object, this asks whether the boundary holds by construction everywhere.
- **Note the deployment shape.** In a genuinely single-tenant deployment, a missing tenant predicate is
  not this bug — confirm before reporting.
