# Negative testing and fail-closed guarantees

Niyam is a governance system, so the most important property is not what it allows,
but that it never allows the wrong thing silently. Every failure must be loud: a
denial, an error, or a rejection with a clear status. This document lists the
adversarial cases that were exercised against a live stack (control plane, a
data-plane node with safety on, and the SDK), all on the release build, and the
result of each. Every one failed closed.

## Result

All 21 adversarial assertions failed closed. No case resulted in a silent allow.

## Authentication and authorization

Every unauthenticated or wrongly-authenticated request is rejected. Nothing degrades
to an unauthenticated success.

| Case                                            | Expected | Result |
|-------------------------------------------------|----------|--------|
| Enroll with the wrong enrollment token          | 401      | 401    |
| Node endpoint with no token                     | 401      | 401    |
| Node endpoint with a garbage token              | 401      | 401    |
| A valid node token used on an admin endpoint    | 401      | 401    |
| Admin endpoint with the wrong admin token       | 401      | 401    |
| Gateway chat with no client key                 | 401      | 401    |
| Gateway chat with an invalid client key         | 401      | 401    |

The node-token-on-admin case is the privilege boundary: a least-privilege node token
cannot reach any admin surface.

## Policy

A malformed or invalid policy is rejected with a 400 and diagnostics. It is never
partially or silently accepted, so a broken policy cannot quietly replace a good one.

| Case                                       | Expected          | Result |
|--------------------------------------------|-------------------|--------|
| Malformed policy source (not valid TOML)   | 400               | 400    |
| Policy referencing an undefined group      | 400 with diagnostic | 400  |
| Malformed raw Kavach policy                | 400               | 400    |

## Capability tokens

Every bad token is denied, and the denial is recorded. The central policy is
authoritative even over a granted scope.

| Case                                              | Expected | Result |
|---------------------------------------------------|----------|--------|
| Valid, in-scope token (baseline)                  | allow    | allow  |
| Out-of-scope action                               | deny     | deny (outside granted scope) |
| Granted scope, but the central policy denies it   | deny     | deny (policy authoritative) |
| Revoked token                                     | deny     | deny (token has been revoked) |
| Expired token                                     | deny     | deny (not valid) |
| Tampered signed grant (a scope was added)         | deny     | deny (signature mismatch) |
| Malformed token JSON                              | error    | error, never allow |

The tampered-grant case is the core of the capability model: because the grant is
signed, adding a scope to the JSON breaks the signature, and verification rejects it.
A holder cannot widen its own token.

## Audit integrity

The control plane re-verifies every pushed chain against the node's pinned public key.
A tampered chain is marked not verified, not silently trusted.

| Case                                              | Expected             | Result |
|---------------------------------------------------|----------------------|--------|
| A node pushes a tampered audit chain              | center_verified false | center_verified false |

This holds for signed evidence bundles and signed compliance bundles too: a forged
status or a corrupted embedded chain breaks the top-level signature, and verification
fails. Those were exercised in the P06 and P07 walkthroughs.

## Configuration and startup

A misconfiguration refuses to start with a clear error, rather than starting in a
weaker mode. Fail closed at boot, not fail open.

| Case                                              | Expected            | Result |
|---------------------------------------------------|---------------------|--------|
| Safety profile with no Drishti config (embedded)  | refuse to start     | exits non-zero, names the missing field |
| Remote safety with no `service_url`               | refuse to start     | exits non-zero, names the missing field |
| SDK enroll against a control plane that is down   | raise               | raises, never an allow-all fallback |
| SDK enroll when the control plane has no policy    | refuse to start     | raises, names the missing central policy |

The SDK cases are the important ones for an embedded gate: if it cannot reach the
control plane or there is no policy to enforce, it refuses to run rather than allowing
every action.

## Data protection

Sensitive data does not reach the provider.

| Case                                              | Expected  | Result |
|---------------------------------------------------|-----------|--------|
| A request containing an SSN and a card number     | redacted before egress | the upstream received the redacted text, no leak |
| Remote safety service unreachable (`fail_closed`) | block, 422 | the call is blocked, not passed ungoverned (verified live on the Civo+A40 split) |

## Overload

Under more concurrency than it can serve, the gateway sheds load with a fast HTTP 503
rather than queuing unboundedly, crashing, or passing traffic through ungoverned. See
`docs/CAPACITY.md`. Excess traffic is rejected with a clear status, never silently
allowed and never silently dropped.

## How to reproduce

Stand up a control plane, a data-plane node with safety enabled, and a
request-logging upstream stub. Then drive the assertions above with HTTP calls and the
SDK. The suite mints its own agents and tokens through the admin API, tampers tokens
and chains in memory, and asserts that each bad input produces a denial, an error, or
a rejecting status, and never an allow. The single most important assertion is the
summary: no case results in a silent allow.
