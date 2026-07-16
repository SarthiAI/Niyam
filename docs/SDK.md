# The unified SDK

The SDK lets a team embed the Niyam action gate directly in its own agent code. It is
the same governance the platform enforces everywhere else, in-process, deterministic,
and centrally governed. It is available as a native module for Python and Node, built
on one shared Rust core, so both behave identically.

## Model

The SDK enrolls to the control plane exactly like a data-plane node. On enrollment it
pulls the compiled central policy, the capability-token issuer bundle, and the
revocation set, then builds an in-process gate over its own post-quantum audit chain.
A background loop keeps policy and revocations fresh and pushes the signed audit up
for independent re-verification.

You wrap your tool-dispatch layer once. Every dispatch runs the deterministic gate
locally, with no per-call network round trip: it verifies the presented capability
token against the issuer, checks the requested action is in scope, honors
revocations, runs the central policy, and records the decision. Policy is only pulled,
never authored in the SDK, so an embedded gate cannot weaken the central rules.

Model calls and content safety are governed by routing your model traffic through a
Niyam gateway (the `Gateway` helper returns the governed base URL and key). The SDK
does not re-implement safety per application, because that would let each app drift
from the central thresholds.

The audit chain is bounded in memory. It uses Kavach's managed chain, which keeps a
recent window in memory (10,000 entries by default) and durably spills older entries
to a disk file, so a long-running gate grows disk, not resident memory. Verify and
export read the full chain (the disk prefix plus the in-memory tail); the whole chain
still verifies from genesis.

## Python

```
pip install niyam-sdk
```

```python
import niyam

# Enroll to the control plane. Pulls policy, issuer, and revocations, and builds the
# in-process gate.
gate = niyam.GovernedGate(
    "http://127.0.0.1:9090",   # control plane
    "enrollment-token",         # bootstrap token
    "billing-agent",            # this instance's name in the registry
)

# Wrap your tool dispatch once. capability_token was minted centrally for the agent.
decision = gate.dispatch(capability_token, "tools.email.send", "mailbox/support")
if decision.allowed:
    send_email()
else:
    raise PermissionError(decision.reason)

# Route model calls through a governed gateway.
gw = niyam.Gateway("http://gateway.internal:8080", client_key)
# openai.base_url = gw.openai_base_url()
```

### Python API

- `GovernedGate(server, enrollment_token, node_name, hybrid=True, keypair_path=None,
  sync_interval_seconds=30)`: enroll and build the gate.
- `gate.dispatch(token, action, resource=None) -> Decision`: guard one tool call.
- `gate.refresh() -> bool`: pull policy and revocations now, rebuild if changed.
- `gate.flush_audit()`: push the signed audit chain now.
- `gate.verify_audit() -> bool`: verify the SDK's own chain locally.
- `gate.export_audit_jsonl() -> str`: the chain as JSONL.
- `gate.audit_len() -> int`: number of recorded decisions.
- `gate.node_id`, `gate.issuer_did`, `gate.server`, `gate.policy_version`.
- `Decision`: `allowed`, `verdict`, `reason`, `token_id`, `subject`, `audit_index`.
- `Gateway(base_url, client_key)`: `openai_base_url()`, `authorization()`,
  `headers()`, `base_url`.
- `inspect_token(token_json) -> TokenView`: parse a token's scope for display.

## Node

```
npm install niyam-sdk
```

```js
const { GovernedGate, Gateway, inspectToken } = require('niyam-sdk')

const gate = GovernedGate.enroll(
  'http://127.0.0.1:9090',
  'enrollment-token',
  'billing-agent'
)

const decision = gate.dispatch(capabilityToken, 'tools.email.send', 'mailbox/support')
if (decision.allowed) {
  sendEmail()
} else {
  throw new Error(decision.reason)
}

const gw = new Gateway('http://gateway.internal:8080', clientKey)
// openai.baseURL = gw.openaiBaseUrl()
```

The Node API mirrors Python, with camelCase names: `GovernedGate.enroll(...)`,
`gate.dispatch(token, action, resource)`, `gate.refresh()`, `gate.flushAudit()`,
`gate.verifyAudit()`, `gate.exportAuditJsonl()`, `gate.auditLen()`, the `nodeId`,
`issuerDid`, `server`, `policyVersion` getters, `new Gateway(...)`, and
`inspectToken(...)`.

## The three enforcement layers

A dispatch can be denied at three layers, and every denial is recorded:

1. Capability scope. The action is outside the token's granted scopes. The reason is
   `mudra: action '...' is outside the token's granted scope`.
2. Revocation or validity. The token is revoked, expired, not yet valid, or its
   signature does not verify against the issuer.
3. Central policy. The action is in scope and the token is valid, but the central
   policy refuses it. The reason is `[POLICY_DENIED] ...`.

The central policy is authoritative. A token can grant a scope that the policy still
refuses, and the action is denied.

## What the SDK deliberately does not expose

The SDK does not surface Lipi, Pariksha, or Pramana. Those are central authoring, CI,
and control-plane concerns that require admin credentials. Exposing them through a
least-privilege, node-enrolled SDK would break the privilege boundary. The
runtime-relevant surface is the gate (Mudra), gateway routing (Marg), and safety at
the gateway (Drishti).

## Building the bindings

The Python wheel is abi3 for CPython 3.9 and newer, one wheel per platform, built
with maturin:

```
maturin build --release -m crates/niyam-sdk-python/Cargo.toml
```

The Node addon is built with the napi CLI:

```
cd crates/niyam-sdk-node && npm install && npm run build
```
