# Architecture

Niyam is one control plane (the central authority) and any number of data-plane
nodes and embedded SDKs (the enforcement surface). Everything enrolls to the control
plane, pulls policy, and pushes a signed audit record. Nothing overrides policy
locally.

## The two planes

### Control plane

The control plane is the central brain. It runs as `niyam run --profile control`. It
holds the policy source of truth, mints client keys and agent capability tokens, is
the capability-token issuer, aggregates every node's audit, and independently
re-verifies each pushed chain against the node's pinned public key. It serves an
embedded web console and an admin API on one listener. There is one control plane per
enterprise.

State lives in memory for fast reads and is written through to a pluggable store per
change (SQLite by default, or the shared Postgres for a large fleet), so reads stay
fast while writes scale (ADR-025). It holds the node registry, minted keys, the policy
source and its compiled artifact, registered agents and tokens, submitted evaluation
evidence, and generated compliance reports; the aggregated audit is an append-only
table. Postgres is configured ONCE in the shared `[postgres]` block and used by every
component that needs it (the control store, the node's Marg store): one Niyam, one
Postgres.

The aggregated audit is NOT held in memory. Each node record in RAM carries only its
audit METADATA (entry count, last hash, verified flags); the audit chain itself lives
only in the append-only table and is served from there on demand, paged per node, when
the console or an export reads it (ADR-026). So control-plane resident memory is bounded
by the node count, not by total audit volume, however large the fleet's history grows.
The per-record post-quantum re-verification a node's push triggers runs on a blocking
worker pool, so many nodes' pushes verify in parallel rather than serializing on the
request loop.

### Data plane

A data-plane node runs as `niyam run --profile gateway|safety|full`. It composes
three enforcement boundaries over one listener, all writing to one shared audit
chain:

- The call boundary (Marg): an OpenAI-compatible gateway. Model traffic flows through
  it, and the embedded Kavach gate records a permit or refuse verdict for every
  request.
- The data boundary (Drishti): content safety, wired as two Marg content hooks. The
  request hook scores prompt injection and redacts PII before the model sees it. The
  response hook classifies output safety. The models run either **embedded** in the
  gateway (default) or on a shared **safety-server** the gateway calls in remote mode
  (`niyam run --profile safety-server`, ideally on a GPU box) - the same decisions
  either way. A remote safety backend that goes unreachable **fails closed** (the
  gateway blocks rather than passing an ungoverned call), by default.
- The action boundary (Kavach and Mudra): the deterministic policy gate. On the
  gateway it gates model calls. In the SDK it gates agent tool calls against a
  capability token.

At startup a node enrolls, pulls and applies the central policy (it writes the policy
to disk before the gateway assembles), installs the control-plane-minted client keys
into its local key store, and then serves. On an interval it refreshes the central
policy, and pushes its signed audit chain to the control plane.

## The unified SDK

The SDK is the only non-binary consumption path. A team that embeds the gate in its
own agent code installs one native module (`pip install niyam-sdk` or `niyam-sdk`),
enrolls to the control plane exactly like a node, and wraps its tool-dispatch layer
once with `GovernedGate.dispatch`. Enforcement is deterministic and in-process: the
SDK builds a real Mudra dispatch guard from the centrally pulled policy, the issuer
bundle, and the revocation set, over its own post-quantum audit chain. There is no
network round trip per action. Policy is pulled and never authored locally, so an
embedded gate is centrally governed.

One binding-agnostic Rust core (`niyam-sdk-core`) holds all the logic. The Python
(PyO3) and Node (napi) bindings are thin wrappers over it, so their behavior cannot
diverge.

## The trust model

Every signature, in the audit chain and in every capability token, is ML-DSA-65
hybrid with Ed25519, matching Kavach. A hybrid verifier rejects a PQ-only payload and
vice versa.

The audit chain is a hash-linked, signed sequence of entries. Each node signs with
its own keypair, whose public half it registers with the control plane at enrollment.
The control plane re-verifies each pushed chain itself, against that pinned public
key, rather than trusting the node's self-report. The node view distinguishes the
node's self-report from the center's own verification, and the center's is the
authoritative one.

Capability tokens are post-quantum bearer credentials. The issuer (the control plane)
signs a grant naming the subject agent and the action scopes it may use, with a
validity window. The grant is the security ceiling. A holder may attenuate its own
token by appending a signed layer that only narrows, never widens. Authorization
policy stays central in Kavach: the token scope is the ceiling, and the central
policy still gates each action.

## Enforcement is deterministic

Every runtime governance decision is deterministic code. The policy gate is a pure
evaluation over the pulled policy. Capability verification is signature and window
checking. The audit append is a signing operation. No model runs in the enforcement
loop. Models run only at the edges: Drishti's small measured classifiers at the data
boundary, and Lipi's build-time, human-reviewed policy authoring.

## Data flow: a governed model call

1. An application sends a chat request to a gateway node with a minted client key.
2. Marg authenticates the key. An unauthenticated request is refused before the gate.
3. The Drishti request hook scores prompt injection and redacts PII. If injection
   scores above the threshold, or a PII policy refuses, the request is rejected.
4. The Kavach gate evaluates the central policy and records a permit or refuse verdict
   into the shared audit chain.
5. On permit, Marg forwards the (redacted) request to the provider.
6. The Drishti response hook classifies the output. Unsafe output is rejected.
7. The node pushes its signed audit chain to the control plane, which re-verifies it.

## Data flow: a governed agent action

1. An agent holds a capability token minted centrally for its DID.
2. The application wraps its tool dispatch with `GovernedGate.dispatch(token, action,
   resource)`.
3. The SDK verifies the token against the issuer bundle, checks the action is within
   scope, checks it is not revoked, then runs the central policy gate.
4. The decision is recorded in the SDK's own signed audit chain and pushed to the
   control plane. The tool runs only if allowed.

## Version coherence

A Niyam release pins one tested-together set of every piece, the bill of materials,
printed by `niyam bom` from the version train embedded in the binary. The Kavach
minor line Niyam pins must equal the Kavach line Marg embeds, so Cargo resolves a
single copy of the trust root. `scripts/check-coherence.sh` enforces this from
`Cargo.lock` as a release gate.
