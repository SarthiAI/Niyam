# Niyam

Niyam is a self-hosted AI governance platform. An enterprise installs it once and
then controls every AI call and response through a single authority. It routes model
traffic through a gateway, protects sensitive data (PII, PHI, secrets) on the way in
and out, deterministically decides what AI agents are allowed to do by policy, and
keeps a tamper-proof, post-quantum-signed record of everything. Security authors the
rules centrally, and every team's AI enrolls to that central authority and cannot
weaken it locally.

## The seven things it does

1. One place to set the rules. Policy is authored once, centrally, and compiled and
   distributed to every node.
2. Enforcement at every touchpoint. The model call (Marg), the action (Kavach and
   Mudra), and the data (Drishti) are each blockable in real time, not merely logged.
3. Sensitive data never leaks. Content safety redacts or refuses PII, PHI, and
   secrets on both the request and the response.
4. Everything is provable. Every decision lands in one post-quantum-signed audit
   chain that the control plane re-verifies independently.
5. It maps to the law by itself. Signed compliance bundles map evidence to ISO 42001,
   the EU AI Act, and NIST AI RMF.
6. Models are tested continuously. Signed evaluation evidence proves a model refuses
   what it should and answers what it should.
7. The center governs, and teams cannot weaken it. Every node and SDK enrolls, pulls
   policy, and pushes audit. Nothing overrides policy locally.

## What it is made of

Niyam assembles three independent libraries, consumed as pinned crates.io
dependencies:

- Kavach: the action gate and the post-quantum audit chain. The trust root.
- Marg: the LLM traffic gateway. It embeds Kavach.
- Drishti: content safety (prompt injection, PII and PHI, output safety).

Plus five pieces built inside this repository:

- niyam-types: the shared contract (audit chain format, Principal identity, policy
  artifact).
- Mudra: agent identity and post-quantum capability tokens, gated at the tool
  boundary.
- Lipi: the policy compiler. One policy source, compiled and distributed centrally.
- Pariksha: the evaluation harness. Signed model and agent evidence.
- Pramana: the regulatory mapper. ISO 42001, EU AI Act, and NIST evidence bundles.

And the keystone that turns tools into governance:

- The control plane: the central brain. It holds policy, keys, and the trust root,
  aggregates every node's audit, and serves the admin console. Data-plane nodes and
  SDKs enroll to it, pull policy, push audit, and cannot override it.

## Shape

One `niyam` binary, mode-selected. Control-plane mode serves the embedded console and
the admin API. Data-plane mode enforces (gateway, safety, gate) and enrolls to the
control plane. The console is built at compile time and embedded into the binary, so
one static file is the whole control plane.

One unified SDK is the only non-binary way to consume Niyam. It is a native module
for Python (`pip install niyam`) and Node (`@niyam/sdk`), built on one shared Rust
core, for teams that embed the gate in their own agent code.

## Quick start

Stand up a control plane and a governed node with Docker:

```
cd deploy
docker compose up --build
```

This starts the control plane (console and admin API on port 9090) and one
data-plane node in the `full` profile (governed gateway on port 8080), enrolled to
the control plane. Open the console at `http://localhost:9090`, sign in with the
admin token, author a policy, mint a client key, then point an OpenAI-compatible
client at `http://localhost:8080/v1` with that key.

To run without Docker, build the binary and use the profile templates:

```
cargo build -p niyam --release
niyam run --profile control --config examples/profiles/control.toml
niyam run --profile full    --config examples/profiles/full.toml
```

## Deployment profiles

The same binary serves every role. Pick a profile with `--profile`:

| Profile         | What runs                                                        | Serves          |
|-----------------|-----------------------------------------------------------------|-----------------|
| `control`       | policy, keys, capability issuer, audit aggregation, console      | 9090            |
| `gateway`       | LLM gateway (Marg) plus Kavach gate plus PQ audit                | 8080            |
| `safety`        | gateway plus Drishti content safety (embedded)                   | 8080            |
| `full`          | safety plus the Marg admin router                                | 8080 and /admin |
| `safety-server` | the content-safety models as a shared service (put it on a GPU)  | 8443            |
| `gate`          | the embedded action gate, as the SDK, inside your own app        | in your app     |

Content safety runs two ways from the one binary: **embedded** (the `safety`/`full`
gateway loads the models itself, the default) or **remote** (`[safety] mode = "remote"`
points a gateway at a `safety-server` box, ideally a GPU one). Same decisions either way;
the split lets safety scale independently and off the gateway's critical path. See
`docs/CONFIGURATION.md` and `docs/CAPACITY.md`.

## Documentation

- `docs/ARCHITECTURE.md`: the pieces, the two planes, and the trust model.
- `docs/OPERATIONS.md`: running, profiles, upgrades, and the release pipeline.
- `docs/CONFIGURATION.md`: every config field, per profile.
- `docs/SDK.md`: embedding the gate in Python and Node.
- `docs/API.md`: the control-plane HTTP API.
- `docs/SECURITY.md`: the trust and threat model, and how to report an issue.
- `docs/CAPACITY.md`: measured per-instance capacity and cloud sizing.
- `docs/NEGATIVE-TESTING.md`: the fail-closed guarantees and how they were verified.
- `deploy/README.md`: Docker, Helm, and model-cache provisioning.

## Principles

- Every runtime governance decision is deterministic code. Models run only at the
  edges (Drishti classifiers, Lipi build-time authoring), never in the hot path.
- Post-quantum from day one. Every signature is ML-DSA-65 hybrid with Ed25519.
- Self-hosted only. Data and audit never leave the enterprise.
- Independent pieces are pinned from crates.io. The Kavach line Niyam pins equals the
  Kavach line Marg embeds, so the trust root is a single copy.

## License

Elastic License 2.0 (LicenseRef-Elastic-2.0).
