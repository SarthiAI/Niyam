# Operations

This is the runbook for standing up, running, and upgrading Niyam.

## Stand up a control plane

```
niyam run --profile control --config control.toml
```

The control plane listens on `[control].bind` (9090 by default). Set
`admin_token` and `enrollment_token`, or let the admin token be generated and printed
on boot. Sign in to the console at the bind address with the admin token.

Author a policy, either in the console Policy view, or with the CLI:

```
niyam ctl --token <admin> policy apply policy.lipi.toml
```

Mint a client-auth key for a team's gateway traffic:

```
niyam ctl --token <admin> key mint --principal checkout-service --kind service
```

## Provision a node

```
export OPENAI_API_KEY=...
niyam run --profile full --config full.toml
```

The node enrolls, pulls and applies the central policy, installs the minted keys,
and serves. Its log shows `enrolled`, `applied central policy`, `installed
client-auth keys`, and `kavach runtime ready mode="enforce"`. Send an authenticated
request:

```
curl -X POST http://localhost:8080/v1/chat/completions \
  -H "authorization: Bearer <marg_live_ token>" \
  -H 'content-type: application/json' \
  -d '{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}'
```

## Provision an embedded gate

A team installs the SDK, enrolls, and wraps its tool dispatch. See `docs/SDK.md`.

## Observe the estate

```
niyam ctl --token <admin> nodes            # each node's self-report and center verification
niyam ctl --token <admin> audit export --out agg.jsonl
```

In the console, the Nodes view shows every node with its verification state, the
Audit view decodes the signed chain, and the Activity view lists admin actions. The
center verification is the authoritative one. A node the center cannot verify is
shown at top severity and should not be trusted.

## Profiles

The same binary and image serve every role. Pick a profile at run time with
`--profile control|gateway|safety|full|safety-server`, or set `NIYAM_PROFILE`, or
declare `profile = "..."` in the config. A profile composes the planes and the config
supplies the specifics. The `gate` profile is the SDK, not a binary run. The
`safety-server` profile runs the content-safety models as a shared service (see "Data
protection classifiers" below).

A profile overrides the config's own plane toggles. Running `--profile gateway`
against a config that enables safety will turn safety off, because the profile owns
the plane composition.

## Upgrades and the version train

A release is one tested-together set of every piece, the bill of materials. Print
what a binary pins:

```
niyam bom
```

Upgrade deliberately: bump the pins, run the coherence gate, rebuild, and roll the
control plane first, then the nodes. The Kavach line Niyam pins must equal the Kavach
line Marg embeds:

```
scripts/check-coherence.sh Cargo.lock
```

This fails if the trust root is split across more than one Kavach version. It runs
first in the release workflow and in the Docker build.

## Cutting a release

Tag a commit `v*`. The workflow in `.github/workflows/release.yml` runs the coherence
gate, then cross-compiles the static binary for all six OS and arch targets, and
builds the SDK wheels and Node addons, all from one coherent run. Reproduce one
target locally:

```
scripts/build-release.sh aarch64-apple-darwin
```

Cross toolchains (musl, mingw) live in CI. A dev host builds only its native target.

## Docker and Kubernetes

See `deploy/README.md`. One image serves every profile. The Helm chart selects the
profile with `values.profile`, which also picks the service port.

## Backups

Back up the control-plane store and the issuer keypair
(`[control].issuer_keypair_path`). The store is either a SQLite file
(`[control].store_path`, default `control-state.db`, back it up like any file) or the
shared Postgres (`store_backend = "postgres"`, back it up with your normal Postgres
backups); it is the source of truth for policy, keys, agents, tokens, evidence, and
compliance history. Back up each node's audit signing key (`[audit].keypair_path`):
losing it makes that node's past chain unverifiable.

For a large fleet use Postgres for the control store (and the node Marg store): it
takes concurrent writes and does not rewrite a whole file per change, which lifts the
central write ceiling (see `docs/CAPACITY.md`). Configure it once in the shared
`[postgres]` block; one Niyam uses one Postgres.

## Data protection classifiers

The `safety` and `full` profiles run all three Drishti boundaries by default:
prompt-injection (ONNX), PII redaction (regex, no model), and output-safety (ONNX).
The container image bundles the ONNX runtime; running the binary directly, provision
it once with `scripts/provision-models.sh` (fetches `libonnxruntime` + the models,
sha256-verified). Pre-warm and pre-flight the model cache with
`niyam safety provision --config <cfg>` (exit 0 means safe to start). Models are
pinned by reference (repo + sha256) and fetched into the cache; size the cache volume
for ~1.4 GB (at least 4 Gi). Full detail: `deploy/README.md`, the model cache section.
To use your own models, edit the Drishti config `[prompt]` / `[output]` artifacts.

### Running safety on a shared / GPU box (remote mode)

The two AI-model checks (prompt-injection, output-safety) are the throughput ceiling on
CPU (see `docs/CAPACITY.md`). To lift it, run the models once on a separate box as the
same binary in safety-server mode, and point gateways at it:

```
# On the safety box (a GPU box built with --features gpu runs the models on-device)
niyam run --profile safety-server --config safety-server.toml   # serves :8443

# Each gateway, in remote mode
[safety]
mode        = "remote"
service_url = "https://safety.internal:8443"
auth_token  = "env:DRISHTI_TOKEN"
model_set   = "prod-2026-07"     # a server on a different set answers 409 -> fail closed
fail_closed = true               # default: block if the safety service is unreachable
```

Measured on an NVIDIA A40, the safety-server ran prompt-injection at ~196 checks/sec and
output-moderation at ~100/sec (versus 17-44 and 1-4/sec in-gateway on CPU), with identical
decisions to embedded. Keep the gateway and the safety box in the same region / private
network - the request text carries the very PII and prompts the checks inspect, so never
send it across the public internet. Full config reference: `docs/CONFIGURATION.md`
(`[safety]` remote fields and `[safety_server]`).
