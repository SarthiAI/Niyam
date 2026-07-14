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
`--profile control|gateway|safety|full`, or set `NIYAM_PROFILE`, or declare
`profile = "..."` in the config. A profile composes the planes and the config
supplies the specifics. The `gate` profile is the SDK, not a binary run.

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

Back up the control-plane store (`[control].store_path`) and the issuer keypair
(`[control].issuer_keypair_path`). Back up each node's audit signing key
(`[audit].keypair_path`): losing it makes that node's past chain unverifiable. The
store is the source of truth for policy, keys, agents, tokens, evidence, and
compliance history.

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
