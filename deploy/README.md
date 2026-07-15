# Deploying Niyam

One release, one image, five profiles. An enterprise stands up **one control
plane**, and each team provisions its slice. Every profile is the *same* binary in
a different composition, never a cut-down build.

## Profiles

| Profile | What runs | Serves | How to deploy |
|---|---|---|---|
| `control` | central brain: policy, keys, capability issuer, audit aggregation, embedded console | `:9090` console + admin API | one per enterprise |
| `gateway` | LLM traffic gateway (Marg) + Kavach gate (enforce) + PQ audit | `:8080` OpenAI-compatible | binary / image |
| `safety`  | gateway + Drishti content safety (PII/injection/output) | `:8080` | binary / image |
| `full`    | safety + the Marg admin router mounted | `:8080` (+ `/admin`) | binary / image |
| `gate`    | the embedded action gate | in your app | `pip install niyam` / `@niyam/sdk` |

Select a profile at run time:

```
niyam run --profile control --config profiles/control.toml     # or NIYAM_PROFILE=control
niyam run --profile gateway --config profiles/gateway.toml
niyam run --profile full    --config profiles/full.toml
```

`gate` is the SDK - a team imports `niyam` (Python) or `@niyam/sdk` (Node), enrolls,
and wraps its tool dispatch. See `crates/niyam-sdk-python` / `crates/niyam-sdk-node`.

## Bill of materials

Every binary carries the exact version train it was built from:

```
niyam bom        # prints the pinned Kavach / Marg / Drishti + native crate set
```

The release refuses to build unless the trust root is coherent:

```
scripts/check-coherence.sh Cargo.lock   # one resolved Kavach line, or fail
```

## Docker

```
cd deploy
docker compose up --build            # control plane + a full-profile node, enrolled
# point an app at http://localhost:8080/v1 with a minted client key
```

The image is a glibc-dynamic, non-root debian-slim build (ADR-016: the ONNX
runtime is `dlopen`ed, so the binary cannot be fully-static). It bundles a pinned,
sha256-verified `libonnxruntime` at `/opt/niyam/lib` with `ORT_DYLIB_PATH` set, so
the safety classifiers work out of the box. Same image for every profile; the
`command` picks the profile. `control`/`gateway` carry the runtime but never load
it. Models are not baked into the image (they live in the cache volume, below).

## Kubernetes (Helm)

```
helm install niyam-control ./deploy/helm --set profile=control
helm install niyam-gw      ./deploy/helm --set profile=gateway \
  --set-file config=./my-gateway.toml
```

`profile` selects the composition and the service port (9090 for control, 8080 for
data-plane). Provide your own config via `--set-file config=...`, or rely on the
baked `/etc/niyam/profiles/<profile>.toml`.

## Databases: one Niyam, one Postgres

Niyam's default stores are file-based (SQLite): the control plane persists to
`control-state.db`, and a dev gateway can use a SQLite Marg store. That is fine for a
single control plane and most companies - back up the files and you are done.

For a large fleet, use Postgres, and configure it **once**. A top-level `[postgres]`
block is shared by every component that needs Postgres (the control-plane store and the
node's Marg store); you never point different parts of Niyam at different Postgres
connections. Keep the DSN out of the file with `env:VAR`:

```toml
[postgres]
url = "env:NIYAM_POSTGRES_URL"   # postgres://niyam:pass@db:5432/niyam

# control plane:
[control]
store_backend = "postgres"       # uses the shared [postgres]

# ...or a gateway node:
[control_plane]
marg_backend = "postgres"        # also uses the shared [postgres]
```

On Postgres the control store takes concurrent writes and appends the audit record to a
table instead of rewriting a file, which lifts the central write ceiling (see
`docs/CAPACITY.md`). Run one Postgres for the deployment and point Niyam at it once.

## Cross-OS binaries

The release pipeline (`.github/workflows/release.yml`) cross-compiles the static
`niyam` binary for all six targets on tag push:

- `aarch64-apple-darwin`, `x86_64-apple-darwin`
- `x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl` (fully static)
- `x86_64-pc-windows-msvc`, `aarch64-pc-windows-msvc`

and builds the SDK wheels + Node addons in the same run. Reproduce one target
locally:

```
scripts/build-release.sh aarch64-apple-darwin
```

(CI hosts carry the musl/mingw cross-toolchains; a single dev host builds its own
native target.)

## Content safety: the ONNX runtime and the model cache (safety / full profiles)

The `safety` and `full` profiles run all three Drishti boundaries by default:
prompt-injection (ONNX), PII redaction (regex, no model), and output-safety (ONNX).
Two things back the two ONNX legs.

**1. The ONNX runtime (`libonnxruntime`).** Drishti loads it dynamically at run time
(ADR-016). The container image already bundles a pinned, sha256-verified copy and
sets `ORT_DYLIB_PATH`, so nothing to do there. Running the binary **directly** on a
host instead, provision it once:

```
scripts/provision-models.sh --config profiles/safety.toml
# fetches the pinned libonnxruntime for this host (sha256-checked), then runs
# `niyam safety provision` to fetch + verify the models. Prints the ORT_DYLIB_PATH
# to export before `niyam run`.
```

The pinned runtime version + hashes live in `version-train.toml`
(`[external.onnx_runtime]`); `niyam bom` prints them.

**2. The model cache.** Models are pinned by reference (repo URL + sha256) in the
Drishti config, never baked into the image (ADR-017). On first start Drishti fetches
any missing model into `cache_dir` (default `/var/lib/niyam/drishti-models`), verifies
its sha256, and refuses a tampered file. Pre-warm the cache (recommended, avoids a
slow first request) with the fail-closed pre-flight:

```
niyam safety provision --config profiles/safety.toml   # exit 0 = safe to start
```

**Size the cache volume.** The two default models total **~1.4 GB** (739 MB
prompt-injection + 557 MB output-safety graphs + tokenizers). Provision a persistent
volume of **at least 4 Gi** under `cache_dir` for headroom (multiple model versions,
future models). The `control` and `gateway` profiles need no model cache.

To use your own models, a private mirror (air-gapped), or local files, edit the
`[prompt]` / `[output]` artifact `source`/`location`/`sha256` in the Drishti config.

## Running safety as a shared / GPU service (remote mode)

Everything above is **embedded** safety: each gateway loads the models and runs them on
its own CPU. Because the two AI-model filters are the throughput ceiling (see
`docs/CAPACITY.md`), you can instead run the models **once** on a dedicated box (ideally
a GPU one) and point gateways at it. That box runs **the same `niyam` binary** in
`mode = "safety-server"` - there is no separate product and no external image:

```toml
# On the GPU box - niyam AS the safety service (safety-server.toml)
[safety_server]
bind        = "0.0.0.0:8443"
drishti_config_path = "drishti.toml"   # execution_provider = "cuda" for GPU
auth_token  = "env:DRISHTI_TOKEN"
model_set   = "prod-2026-07"
```

```bash
# GPU build (links the CUDA ONNX runtime); CPU build omits --features gpu
niyam run --profile safety-server --config safety-server.toml
```

Then each gateway points at it in remote mode:

```toml
[safety]
enabled     = true
mode        = "remote"
service_url = "https://drishti.internal:8443"
auth_token  = "env:DRISHTI_TOKEN"   # never inline the secret
model_set   = "prod-2026-07"        # server on a different set answers 409 -> fail closed
fail_closed = true                   # default: block if the service is unreachable
# tls_ca_pem_path = "/etc/niyam/drishti-ca.pem"   # for a private/self-signed cert
```

A remote gateway loads **no models** (`niyam safety provision` is a no-op and needs no
model-cache volume), so it starts fast and stays small; the GPU and the model cache live
in the `drishti-server`. If the service is ever unreachable, timed out, answers non-2xx,
or serves a different `model_set`, the gateway **blocks** the call (422) instead of
letting it through ungoverned. Set `fail_closed = false` only if you deliberately prefer
availability over enforcement during a safety outage.

Run the `drishti-server` inside your own trust boundary, over TLS, with a bearer token:
request text carries the very PII and prompts the checks inspect. Never expose it on the
public internet.

**Embedded on a GPU instead.** To run the *in-process* models on a GPU (no separate
service), build with the `gpu` feature (`cargo build -p niyam --features gpu`, links the
CUDA ONNX runtime) and set `execution_provider = "cuda"` in the Drishti config. The
default CPU build is unchanged.
