# Configuration

Niyam is configured by one TOML file passed to `niyam run --config`. The `mode` (or a
`--profile`) selects control-plane or data-plane. This document lists every field.

A profile (`--profile control|gateway|safety|full`, or `profile = "..."` in the file)
composes the planes to a known-good shape, and the flag wins over the file. The
config still supplies the specifics (binds, tokens, paths, enrollment). See
`examples/profiles/` for ready templates.

## Top level

| Field     | Type   | Default        | Meaning                                           |
|-----------|--------|----------------|---------------------------------------------------|
| `mode`    | string | `data-plane`   | `data-plane` or `control-plane`.                  |
| `profile` | string | none           | Optional declared profile, overridden by `--profile`. |

## `[postgres]` (shared, all modes)

**One Niyam, one Postgres.** Configure Postgres ONCE here, and every component that
uses the `postgres` backend draws from it: the control-plane store, the node's Marg
store, and any future service. You never configure Postgres more than once, and you
never point different parts of Niyam at different Postgres connections. SQLite remains
the zero-dependency default, so a simple deployment needs no `[postgres]` block at all.

| Field             | Type   | Default | Meaning                                                            |
|-------------------|--------|---------|--------------------------------------------------------------------|
| `url`             | string | none    | Connection DSN. Use `env:VAR` to read it from the environment (keeps the password out of the file), e.g. `env:NIYAM_POSTGRES_URL`. |
| `max_connections` | int    | `10`    | Pool max.                                                          |
| `min_connections` | int    | `1`     | Pool min.                                                          |

```toml
[postgres]
url = "env:NIYAM_POSTGRES_URL"   # postgres://niyam:pass@db:5432/niyam
max_connections = 20
```

## `[server]` (data-plane)

| Field  | Type   | Default      | Meaning                                     |
|--------|--------|--------------|---------------------------------------------|
| `bind` | string | `0.0.0.0:8080` | The single listener the node serves on.   |

Point an OpenAI-compatible client at `http://<bind>/v1`.

## `[gateway]` (data-plane)

| Field              | Type   | Default | Meaning                                          |
|--------------------|--------|---------|--------------------------------------------------|
| `enabled`          | bool   | `true`  | Whether the gateway plane runs.                  |
| `marg_config_path` | string | none    | Path to the Marg config (required).              |
| `admin_mount`      | string | none    | If set, mounts Marg's admin router at this prefix. The `full` profile sets `/admin`. |

## `[safety]` (data-plane)

The safety plane runs the same three checks (prompt injection, PII, output safety)
either **embedded** (models load in-process, the default) or **remote** (a shared
`drishti-server` runs them, so inference lives on a GPU box or a dedicated service).
Both make identical decisions; only where the models run differs.

| Field                 | Type   | Default    | Meaning                                             |
|-----------------------|--------|------------|-----------------------------------------------------|
| `enabled`             | bool   | `false`    | Whether the safety plane runs.                      |
| `mode`                | string | `embedded` | `embedded` (in-process models) or `remote` (a `drishti-server`). |
| `drishti_config_path` | string | none       | Embedded mode: path to the Drishti config (required when embedded). |
| `injection_threshold` | float  | `0.5`      | Prompt-injection score at or above which a request is rejected. |
| `redact_pii`          | bool   | `true`     | Whether to redact PII in the request body.          |

### Remote mode (`mode = "remote"`)

| Field                        | Type   | Default | Meaning                                             |
|------------------------------|--------|---------|-----------------------------------------------------|
| `service_url`                | string | none    | Base URL of the `drishti-server`, e.g. `https://drishti.internal:8443` (required when remote). |
| `auth_token`                 | string | none    | Bearer token sent on every check. Use `env:VAR` to read it from the environment. |
| `model_set`                  | string | none    | Model-set id this node pins. A server on a different set answers 409, which fails closed. |
| `fail_closed`                | bool   | `true`  | When the safety service is unreachable/timed out/answers non-2xx, **block** (422) rather than allow. Set `false` to deliberately fail open on a safety outage. |
| `connect_timeout_secs`       | int    | `2`     | TCP connect timeout to the safety service.          |
| `request_timeout_secs`       | int    | `10`    | Total per-request timeout to the safety service.    |
| `tls_ca_pem_path`            | string | none    | PEM CA to trust for a private/self-signed service certificate. Unset uses the system roots. |
| `danger_accept_invalid_certs`| bool   | `false` | Accept any server certificate. In-tenant self-signed convenience only; prefer `tls_ca_pem_path`. |

**Fail-closed is the whole point of remote mode.** With `fail_closed = true` (the
default) a call is never let through ungoverned because the safety service was down:
an unreachable service, a timeout, a non-2xx answer, or a model-set mismatch all
block with 422. The embedded engine is always present, so it never triggers this
path (an embedded model fault warns and allows, exactly as before).

Point a `RemoteDrishti` only at a service inside your own trust boundary, over TLS,
with a bearer token: request text carries the very PII and prompts the checks
inspect. Never across the public internet.

**Embedded GPU.** Embedded mode runs on CPU by default. To run the in-process
models on a GPU, build the binary with the `gpu` feature (`cargo build -p niyam
--features gpu`, links the CUDA ONNX runtime) and set `execution_provider` in the
Drishti config TOML. Remote mode needs none of this: the GPU lives in the server.

**The remote server is just `niyam` too.** You do not run a separate product for
the safety service: the same binary runs it in `mode = "safety-server"` (below).
So a split deployment is `niyam` as a gateway on CPU boxes pointing at `niyam` as a
safety service on a GPU box. Nothing third-party, no external image.

## `[safety_server]` (mode = "safety-server")

Runs Niyam **as** the shared safety service: it loads the embedded Drishti engine
and serves the exact wire contract a remote-mode gateway speaks
(`POST /v1/check/{prompt,pii,output}`, `GET /v1/manifest`, `GET /readyz`). Put it on
a GPU box (build `--features gpu`, `execution_provider = "cuda"` in the Drishti
config) and point CPU gateways at it. The all-CPU embedded default still needs none
of this.

| Field                 | Type   | Default        | Meaning                                             |
|-----------------------|--------|----------------|-----------------------------------------------------|
| `bind`                | string | `0.0.0.0:8443` | Address the safety service listens on.              |
| `drishti_config_path` | string | none (required)| The models to load - the same Drishti config a safety/full gateway uses; its `execution_provider` picks CPU or GPU. |
| `auth_token`          | string | none           | Bearer token every check must present (`env:VAR` supported). Unset = no auth (dev / trusted mesh only). |
| `model_set`           | string | none           | This server's model-set id. A gateway pinning a different set gets 409 (a fail-closed block), so a model-version change can't silently alter fleet decisions. |

TLS is terminated at your ingress/mesh/proxy (the same way the control plane and
gateways are fronted in a real deployment); the service speaks plain HTTP behind it.
Run it only inside your trust boundary: request text carries the PII and prompts the
checks inspect.

## `[audit]` (data-plane)

| Field          | Type   | Default                     | Meaning                                        |
|----------------|--------|-----------------------------|------------------------------------------------|
| `hybrid`       | bool   | `true`                      | Hybrid ML-DSA-65 plus Ed25519 signing.         |
| `export_path`  | string | `audit/niyam-chain.jsonl`   | Where the chain is exported on shutdown.       |
| `keypair_path` | string | none                        | Path to the persistent audit signing key. When set, the node keeps a stable verification identity across restarts. When unset, the key is ephemeral per run. |

## `[control_plane]` (data-plane, enrolled nodes)

Present on a node that enrolls to a control plane.

| Field                   | Type   | Default | Meaning                                                    |
|-------------------------|--------|---------|------------------------------------------------------------|
| `server`                | string | none    | Control-plane base URL.                                    |
| `enrollment_token`      | string | none    | Bootstrap token, must match the control plane.             |
| `node_name`             | string | none    | This node's name in the registry.                          |
| `policy_write_path`     | string | none    | Where the pulled policy is written. Must equal the Marg `[kavach].policy_path`. |
| `marg_config_write_path`| string | none    | Optional: where to write the pulled central Marg config for transparency. |
| `push_interval_seconds` | int    | `30`    | How often to refresh policy and push audit.                |
| `marg_backend`          | string | `sqlite`| The node's Marg store backend: `"postgres"` (production; uses the shared `[postgres]`) or `"sqlite"` (dev; uses `marg_sqlite_path`). |
| `marg_sqlite_path`      | string | none    | SQLite store file (when `marg_backend = "sqlite"`).        |

### The node's Marg store

Where the node installs control-plane-minted keys and applies central budgets. It
**must be the same store the gateway uses** (the Marg `[storage]`), or the gateway
will not see the synced keys and budgets. **Use Postgres in production**; SQLite is a
single-file, single-node dev store and should not back a production gateway.

Pick the backend with `marg_backend`. A `postgres` backend draws from the shared
`[postgres]` block (one Niyam, one Postgres) - you do **not** set a separate DSN here.
A `sqlite` backend uses `marg_sqlite_path`.

```toml
[postgres]
url = "env:NIYAM_POSTGRES_URL"

[control_plane]
server = "http://niyam-control:9090"
enrollment_token = "env:NIYAM_ENROLL_TOKEN"
node_name = "gateway-1"
policy_write_path = "/var/lib/niyam/central-policy.toml"
marg_backend = "postgres"          # uses the shared [postgres] above
push_interval_seconds = 30
```

## `[control]` (control-plane)

Present when `mode = "control-plane"`.

| Field                  | Type   | Default              | Meaning                                             |
|------------------------|--------|----------------------|-----------------------------------------------------|
| `bind`                 | string | `127.0.0.1:9090`     | The console and admin listener.                     |
| `store_backend`        | string | `sqlite`             | The control-plane store: `"sqlite"` (default, zero-dependency, single box) or `"postgres"` (concurrent writers, scale; uses the shared `[postgres]`). |
| `store_path`           | string | `control-state.db`   | SQLite store file (when `store_backend = "sqlite"`). |
| `admin_token`          | string | generated            | Gates the CLI, console, and admin API. If unset, one is generated and printed on boot. |
| `enrollment_token`     | string | none                 | Bootstrap token nodes present to enroll (required). |
| `issuer_keypair_path`  | string | `issuer-keypair.bin` | The capability-token issuer key, loaded or generated on first run. |
| `issuer_did`           | string | `did:web:niyam.control-plane` | The issuer DID stamped on minted tokens.   |

The control plane keeps state in memory for fast reads and writes each change through
to the store, so reads stay fast while writes scale. For a large fleet use Postgres:

```toml
[postgres]
url = "env:NIYAM_POSTGRES_URL"

[control]
store_backend = "postgres"   # uses the shared [postgres] above
enrollment_token = "env:NIYAM_ENROLL_TOKEN"
```

## The Marg config

The gateway profiles reference a Marg config. In embed mode Niyam owns the listener,
so the Marg `[server].bind` and `[admin]` are ignored except that `[admin].enabled`
decides whether the admin router exists. The important fields:

- `[storage]`: the key/budget store. It must resolve to the **same database** the node's
  `[control_plane.marg_storage]` connects to. Use Postgres in production: `backend = "postgres"`
  and `dsn = "postgres://user:pass@host/db"` (Marg's field is `dsn`). SQLite (`backend = "sqlite"`,
  `path = "..."`) is dev only.
- `[providers.openai].base_url` and `.api_key`: the upstream provider. Use
  `api_key = "env:OPENAI_API_KEY"` so no secret lives in the file.
- `[kavach].mode`: `enforce` to gate, `observe` to permit and log.
- `[kavach].policy_path`: the compiled policy. Must equal `[control_plane].policy_write_path`.

## The Drishti config

The `safety` and `full` profiles reference a Drishti config (`profiles/drishti.toml`)
that ships all three boundaries: `[prompt]` (prompt-injection, ONNX), `[pii]` (regex
redaction, no model), and `[output]` (output-safety, ONNX). The two ONNX legs name
their models by reference (repo URL + sha256); Drishti fetches them into `cache_dir`,
verifies the hash, and refuses a tampered file. The ONNX runtime is dlopen'd at run
time (ADR-016): the container bundles it, and for a bare-metal node
`scripts/provision-models.sh` fetches it plus the models. Size the model cache under
`cache_dir` for ~1.4 GB. To use your own model, a private mirror, or a local file,
edit the `source`/`location`/`sha256` of any `[prompt]` / `[output]` artifact. See
`deploy/README.md`.

## Secrets

Never commit real tokens or keys. Change every `CHANGE_ME_*` placeholder, and prefer
injecting secrets by environment. The provider key is read from the environment by
default (`api_key = "env:OPENAI_API_KEY"`).
