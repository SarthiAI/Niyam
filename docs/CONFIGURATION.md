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

| Field                 | Type   | Default | Meaning                                             |
|-----------------------|--------|---------|-----------------------------------------------------|
| `enabled`             | bool   | `false` | Whether the Drishti safety plane runs.              |
| `drishti_config_path` | string | none    | Path to the Drishti config (required when enabled). |
| `injection_threshold` | float  | `0.5`   | Prompt-injection score at or above which a request is rejected. |
| `redact_pii`          | bool   | `true`  | Whether to redact PII in the request body.          |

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
| `marg_sqlite_path`      | string | none    | Legacy shorthand for a SQLite store at this path (dev only). Superseded by `[control_plane.marg_storage]`. |

### `[control_plane.marg_storage]` (the node's Marg store)

Where the node installs control-plane-minted keys and applies central budgets. It
**must be the same store the gateway uses** (the Marg `[storage]`), or the gateway
will not see the synced keys and budgets. **Use Postgres in production**; SQLite is a
single-file, single-node dev store and should not back a production gateway.

| Field             | Type   | Default | Meaning                                                            |
|-------------------|--------|---------|--------------------------------------------------------------------|
| `backend`         | string | none    | `"postgres"` (production) or `"sqlite"` (dev).                      |
| `url`             | string | none    | Postgres DSN. Use `env:VAR` to read it from the environment (keeps the password out of the file). |
| `path`            | string | none    | SQLite file path (sqlite backend only).                            |
| `max_connections` | int    | `10`    | Postgres pool max.                                                  |
| `min_connections` | int    | `1`     | Postgres pool min.                                                  |

Example (production):

```toml
[control_plane.marg_storage]
backend = "postgres"
url = "env:NIYAM_MARG_DATABASE_URL"   # postgres://niyam:pass@db:5432/marg
max_connections = 10
```

## `[control]` (control-plane)

Present when `mode = "control-plane"`.

| Field                  | Type   | Default              | Meaning                                             |
|------------------------|--------|----------------------|-----------------------------------------------------|
| `bind`                 | string | `127.0.0.1:9090`     | The console and admin listener.                     |
| `store_path`           | string | `control-state.json` | The persistent store.                               |
| `admin_token`          | string | generated            | Gates the CLI, console, and admin API. If unset, one is generated and printed on boot. |
| `enrollment_token`     | string | none                 | Bootstrap token nodes present to enroll (required). |
| `issuer_keypair_path`  | string | `issuer-keypair.bin` | The capability-token issuer key, loaded or generated on first run. |
| `issuer_did`           | string | `did:web:niyam.control-plane` | The issuer DID stamped on minted tokens.   |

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
