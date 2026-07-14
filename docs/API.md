# Control-plane HTTP API

All endpoints are versioned under `/v1`. Node endpoints authenticate with the node
token minted at enrollment. Admin endpoints authenticate with the admin token. Both
are presented as `Authorization: Bearer <token>`.

## Node endpoints

These are what a data-plane node or an enrolled SDK uses. A node token grants exactly
these, and nothing more.

| Method | Path              | Purpose                                                        |
|--------|-------------------|----------------------------------------------------------------|
| POST   | `/v1/enroll`      | Enroll with the enrollment token. Returns a node id and token. Pins the node's public bundle. |
| GET    | `/v1/policy`      | Pull the compiled Kavach policy and its version.               |
| GET    | `/v1/keys`        | Pull the client-auth keys to install locally.                  |
| GET    | `/v1/issuer`      | Pull the capability-token issuer DID and public bundle.        |
| GET    | `/v1/revocations` | Pull the set of revoked capability-token ids.                  |
| POST   | `/v1/audit`       | Push the signed audit chain. The center re-verifies it.        |

`/v1/enroll` requires the enrollment token. The other node endpoints require a valid
node token. A node token cannot reach any admin endpoint.

## Admin endpoints

These back the CLI and the console. They require the admin token.

Policy:

| Method | Path                         | Purpose                                        |
|--------|------------------------------|------------------------------------------------|
| POST   | `/v1/admin/policy`           | Set a raw Kavach policy (legacy).              |
| GET    | `/v1/admin/policy`           | Get the current compiled policy.               |
| POST   | `/v1/admin/policy/source`    | Compile and publish a Lipi source.             |
| GET    | `/v1/admin/policy/source`    | Get the source, compiled artifact, and regulation sidecar. |
| POST   | `/v1/admin/policy/check`     | Typecheck a Lipi source without publishing.    |

Keys, nodes, audit, activity:

| Method | Path                  | Purpose                                             |
|--------|-----------------------|-----------------------------------------------------|
| POST   | `/v1/admin/keys`      | Mint a client-auth key. The token is shown once.    |
| GET    | `/v1/admin/keys`      | List keys (identity and limits only, no secrets).   |
| GET    | `/v1/admin/nodes`     | List enrolled nodes with self-report and center verification. |
| GET    | `/v1/admin/audit`     | Aggregated audit, with per-node JSONL.              |
| GET    | `/v1/admin/activity`  | The admin action log.                               |

Agents and capability tokens:

| Method | Path                                   | Purpose                                   |
|--------|----------------------------------------|-------------------------------------------|
| POST   | `/v1/admin/agents`                     | Create an agent identity. Secret shown once. |
| GET    | `/v1/admin/agents`                     | List agents.                              |
| POST   | `/v1/admin/tokens`                     | Mint a capability token. Token shown once. |
| GET    | `/v1/admin/tokens`                     | List tokens.                              |
| POST   | `/v1/admin/tokens/{id}/revoke`         | Revoke a token by id.                     |
| GET    | `/v1/admin/issuer`                     | The issuer DID and public bundle.         |

Evidence and compliance:

| Method | Path                                    | Purpose                                     |
|--------|-----------------------------------------|---------------------------------------------|
| POST   | `/v1/admin/evidence`                    | Submit signed eval evidence. Re-verified.   |
| GET    | `/v1/admin/evidence`                    | List submitted evidence runs.               |
| GET    | `/v1/admin/compliance/frameworks`       | List built-in frameworks.                   |
| POST   | `/v1/admin/compliance/bundle`           | Generate and sign a compliance bundle.      |
| GET    | `/v1/admin/compliance/history`          | Compliance report history.                  |

## Health

`GET /niyam/health` returns `ok` on both planes and requires no auth.

## Authentication failures

A missing or malformed bearer token returns 401. A node token on an admin endpoint
returns 401. A wrong enrollment token on enroll returns 401. Nothing degrades to an
unauthenticated success.

## The embedded console

Any path not matched above is served by the embedded single-page console, with a
fallback to `index.html`. The node and admin routes are matched first, so they are
never shadowed by the console.
