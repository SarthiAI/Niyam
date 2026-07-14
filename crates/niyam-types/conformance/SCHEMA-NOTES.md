# SCHEMA-NOTES: the true Kavach 0.1.2 schema that `niyam-types` mirrors

This is the working note required by §6.1 of the extraction spec. It records the
**exact** current schema of the three shared contracts as they exist in shipped
Kavach, extracted by reading the Kavach source, not guessed. `niyam-types` mirrors
what is written here. If this note disagrees with a checked-in fixture, the fixture
wins (it is ground truth) and this note is wrong.

- **Source:** `github.com/SarthiAI/Kavach`
- **Version:** `0.1.2`
- **Commit:** `ccd91ca90c81b689ea9493c194ce62a44337cbc7`
- **Cloned (read-only) at:** `../kavach-ref` (sibling of this crate; never modified)

The guiding rule (spec §6.1, §12): where an internal struct and its serialized
output could differ, **the wire format is the contract**. We mirror the bytes
Kavach actually writes and the messages it actually signs.

---

## 1. Audit chain format

### 1.1 `SignedAuditEntry` (the JSONL line type)

Source: `kavach-pq/src/audit.rs`. One JSON object per line; `export_jsonl`
writes each entry with `serde_json::to_string` followed by a single `\n`,
including a trailing newline after the last entry. Blank lines are skipped on
parse.

Field order (serde preserves struct declaration order - order is part of the
byte contract):

| # | Field | Type | Notes |
|---|-------|------|-------|
| 1 | `index` | `u64` | 0-based position in the chain. |
| 2 | `previous_hash` | `String` | Hex SHA-256 of the previous entry; `"genesis"` for index 0. |
| 3 | `signed_payload` | `SignedPayload` | See 1.2. |
| 4 | `entry_hash` | `String` | Hex SHA-256 of this entry (see 1.3). |

`ChainMode` (`PqOnly` | `Hybrid`) is **not** a stored field. It is *inferred*
per entry from whether `signed_payload.ed25519_signature` is present. A chain
must be uniformly one mode; any mix is a chain break.

### 1.2 `SignedPayload` (the signature envelope)

Source: `kavach-pq/src/sign.rs`. Field order:

| # | Field | Type | Serialized as |
|---|-------|------|---------------|
| 1 | `data` | `Vec<u8>` | JSON array of byte integers (serde default for `Vec<u8>`, **not** base64). |
| 2 | `ml_dsa_signature` | `Vec<u8>` | JSON array of bytes. ML-DSA-65 (FIPS 204) signature. |
| 3 | `ed25519_signature` | `Option<Vec<u8>>` | `null` in PQ-only mode; 64-byte array in hybrid mode. **Not** skipped when `None` (the key is present and `null`). |
| 4 | `key_id` | `String` | ID of the signing keypair. |
| 5 | `signed_at` | `chrono::DateTime<Utc>` | RFC3339 string via chrono's serde (e.g. `"2026-06-16T...Z"`). |
| 6 | `nonce` | `String` | UUID v4 string; replay guard. |

**The signed message** (what the signatures are actually over) is **not** the
JSON. It is composed by `compose_message`:

```
message = data ++ nonce.as_bytes() ++ signed_at.to_rfc3339().as_bytes()
```

This is the single most important detail for verification. Note `to_rfc3339()`
(which emits a `+00:00` offset) is used to build the signed bytes, while the JSON
serialization of `signed_at` uses chrono's serde form (a `Z` suffix). They are
different strings. `niyam-types` mirrors Kavach's exact `DateTime<Utc>` type, so:
re-serialization is byte-identical (same chrono serde impl), and the verifier
reconstructs the signed message with the same `.to_rfc3339()` call Kavach used.

ML-DSA-65 verify: decode the encoded signature via `EncodedSignature<MlDsa65>`
(an `hybrid_array::Array`) and verify with the encoded verifying key.
Ed25519 verify: 32-byte verifying key, 64-byte signature, standard `ed25519-dalek`.

### 1.3 Chain hash (`compute_chain_hash`)

```
entry_hash = hex( SHA256(
      index.to_le_bytes()              // 8 bytes, little-endian u64
   ++ previous_hash.as_bytes()
   ++ signed_payload.data
   ++ signed_payload.ml_dsa_signature
   ++ signed_payload.ed25519_signature (only if Some)
   ++ signed_payload.nonce.as_bytes()
   ++ signed_payload.signed_at.to_rfc3339().as_bytes()
) )
```

`hex` is lowercase, two chars per byte. Genesis `previous_hash` literal is
`"genesis"`.

### 1.4 Chain verification (`verify_chain`) - semantics to mirror

In order:
1. `detect_mode`: all entries agree on mode, else `AuditChainBroken` naming the
   first inconsistent index.
2. Verifier/chain mode parity: a hybrid verifier rejects a PQ-only chain and a
   PQ-only verifier rejects a hybrid chain (**downgrade guard**, pinned by
   `kavach-pq/tests/crypto_integration.rs::audit_chain_rejects_mode_downgrade`).
3. For each entry, in index order: `index == position`; `previous_hash ==`
   running expected hash (`"genesis"` first); signature verifies; recomputed
   `entry_hash` matches; advance expected hash.

### 1.5 `PublicKeyBundle` (verification key material, checked in alongside chains)

Source: `kavach-pq/src/keys.rs`. Field order: `id`, `ml_dsa_verifying_key`
(`Vec<u8>` encoded form), `ml_kem_encapsulation_key` (`Vec<u8>`),
`ed25519_verifying_key` (`Vec<u8>`, 32 bytes), `x25519_public_key` (`Vec<u8>`),
`created_at` (`DateTime<Utc>`), `expires_at` (`Option<DateTime<Utc>>`). Only the
ML-DSA and Ed25519 verifying keys are needed for verification; the rest are
mirrored so the bundle round-trips.

### 1.6 `AuditEntry` (the payload inside `SignedPayload.data`)

Source: `kavach-core/src/audit.rs`. This is the JSON that becomes `data` bytes.
For chain conformance it is opaque (`data` round-trips as bytes), but `niyam-types`
also offers a typed read view. Field order: `id` (Uuid), `evaluation_id` (Uuid),
`timestamp` (`DateTime<Utc>`), `principal_id` (String), `action_name` (String),
`resource` (`Option<String>`), `verdict` (String: `"permit"`/`"refuse"`/`"invalidate"`),
`verdict_detail` (String), `decided_by` (`Option<String>`), `session_id` (Uuid),
`ip` (`Option<String>`), `context_snapshot` (`Option<serde_json::Value>`).
Uuids serialize as canonical hyphenated strings; we model them as `String`
(byte-identical round-trip without pulling the `uuid` crate).

---

## 2. Permit token + envelope (the "signed permission slip")

Source: `kavach-core/src/verdict.rs` (`PermitToken`) and
`kavach-pq/src/token.rs` (`SignedTokenEnvelope`, `PqTokenSigner`).

### 2.1 `PermitToken`

Field order: `token_id` (Uuid), `evaluation_id` (Uuid), `issued_at`
(`DateTime<Utc>`), `expires_at` (`DateTime<Utc>`), `action_name` (String),
`signature` (`Option<Vec<u8>>` - the JSON-encoded envelope bytes, or `null`).

### 2.2 `canonical_bytes()` - what the permit signature is over

**Distinct from the audit `compose_message`.** No nonce, no RFC3339; uses raw
UUID bytes and unix-second timestamps:

```
canonical = token_id.as_bytes()                 // 16 raw UUID bytes (big-endian canonical order)
         ++ evaluation_id.as_bytes()            // 16 raw UUID bytes
         ++ issued_at.timestamp().to_le_bytes() // i64 unix seconds, little-endian, 8 bytes
         ++ expires_at.timestamp().to_le_bytes()// i64 unix seconds, little-endian, 8 bytes
         ++ action_name.as_bytes()
```

`signature` is excluded. `niyam-types` reconstructs this from a parsed token:
parse the UUID canonical string to its 16 bytes (inline hex parse, no `uuid`
crate); take `issued_at`/`expires_at` `.timestamp()` (chrono) for unix seconds.

### 2.3 `SignedTokenEnvelope` (the bytes stored in `PermitToken.signature`)

JSON object, field order: `key_id` (String), `algorithm` (String:
`"ml-dsa-65"` or `"ml-dsa-65+ed25519"`), `ml_dsa_signature` (`Vec<u8>`),
`ed25519_signature` (`Option<Vec<u8>>`, **`skip_serializing_if = Option::is_none"`
and `default`** - absent from JSON when `None`).

Verify semantics (`PqTokenSigner::verify`): parse envelope; algorithm/mode
guard (hybrid verifier rejects `"ml-dsa-65"`; PQ-only verifier rejects anything
but `"ml-dsa-65"`) - the permit-level downgrade guard; then ML-DSA verify over
`canonical_bytes`, plus Ed25519 in hybrid mode.

---

## 3. Principal identity contract

Kavach does **not** define a single "Principal contract" type - it consumes an
`ActionContext` (`kavach-core/src/context.rs`) and the drift detectors
(`kavach-core/src/drift.rs`) read a specific subset of its fields. The
`niyam-types::Principal` is the canonical *identity-shaped subset* plus the
trust/session signals, with a documented lossless adapter into the
Kavach-shaped context.

### 3.1 Kavach fields the adapter must target

`Principal` (`kavach-core`): `id` (String), `kind` (`PrincipalKind`, snake_case:
`user`/`agent`/`service`/`scheduler`/`external`), `roles` (`Vec<String>`),
`credentials_issued_at` (`DateTime<Utc>`), `display_name` (`Option<String>`).

`SessionState`: `session_id` (Uuid), `started_at` (`DateTime<Utc>`),
`action_count` (u64), `action_history` (`Vec<String>`), `invalidated` (bool),
`origin_ip` (`Option<IpAddr>`), `origin_device` (`Option<DeviceFingerprint>`),
`origin_geo` (`Option<GeoLocation>`).

`EnvContext`: `ip` (`Option<IpAddr>`), `device` (`Option<DeviceFingerprint>`),
`geo` (`Option<GeoLocation>`), `user_agent` (`Option<String>`).

`DeviceFingerprint`: `hash` (String), `description` (`Option<String>`).
`GeoLocation`: `country_code` (String), `region`/`city` (`Option<String>`),
`latitude`/`longitude` (`Option<f64>`).

### 3.2 Exactly which fields each drift detector reads (`drift.rs`)

This is what the adapter must place correctly so the wiring is real:

- **`GeoLocationDrift`** (`geo_drift`): `session.origin_ip` vs `environment.ip`
  (an IP change triggers it); `session.origin_geo` + `environment.geo` for the
  tolerant distance path.
- **`SessionAgeDrift`** (`session_age_drift`): `session.started_at` (age).
- **`DeviceDrift`** (`device_drift`): `session.origin_device` vs `environment.device`.
- **`BehaviorDrift`** (`behavior_drift`): `session.action_count` and session age.

So origin vs current values land in **different** structs (session = origin,
environment = current). The adapter keeps that split - that is the wiring that
makes drift fire.

### 3.3 `niyam-types::Principal` shape

Identity: `id`, `kind` (mirrors `PrincipalKind`), `roles`, `claims`
(free-form `BTreeMap<String, serde_json::Value>` - a Niyam addition; Kavach 0.1.2
has no principal-claims field, so the adapter parks it under
`ActionContext.metadata["niyam.claims"]`, lossless and documented),
`credentials_issued_at`, `display_name`. Trust/session (`TrustContext`):
`session_id`, `session_started_at`, `action_count`, `origin_ip`/`current_ip`,
`origin_device`/`current_device`, `origin_geo`/`current_geo`.

Because Principal is an **input** contract (not bytes Kavach emits), its
conformance test is an adapter round-trip (§7.3), not golden bytes.

---

## 4. Policy artifact

Source: `kavach-core/src/policy.rs`, `docs/reference/policy-language.md`, and the
real fixtures `examples/kavach.toml`, `e2e-tests/kavach_policies.toml`,
`e2e-tests/hard_policies.toml`.

### 4.1 `PolicySet` (the file)

```
#[serde(deny_unknown_fields)]
PolicySet { #[serde(rename="policy", alias="policies", default)] policies: Vec<Policy> }
```

TOML uses `[[policy]]` array-of-tables; JSON/dict use `policies`. An empty file is
valid (default-deny everything).

### 4.2 `Policy`

`#[serde(deny_unknown_fields)]`. Fields: `name` (String, required), `effect`
(`Effect`, required), `conditions` (`Vec<Condition>`, required, `[]` allowed),
`description` (`Option<String>`), `priority` (u32, default `100`).

`Effect` (snake_case): `permit` | `refuse`.

### 4.3 `Condition` - externally tagged, snake_case, `deny_unknown_fields`

Each inline table has exactly one key naming the variant:

| TOML key | Variant | Payload |
|----------|---------|---------|
| `identity_role` | `IdentityRole` | String |
| `identity_kind` | `IdentityKind` | `PrincipalKind` (snake_case) |
| `identity_id` | `IdentityId` | String |
| `action` | `Action` | String (trailing-`*`/`.​*` prefix glob) |
| `resource` | `Resource` | String (same glob) |
| `param_max` | `ParamMax` | `{ field: String, max: f64 }` |
| `param_min` | `ParamMin` | `{ field: String, min: f64 }` |
| `param_in` | `ParamIn` | `{ field: String, values: Vec<String> }` |
| `rate_limit` | `RateLimit` | `{ max: u32, window: String }` |
| `session_age_max` | `SessionAgeMax` | String (duration) |
| `time_window` | `TimeWindow` | String (window) |

`PrincipalKind`: `user`/`agent`/`service`/`scheduler`/`external`.

Completeness is enforced by `deny_unknown_fields` on `PolicySet`, `Policy`, and
`Condition`: any unrecognized key or variant in a fixture is a hard parse error,
so a silent partial parse cannot happen (§7.4).

### 4.4 Decision: invariants/drift are NOT in the policy artifact

The spec (§4.3) suggested the policy file carries "drift and invariant
configuration." **Shipped Kavach 0.1.2 does not.** Evidence:

- `kavach-core/src/invariant.rs`: `Invariant` has **no** `Serialize`/`Deserialize`
  derive and includes a `Custom(Arc<dyn Fn(&ActionContext) -> bool>)` variant -
  structurally unserializable. Invariants are built by code constructors
  (`Invariant::param_max(...)`), never parsed from a file.
- The real fixtures say so in their own comments:
  `e2e-tests/kavach_policies.toml` - "The invariant hard-cap (₹50k) lives in
  code, not here … policies can be hot-reloaded … invariants cannot."
- `PolicySet` has `deny_unknown_fields`, so a `[[invariant]]` or `[drift]` block
  would make a real policy file fail to parse.
- The grammar doc is explicit: "If syntax here does not appear in policy.rs, it
  does not exist." It documents only `[[policy]]`.

Per spec §6.1/§12 (mirror what is actually there; fixtures are ground truth), the
`niyam-types` policy artifact is exactly `PolicySet`. Drift detector knobs and
invariants are runtime/code configuration with no serialized form to mirror in
this task. When a future Kavach release gives them a wire format, the conformance
corpus will surface it and `niyam-types` gains a model under a version bump.

---

## 5. Dependency justifications (beyond §6.2's base list)

§6.2 permits `serde`, `serde_json`, a TOML crate, `ml-dsa`, the Ed25519 crate,
`thiserror`, `sha2`. Two additions, each required and pinned to Kavach's locked
versions:

- **`chrono` 0.4 (serde feature)** - Kavach's timestamps are `DateTime<Utc>`.
  Mirroring the exact type guarantees byte-identical re-serialization (identical
  serde impl) and lets the verifier reconstruct the signed message using the same
  `.to_rfc3339()` (audit) and `.timestamp()` (permit) calls Kavach signs over.
  Hand-rolling RFC3339 would reintroduce exactly the drift this task prevents.
- **`hybrid-array` 0.4** - required by `ml-dsa`'s public verify API:
  `EncodedSignature<MlDsa65>` is a `hybrid_array::Array`, and decoding a raw
  signature goes through `Array::try_from`. It is effectively part of the ml-dsa
  verify surface.

Deliberately **not** added: `uuid` (UUID canonical-string ↔ 16 bytes done inline),
`hex` (lowercase hex encode done inline), no async runtime, no HTTP, no
`getrandom` (verify-only - no key generation).
