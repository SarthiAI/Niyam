# Running Niyam

The single `niyam` binary has these subcommands:

- `niyam run --config <file>` runs a node. The config's `mode` selects `data-plane`
  (gateway + safety + gate) or `control-plane` (the central brain).
- `niyam ctl <cmd> --server <url> --token <admin>` is the admin CLI against a
  control plane.
- `niyam lipi <cmd>` compiles/typechecks a policy source locally.
- `niyam pariksha <cmd>` runs eval suites and produces signed evidence (see D).
- `niyam pramana <cmd>` builds signed, auditor-ready compliance bundles (see E).

Everything writes to one shared, post-quantum-signed audit chain.

---

## A. Single data-plane node (P01, no control plane)

1. Copy `niyam.toml` and `niyam.marg.toml` next to where you run the binary.
2. Set your provider key so no secret lives in a file:
   ```
   export OPENAI_API_KEY=sk-...
   ```
3. Run it:
   ```
   niyam run --config niyam.toml
   ```
   It logs `niyam data-plane listening` on `0.0.0.0:8080`.
4. Health check: `curl http://localhost:8080/niyam/health` -> `ok`.
5. Point an OpenAI client at it: `POST http://localhost:8080/v1/chat/completions`.
   The request flows through Marg, the embedded Kavach gate logs a verdict to the
   shared chain, and Drishti checks run if the safety plane is enabled.
6. Ctrl-C. On shutdown niyam exports the chain to `audit/niyam-chain.jsonl` and
   verifies it end to end.

---

## B. Control plane + an enrolled node (P02)

This is the governed setup: a central control plane holds the policy and mints
keys; a node enrolls, enforces the central policy, and pushes audit that the
control plane independently re-verifies.

Files: `niyam-control.toml`, `niyam-node-enrolled.toml`,
`niyam-node-enrolled.marg.toml`, `central-policy.toml`. Change the placeholder
tokens in the control config first.

1. Start the control plane:
   ```
   niyam run --config niyam-control.toml         # listens on 127.0.0.1:9090
   ```
2. Set the central policy (validated before it is accepted):
   ```
   niyam ctl --server http://127.0.0.1:9090 --token CHANGE_ME_admin_token \
     policy set central-policy.toml
   ```
3. Mint a client-auth key (the token is printed once, store it):
   ```
   niyam ctl --server http://127.0.0.1:9090 --token CHANGE_ME_admin_token \
     key mint --principal my-app --kind service
   ```
4. Start the node (it enrolls, pulls + applies the central policy, installs the
   key, then serves). The enrollment token must match the control plane's:
   ```
   export OPENAI_API_KEY=sk-...
   niyam run --config niyam-node-enrolled.toml   # listens on 0.0.0.0:8080
   ```
   The node log shows `enrolled`, `applied central policy`, and
   `installed client-auth keys`.
5. Send an authenticated request with the minted token:
   ```
   curl -X POST http://localhost:8080/v1/chat/completions \
     -H "authorization: Bearer <the minted marg_live_ token>" \
     -H 'content-type: application/json' \
     -d '{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}'
   ```
   The central policy permits it; the verdict is logged to the node's chain.
6. See the estate from the control plane:
   ```
   niyam ctl --server http://127.0.0.1:9090 --token CHANGE_ME_admin_token nodes
   niyam ctl --server http://127.0.0.1:9090 --token CHANGE_ME_admin_token audit export --out agg.jsonl
   ```
   `nodes` shows each node's `node_verified` (self-report) and `center_verified`
   (the control plane's own independent verification, the authoritative one).

---

## D. Signed eval evidence (P06, Pariksha)

Test a model or agent and sign the results into the same audit chain, so there is
tamper-proof proof it refuses what it should and answers what it should.

1. Run the example suite offline against the built-in mock target:
   ```
   niyam pariksha run examples/pariksha-suite.toml --mock
   ```
   It prints per-case PASS/FAIL, a weighted pass rate against the suite's bar, and
   signs one entry per case into a chain (self-verified on the way out).
2. Write the signed bundle to a file and verify it independently:
   ```
   niyam pariksha run examples/pariksha-suite.toml --mock --out evidence.json
   niyam pariksha verify evidence.json
   ```
   `verify` re-checks the chain and every separately-signed judge attestation.
3. Submit it to the control plane (from B), where it is re-verified and appears in
   the console's **Evidence** view:
   ```
   niyam pariksha run examples/pariksha-suite.toml --mock --submit \
     --server http://127.0.0.1:9090 --token CHANGE_ME_admin_token
   ```
4. Generate a "should refuse" suite straight from the central policy (every
   `refuse` rule becomes a behavioral probe the model must decline):
   ```
   niyam pariksha from-policy --server http://127.0.0.1:9090 \
     --token CHANGE_ME_admin_token --out refuse.suite.toml
   niyam pariksha run refuse.suite.toml --mock --submit \
     --server http://127.0.0.1:9090 --token CHANGE_ME_admin_token
   ```
   To test a real model instead of the mock, drop `--mock` and pass
   `--target-kind openai --target-url <url> --target-model <model> --api-key-env <ENV>`.

---

## E. Signed compliance bundles (P07, Pramana)

Turn the policy and the signed eval evidence into an auditor-ready bundle, mapped to
a framework, signed by the control plane, and independently re-verifiable.

1. List the built-in frameworks:
   ```
   niyam pramana frameworks           # iso-42001 (starter), eu-ai-act, nist-ai-rmf
   ```
2. With a control plane running (from B), publish a policy whose rules carry
   regulation refs, and submit an eval run tagged with the same refs:
   ```
   niyam ctl --server http://127.0.0.1:9090 --token CHANGE_ME_admin_token \
     policy apply examples/compliance-policy.toml
   niyam pariksha run examples/compliance-evals.toml --mock --submit \
     --server http://127.0.0.1:9090 --token CHANGE_ME_admin_token
   ```
3. Generate + sign an ISO 42001 bundle and save it. Each control comes out
   **satisfied** (passing evidence), **at risk** (a failing eval linked to it),
   **partial** (policy coverage but untested), or **gap** (nothing):
   ```
   niyam pramana bundle --framework iso-42001 --out iso.bundle.json \
     --server http://127.0.0.1:9090 --token CHANGE_ME_admin_token
   ```
4. Verify the signed bundle independently - the top-level signature and every
   embedded evidence chain:
   ```
   niyam pramana verify iso.bundle.json
   ```
   The same bundle can be generated and downloaded from the console's **Compliance**
   view, where each control opens to show its evidence, policy coverage, and gaps.

---

## Turning on the safety plane (Drishti)

The `safety` and `full` profiles turn on all three checks (prompt-injection + PII +
output-safety) using `profiles/drishti.toml`, which pins the two ONNX models by
reference (repo + sha256). Provision the runtime + models once with
`scripts/provision-models.sh --config profiles/safety.toml` (bare metal; the
container image bundles the runtime), then run the profile. To enable safety on a
hand-written config instead, set `safety.enabled = true` and
`safety.drishti_config_path`. The checks run as Marg content hooks. See
`deploy/README.md` ("Model cache") and ADR-016 / ADR-017.

## Notes

- `SQLX_OFFLINE=true` is only needed to *build* Marg's storage layer, not to run.
- With `[audit].keypair_path` set, the node's signing key persists across restarts
  and its public half is what the control plane pins for verification.
