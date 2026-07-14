# Niyam SDK demos

Two demo agents, one Python and one Node, that embed the governed gate and guard a
couple of tool calls against a live control plane. They are identical in behaviour
because both bindings are thin wrappers over the same `niyam-sdk-core`.

## 1. Start a control plane

```
niyam run --config examples/niyam-control.toml     # mode = "control-plane"
```

## 2. Author policy and mint a capability token (admin CLI)

```
# a policy that permits email send but denies db delete (example)
niyam ctl --token <admin> policy apply --file examples/central-policy.toml
niyam ctl --token <admin> agent create --name billing-agent
niyam ctl --token <admin> token mint --subject <did> \
    --scope tools.email.send --scope tools.db.*
# copy the printed capability token JSON
```

## 3. Run a demo

Python (after `maturin develop` or installing the wheel):

```
export NIYAM_SERVER=http://127.0.0.1:9090
export NIYAM_ENROLL_TOKEN=<enrollment token from the control config>
export NIYAM_CAP_TOKEN='<capability token JSON>'
python examples/sdk/demo_agent.py
```

Node (after `npm run build` in `crates/niyam-sdk-node`, or with the dev artifact
copied to `crates/niyam-sdk-node/niyam-sdk.node`):

```
node examples/sdk/demo_agent.js
```

Each prints the enrolled node id, the policy version, the token's scopes, an
ALLOW/DENY per tool call decided in-process, and the local audit verification. The
decisions are pushed to the control plane, which re-verifies the chain against the
SDK's pinned public bundle (see the Nodes and Audit views in the console).
