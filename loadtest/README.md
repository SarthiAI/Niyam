# P15 cloud-scale validation harness

Everything needed to deploy the whole hardened Niyam on real cloud infrastructure and
drive it end to end: a throughput sweep per instance type, a control-plane fleet-scale
test, SDK-at-scale, and a multi-hour soak/leak-hunt. The measured results are written
up in [`../docs/CAPACITY.md`](../docs/CAPACITY.md); this directory is the reproducible
method behind those numbers.

## Layout

```
loadtest/
├── upstream/nginx.conf     fake OpenAI upstream (canned completion, never the bottleneck)
├── k6/
│   ├── chat.js             gateway hot path: authenticated governed chat calls
│   ├── policy_pull.js      control-plane hot path: node policy pull (fleet steady state)
│   ├── enroll_storm.js     control-plane write ceiling: concurrent enrollment
│   └── health.js           unauthenticated axum baseline
├── sdk/sdk_bench.py        embedded-gate dispatch throughput, 1..N threads
├── fleet/run_fleet.sh      launch N real gateway nodes (enroll + refresh + signed push)
├── fleet/stop_fleet.sh     stop them
├── observe/soak_observe.sh per-process leak trend from /proc (rss, fds, threads, conns)
├── civo/cloud-init.yaml    Docker + k6 bootstrap for a Civo Ubuntu instance
└── helm-values/            per-profile Helm overrides for a Civo K3s deploy
```

## Substrate

Two substrates, one image, because the exit criteria pull in two directions:

- **Raw Civo instances** for the capacity sweep, fleet, SDK, and soak. Clean per
  instance-type numbers (no k8s network in the path) and full SSH access to `/proc`
  for the leak hunt.
- **Civo K3s + the Helm chart** ([`../deploy/helm`](../deploy/helm)) for the
  orchestrated deployment: control + gateway + safety + full + SDK load, enrollment,
  governed traffic, audit push, and the HA reality check.

The image is built once, natively, on a Civo amd64 builder instance (the build host is
arm64), then distributed by `docker save` to the raw instances and pushed to an
anonymous ephemeral registry (`ttl.sh`) for the K3s pulls.

## Method (raw instances)

1. Provision (mum1): a builder/ops box, a control-plane box, an nginx-upstream box, a
   load-generator box, and one gateway box per instance type in the sweep. Bootstrap
   each with `civo/cloud-init.yaml`.
2. On the builder: build the image (`docker build -f deploy/Dockerfile`), `docker save`
   it, and copy to the gateway/control boxes; build the SDK wheel (`maturin build`).
3. Start the control plane, publish a policy that permits `marg.chat.*` and the SDK
   action, and mint a client key (`marg_live_`) and a capability token.
4. Start nginx (`upstream/nginx.conf`) and point each gateway's Marg
   `[providers.openai].base_url` at it.
5. **Sweep**: from the load box run `k6/chat.js` at rising VUs against each gateway size
   until the fast-503 load-shed knee. Repeat safety-on for the delta, and run
   `policy_pull.js` / `health.js` against the control plane.
6. **Fleet**: `fleet/run_fleet.sh` starts N real nodes; watch the control plane serve
   their refresh cycle and independently verify their pushed chains, and drive
   `policy_pull.js` at high VUs for the read ceiling.
7. **SDK**: `sdk/sdk_bench.py` with `THREADS=1,2,4,8,16` (`MODE=isolated` for aggregate
   capacity, `MODE=shared` for the single-gate ceiling).
8. **Soak**: hold a steady, no-shed load for hours while `observe/soak_observe.sh`
   trends RSS, fds, threads, and connections on the gateway, control plane, and SDK
   host once a minute. Flat handle counts = no leak.

## Method (Helm on K3s)

```
civo kubernetes create niyam-p15 --size g4s.large --nodes 3 --wait --save
IMG=ttl.sh/<uuid>            # docker push from the builder
helm install niyam-control ./deploy/helm -f loadtest/helm-values/control.yaml \
  --set image.repository=$IMG --set image.tag=<tag> --set-file config=<control.toml>
helm install niyam-gw ./deploy/helm -f loadtest/helm-values/gateway.yaml \
  --set image.repository=$IMG --set image.tag=<tag> --set-file config=<gateway.toml>
# safety/full likewise with their values files; drive load from an in-cluster job.
```

Everything is torn down at the end (`civo kubernetes remove`, `civo instance remove`),
with a cost note recorded in the capacity report.
