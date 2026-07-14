# Capacity and performance

This document reports measured per-instance capacity and gives sizing math for cloud
deployment. It is honest about its boundary: these numbers were measured on one local
host, not on cloud instances. Use the per-core figures and the reproduction method to
confirm on your own target instances.

## Test environment

- Host: 8 cores, 8 GB RAM (Apple Silicon, arm64).
- Build: release binary (`cargo build -p niyam --release`, thin LTO, one codegen unit).
- Upstream: a local concurrent stub returning a fixed chat completion, so the provider
  is not the bottleneck. Its own ceiling on this host was about 16,000 rps.
- Load tool: k6, constant virtual users (VUs), 8 to 15 second runs.

Because this is an 8-core host shared with the control plane, the upstream, and the
load generator, the absolute numbers are conservative. Treat them as a floor and read
the per-core figures for scaling.

## Headline numbers

| Path                                   | Throughput           | Latency (p50 / p99) | Errors |
|----------------------------------------|----------------------|---------------------|--------|
| Health endpoint (axum baseline), node  | 71,000 rps           | 0.38 ms / 4.1 ms    | 0%     |
| Health endpoint, control plane         | 46,600 rps           | -                   | 0%     |
| Control-plane policy pull (node-authed)| 30,993 rps           | -                   | 0%     |
| Gateway, safety off (auth+gate+audit+forward) | 5,539 rps     | 1.38 ms / 8.79 ms   | 0%     |
| Gateway, safety on (adds PII redaction)| 5,244 rps            | 1.47 ms / 8.08 ms   | 0.01%  |
| SDK dispatch, in-process gate, 1 thread| 1,071 decisions/sec  | 0.96 ms each        | 0%     |
| SDK dispatch, 8 threads                | 4,593 decisions/sec  | -                   | 0%     |

## What each number means

### Gateway (the model-call boundary)

A governed model call goes through key authentication, optional PII redaction, the
deterministic policy gate, one post-quantum audit signature, and the forward to the
provider. On this host it sustains about 5,500 requests per second at 10 concurrent
in-flight requests with zero errors, adding about 3 ms over the raw upstream latency.

Turning on content safety (PII redaction by regex) costs about 5 percent of
throughput and 0.1 ms of median latency. The regex data boundary is cheap. The ONNX
classifier legs (prompt injection, output safety) are not measured here because they
need model artifacts; expect their cost to be dominated by the model, not by Niyam.

### The gateway sheds load loudly, it does not fail silently

Beyond about 15 concurrent in-flight requests, the embedded gateway (Marg) returns
HTTP 503 in 1 to 2 ms rather than queuing unboundedly. This is fast-fail load
shedding, and it is the correct behavior for a governance gateway: excess traffic is
rejected with a clear status, never allowed through ungoverned and never silently
dropped. The clean, no-shed operating point on this host is roughly 5,500 rps. The
shed threshold is a Marg concurrency setting.

### Resident memory is bounded by the managed audit chain

Every governed decision appends one signed entry to an audit chain. Kavach provides a
bounded-memory chain (`ManagedAuditChain` plus a `FileAuditSink` under a
`RetentionPolicy`) that durably evicts old entries to disk and keeps resident memory
flat. The SDK uses it: dispatching 50,000 times held resident memory flat at about
50 MB of growth while the chain grew to 692 MB on disk, and the full chain still
verified. So a long-running embedded gate does not grow memory without bound; it grows
disk.

The gateway node uses the managed chain too. Marg 0.1.5 accepts an injected
`ManagedAuditChain` (`with_managed_audit_chain`), and Niyam's data-plane audit plane
injects one. Under gateway load the chain's own counters read a resident window of
about 4 MB with a healthy sink and entries evicting to disk, so the audit chain does
not grow resident memory without bound; it grows disk. Any larger process RSS seen
under a synthetic request flood is Marg's own request handling and the allocator
retaining freed pages, which is separate from the audit chain and not a leak.

Separately, the periodic push to the control plane sends the whole chain each interval,
which is proportional to the total number of entries. Bounding that is a distinct
follow-on (incremental push, which needs the control plane to accept appended segments
rather than a full replacement). Resident audit memory during steady state is bounded
by the managed chain on both the SDK and the gateway.

### Control plane (the central authority)

One control plane served about 31,000 policy pulls per second with zero errors. Policy
pull is the hot path for a fleet: every node and SDK polls it on an interval. At
31,000 rps, one control plane comfortably serves a very large estate. Writes (enroll,
audit push) go through a single-writer store and are correspondingly lower; they are
infrequent per node (enroll once, push on an interval), so this is not a bottleneck at
realistic fleet sizes.

### SDK dispatch (the agent-action boundary)

An in-process dispatch parses the presented capability token, verifies its
post-quantum signature, checks scope and revocation, runs the policy, and signs one
audit entry. On this host that is about 1,070 decisions per second per thread, about
0.96 ms each. The cost is dominated by post-quantum cryptography (verifying the token
and signing the audit entry), which is the security guarantee, not overhead to remove.

Because the binding releases the interpreter lock during dispatch, throughput scales
across cores: 1 thread 1,071/s, 2 threads 1,960/s, 4 threads 3,360/s, 8 threads
4,593/s on this 8-core host. Agent tool-call rates are typically far below this, so a
single embedded gate is not a bottleneck for normal agent workloads.

An available optimization, not yet applied: verify a token once and cache the verified
capability, so repeated dispatches of the same token skip the token parse and
signature verification and pay only for policy and audit. This would raise the
single-token dispatch rate substantially.

## Cloud sizing

Scale the clean per-core figures:

- Gateway: about 690 rps per core clean (5,539 rps on 8 shared cores, conservative).
  A dedicated 16-core instance should sustain on the order of 11,000 rps before
  shedding. Run several gateway nodes behind a load balancer for more; they are
  stateless enforcers that all enroll to the one control plane.
- Control plane: one instance served 31,000 policy pulls per second. A single control
  plane serves thousands of nodes. Size it for memory (the store is held in memory)
  and run it on reliable storage. It is the one stateful component; make it highly
  available with a replicated volume and a standby.
- SDK: about 1,000 decisions per second per core in-process, scaling with cores. Size
  the host to the agent's actual tool-call rate.

Memory: budget a few hundred MB per node under load, plus headroom for the audit chain
between checkpoints. Enable checkpointing for sustained high throughput.

## Reproduce

Stand up a control plane, a node, and a concurrent upstream stub, then drive load with
k6 (see the scenarios in this document). The exact scripts used are simple k6
constant-VU runs against `/v1/chat/completions` (with a minted key), `/v1/policy`
(with a node token), and `/niyam/health`, plus a Python loop timing
`GovernedGate.dispatch`. Run them on your target instance types to get numbers for
your hardware.

## Summary

- The gateway does thousands of governed calls per second per instance and fails
  closed under overload with a fast 503, never a silent pass-through.
- Content safety by regex is nearly free. The classifier legs cost is the model.
- The control plane serves tens of thousands of policy pulls per second, so one is
  enough for a large fleet.
- The SDK gate is post-quantum-crypto bound at about 1,000 decisions per second per
  core and scales across cores.
- Resident audit memory is bounded on both the SDK and the gateway by Kavach's managed
  audit chain (old entries spill to disk; Marg 0.1.5 accepts the injected managed
  chain). The periodic push is now incremental (P13): each push sends only the entries
  the centre does not yet hold, so push cost is O(new), not O(total).

## Gateway process memory (P13)

The audit chain is bounded (above). The remaining growth under a sustained flood was
characterized:

- **Marg request log (disk, not RSS).** Marg records each request to its sqlite store
  (`append_request_log`). The `Storage` trait exposes reads (`recent_request_logs`,
  `query_request_logs`) but no prune, delete, or count, so the table grows unbounded on
  disk with no built-in retention. This is a disk-capacity item, not a memory leak. Niyam
  will not prune it with raw SQL (it uses only the storage API); a bounded-retention
  method on Marg's `Storage` is tracked in `MARG-REQUEST-LOG-RETENTION-WORKORDER.md`.
  Operationally, put the node's sqlite on a volume with capacity/rotation until the Marg
  method lands.
- **Streaming buffer.** Marg's `buffer_streaming_for_post_hook` (default off) buffers a
  whole streamed response in memory so an output-safety post-hook can inspect it. With
  safety on AND streaming AND this flag on, peak RSS rises by roughly the response size
  times concurrent streams. Keep it off unless output safety must run on streamed
  responses; it is off by default and Niyam does not enable it.
- **Allocator retention (the flood RSS).** The RSS that rose under a k6 flood and did not
  fall afterwards is glibc allocator arena retention: freed memory is held in per-thread
  malloc arenas rather than returned to the OS. It is retained-not-leaked and bounded by
  peak concurrency, confirmed by the audit chain itself staying ~4 MB throughout. The
  deploy image sets `MALLOC_ARENA_MAX=2`, which caps arenas and returns memory to the OS,
  holding steady-state RSS flat after a burst. jemalloc with background purge is an
  alternative for very bursty gateways.
