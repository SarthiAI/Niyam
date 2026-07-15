#!/usr/bin/env python3
"""SDK-at-scale driver for the P15 campaign.

Measures in-process governed-dispatch throughput of the embedded gate (the
agent-action boundary). Each dispatch parses the presented capability token,
verifies its post-quantum signature, checks scope and revocation, runs the
deterministic policy, and signs one audit entry. The binding releases the GIL
during dispatch, so Python threads exercise real cores.

Two modes:
  isolated  one GovernedGate per thread (aggregate capacity of N embedded gates)
  shared    one GovernedGate dispatched by N threads (one real app, N workers;
            the audit append is serialized, so this shows the single-gate ceiling)

Env:
  NIYAM_SERVER        control-plane base url (required)
  NIYAM_ENROLL_TOKEN  enrollment token (required)
  NIYAM_CAP_TOKEN     capability token JSON, minted centrally (required)
  THREADS             worker threads (default 1)
  SECONDS             measured window after warmup (default 20)
  WARMUP              warmup seconds (default 3)
  MODE                isolated | shared (default isolated)
  ACTION              action to dispatch (default tools.email.send)
  RESOURCE            resource (default mailbox/support)
"""
import json
import os
import sys
import threading
import time

import niyam


def env(name, default=None, required=False):
    v = os.environ.get(name, default)
    if required and not v:
        print(f"missing env {name}", file=sys.stderr)
        raise SystemExit(2)
    return v


def main() -> int:
    server = env("NIYAM_SERVER", required=True)
    enroll = env("NIYAM_ENROLL_TOKEN", required=True)
    cap = env("NIYAM_CAP_TOKEN", required=True)
    threads = int(env("THREADS", "1"))
    seconds = float(env("SECONDS", "20"))
    warmup = float(env("WARMUP", "3"))
    mode = env("MODE", "isolated")
    action = env("ACTION", "tools.email.send")
    resource = env("RESOURCE", "mailbox/support")

    shared_gate = None
    if mode == "shared":
        shared_gate = niyam.GovernedGate(server, enroll, "p15-sdk-shared", sync_interval_seconds=0)

    counts = [0] * threads
    allowed = [0] * threads
    start_barrier = threading.Barrier(threads + 1)
    stop = threading.Event()

    def worker(idx):
        gate = shared_gate or niyam.GovernedGate(
            server, enroll, f"p15-sdk-{idx}", sync_interval_seconds=0
        )
        # Warmup (also primes any first-call caches) then wait for the synchronized start.
        wend = time.monotonic() + warmup
        while time.monotonic() < wend:
            gate.dispatch(cap, action, resource)
        start_barrier.wait()
        n = 0
        a = 0
        while not stop.is_set():
            d = gate.dispatch(cap, action, resource)
            n += 1
            if d.allowed:
                a += 1
        counts[idx] = n
        allowed[idx] = a

    ts = [threading.Thread(target=worker, args=(i,), daemon=True) for i in range(threads)]
    for t in ts:
        t.start()
    start_barrier.wait()
    t0 = time.monotonic()
    time.sleep(seconds)
    stop.set()
    for t in ts:
        t.join()
    elapsed = time.monotonic() - t0

    total = sum(counts)
    total_allowed = sum(allowed)
    out = {
        "scenario": "sdk_dispatch",
        "mode": mode,
        "threads": threads,
        "seconds": round(elapsed, 3),
        "total_decisions": total,
        "decisions_per_sec": round(total / elapsed, 1),
        "per_thread_per_sec": round(total / elapsed / threads, 1),
        "allowed": total_allowed,
        "denied": total - total_allowed,
    }
    print(json.dumps(out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
