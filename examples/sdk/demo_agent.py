#!/usr/bin/env python3
"""Niyam SDK demo agent (Python).

Enrolls to a control plane, then guards two tool calls with a capability token that
was minted centrally. The gate decides in-process (deterministic, no per-call
network hop); every decision is signed into a post-quantum audit chain, which is
pushed to the control plane and re-verified there.

Environment:
  NIYAM_SERVER        control-plane base URL (default http://127.0.0.1:9090)
  NIYAM_ENROLL_TOKEN  the enrollment bootstrap token (required)
  NIYAM_CAP_TOKEN     a capability token as JSON, minted centrally (required)
"""
import os
import sys

import niyam


def main() -> int:
    server = os.environ.get("NIYAM_SERVER", "http://127.0.0.1:9090")
    enroll = os.environ.get("NIYAM_ENROLL_TOKEN")
    cap = os.environ.get("NIYAM_CAP_TOKEN")
    if not enroll or not cap:
        print("set NIYAM_ENROLL_TOKEN and NIYAM_CAP_TOKEN", file=sys.stderr)
        return 2

    # sync_interval_seconds=0 keeps this short-lived demo from starting the
    # background refresh/push loop; we flush audit explicitly at the end instead.
    gate = niyam.GovernedGate(server, enroll, "python-demo-agent", sync_interval_seconds=0)
    print(f"enrolled: node={gate.node_id}")
    print(f"issuer:   {gate.issuer_did}")
    print(f"policy:   version {gate.policy_version}")

    view = niyam.inspect_token(cap)
    print(f"token:    subject={view.subject} scopes={view.scopes}")
    print()

    calls = [
        ("tools.email.send", "mailbox/support"),
        ("tools.db.delete", "orders/all"),
    ]
    for action, resource in calls:
        d = gate.dispatch(cap, action, resource)
        verdict = "ALLOW" if d.allowed else "DENY "
        print(f"  [{verdict}] {action} on {resource}  ({d.verdict}) - {d.reason}")

    print()
    gate.flush_audit()
    print(f"audit: {gate.audit_len()} entries, locally verified={gate.verify_audit()}")
    print("pushed to control plane for independent re-verification.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
