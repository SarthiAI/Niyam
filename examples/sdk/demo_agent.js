#!/usr/bin/env node
// Niyam SDK demo agent (Node.js).
//
// Enrolls to a control plane, then guards two tool calls with a capability token
// minted centrally. The gate decides in-process (deterministic, no per-call network
// hop); every decision is signed into a post-quantum audit chain, pushed to the
// control plane and re-verified there.
//
// Environment:
//   NIYAM_SERVER        control-plane base URL (default http://127.0.0.1:9090)
//   NIYAM_ENROLL_TOKEN  the enrollment bootstrap token (required)
//   NIYAM_CAP_TOKEN     a capability token as JSON, minted centrally (required)
//
// Point require() at the built package (or ../../crates/niyam-sdk-node during dev).

const path = require('path')

const server = process.env.NIYAM_SERVER || 'http://127.0.0.1:9090'
const enroll = process.env.NIYAM_ENROLL_TOKEN
const cap = process.env.NIYAM_CAP_TOKEN
if (!enroll || !cap) {
  console.error('set NIYAM_ENROLL_TOKEN and NIYAM_CAP_TOKEN')
  process.exit(2)
}

const sdkPath = process.env.NIYAM_SDK_PATH || path.join(__dirname, '..', '..', 'crates', 'niyam-sdk-node')
const { GovernedGate, inspectToken } = require(sdkPath)

// syncIntervalSeconds=0 keeps this short-lived demo from starting the background
// refresh/push loop; we flush audit explicitly at the end instead.
const gate = GovernedGate.enroll(server, enroll, 'node-demo-agent', true, undefined, 0)
console.log(`enrolled: node=${gate.nodeId}`)
console.log(`issuer:   ${gate.issuerDid}`)
console.log(`policy:   version ${gate.policyVersion}`)

const view = inspectToken(cap)
console.log(`token:    subject=${view.subject} scopes=${JSON.stringify(view.scopes)}`)
console.log()

const calls = [
  ['tools.email.send', 'mailbox/support'],
  ['tools.db.delete', 'orders/all'],
]
for (const [action, resource] of calls) {
  const d = gate.dispatch(cap, action, resource)
  const verdict = d.allowed ? 'ALLOW' : 'DENY '
  console.log(`  [${verdict}] ${action} on ${resource}  (${d.verdict}) - ${d.reason}`)
}

console.log()
gate.flushAudit()
console.log(`audit: ${gate.auditLen()} entries, locally verified=${gate.verifyAudit()}`)
console.log('pushed to control plane for independent re-verification.')
