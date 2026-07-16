# Upgrading Niyam

Niyam is the trust root, so upgrades are deliberate: back up first, upgrade the control
plane before the nodes, and never point an old binary at a store a newer binary has
migrated. This page is the runbook. See ADR-028 for the design.

## What makes an upgrade safe

- **The store carries a schema version.** On boot the control plane reads its store's
  `schema_version` (a row in `niyam_meta`) and runs any pending forward migrations, in
  order, each in a transaction. A brand-new store is built to the current version; an
  older store is migrated up.
- **Downgrades fail closed.** If a store's `schema_version` is NEWER than the binary
  understands, the control plane refuses to start and does not touch the store. Roll
  back by restoring the pre-upgrade backup, not by running an older binary against a
  migrated store.
- **The node/centre protocol is versioned.** Enrollment checks that the node and control
  plane are within a supported protocol window; an incompatible pair is refused loudly
  (HTTP 426) instead of mis-governing silently.

## Order of operations

1. **Back up the store** (below). Always, before anything.
2. **Upgrade the control plane first.** It must understand the new schema and protocol
   before nodes push to it. On boot it migrates the store automatically; watch the log
   for `applying control store migration` lines and a clean start.
3. **Upgrade the nodes.** Each node re-enrolls and checks protocol compatibility with the
   centre. A node one protocol step behind a centre still works while it is within the
   supported window; upgrade nodes promptly so they do not drift out of it.
4. **Verify.** `niyam ctl --token <admin> nodes` shows every node center-verified;
   `audit export` re-verifies. The console Nodes/Audit views should be clean.

Keep the control plane and nodes on the same release line (the version train / BOM). The
protocol window exists to cover the brief skew DURING a rollout, not to run mixed
versions indefinitely.

## Back up the store

### SQLite (default)

The store is a single file (`[control].store_path`, default `control-state.db`) plus its
WAL sidecars. Back it up consistently:

```
# Preferred: an online, consistent snapshot (no downtime).
sqlite3 control-state.db ".backup 'backup-$(date +%F).db'"

# Or copy the files while the control plane is briefly stopped.
cp control-state.db control-state.db.bak
```

Also back up the issuer keypair (`[control].issuer_keypair_path`, default
`issuer-keypair.bin`) and, if used, the enrollment/admin token source: without the issuer
key, previously minted capability tokens can no longer be verified.

### Postgres (shared `[postgres]`)

```
pg_dump --format=custom --file=niyam-$(date +%F).dump "$NIYAM_POSTGRES_URL"
```

## Restore

Restore is how you roll back a bad upgrade.

### SQLite

```
# Stop the control plane, put the backup in place, start it again.
cp backup-YYYY-MM-DD.db control-state.db
niyam run --config control.toml
```

### Postgres

```
pg_restore --clean --if-exists --dbname "$NIYAM_POSTGRES_URL" niyam-YYYY-MM-DD.dump
```

After restore, confirm the state came back and re-verifies: `niyam ctl --token <admin>
nodes`, `... policy show`, `... audit export --out check.jsonl`. The exported audit
re-verifies against each node's pinned key exactly as before the upgrade.

## Rolling back

1. Stop the (newer) control plane.
2. Restore the pre-upgrade store backup.
3. Start the previous niyam version against the restored store.

Do NOT start an older binary against a store a newer binary already migrated: it will
refuse to start (store newer than binary). Restore the backup first.
