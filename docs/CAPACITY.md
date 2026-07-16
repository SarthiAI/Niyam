# What Niyam can handle (capacity and limits)

This explains, in plain terms, how much work Niyam can do, where its limits are, and how
to size a deployment. Every number comes from running the real product on real cloud
machines (Civo, region mum1) and driving it with live traffic. Where there is a limit,
the number is given and so is the way around it.

## First, what the pieces are

Niyam has three moving parts. You do not need to be an engineer to size a deployment;
you need to know what each part does and how much it handles.

- **The gateway.** Every AI request from your apps goes through this. It checks the
  request is allowed, optionally runs the safety checks (below), records a tamper-proof
  entry, and forwards the call to the AI provider. This is the part that carries your
  live traffic, so its speed decides how many AI calls per second you can serve. You run
  as many gateways as your traffic needs, side by side.
- **The control plane.** The single central brain, one per company. It holds the rules,
  issues the keys, and collects the tamper-proof record from every gateway. Your apps do
  not talk to it on every call; the gateways check in with it periodically. You run one
  (with a standby for safety).
- **The SDK gate.** For teams that want the check built directly into their own agent
  code instead of routing through a gateway. Same decision, made inside the app.

Two more terms used below:

- **Safety checks** are three optional filters on each call: **prompt‑injection** (blocks
  attempts to hijack the AI), **PII** (masks personal data like emails and phone numbers),
  and **output moderation** (blocks unsafe AI responses). The first and third use small
  AI models; the PII one is a fast pattern match.
- **The tamper‑proof record** ("audit") is a signed log entry written for every governed
  call, so there is provable evidence of what was allowed. Each gateway keeps its own
  complete copy and also sends it up to the control plane.

## The headline: how fast is the gateway

A dedicated gateway machine, **safety turned off**, forwarding calls as fast as it can:

| Machine size | AI calls/sec | Typical response added |
|---|---|---|
| 2 CPU / 4 GB | ~1,300 /sec | ~4 ms |
| 4 CPU / 8 GB | ~1,770 /sec | ~4 ms |
| 8 CPU / 16 GB | ~2,870 /sec | ~3 ms |
| 16 CPU / 32 GB | ~3,820 /sec | ~2 ms |

More CPUs means more throughput, but with diminishing returns (the signing of the
tamper‑proof record is the limit past ~4 CPUs). **The right way to go faster is to run
more gateways side by side, not one giant machine.** Beyond a machine's clean rate the
gateway returns a fast "busy" signal rather than letting traffic through unchecked, which
is the correct behaviour for a security gateway.

Note: these are maximum rates against an instant test provider. A real AI provider takes
0.1-2 seconds to answer, so a single gateway forwarding real traffic serves far fewer
calls per second (it spends that time waiting on the provider) and sits comfortably
inside these numbers.

## The important one: what safety costs (measured every combination, every size)

This is how most people will actually run Niyam, so it is measured directly: each safety
filter on its own, and all together, across four machine sizes. All numbers are the
**clean sustained AI calls/sec** with that filter passing normal traffic.

| Machine | No safety | PII masking only | Prompt‑injection only | Output moderation only | All three on |
|---|---|---|---|---|---|
| 1 CPU / 2 GB | ~1,100 | ~1,100 | **17** | **1** | **won't run (out of memory)** |
| 2 CPU / 4 GB | ~1,300 | ~1,300 | **27** | **2** | **1** |
| 4 CPU / 8 GB | ~1,770 | ~1,770 | **42** | **3** | **2** |
| 8 CPU / 16 GB | ~2,870 | ~2,870 | **44** | **4** | **3** |

*(all numbers are AI calls/sec. The "no safety" column is the same as the headline table;
"PII only" is shown equal to it because the difference measured was within noise; the
regex genuinely costs nothing. The injection/output/all‑three numbers are the measured
values.)*

Read across any row: PII masking costs almost nothing, but the moment you turn on an
AI‑model filter the rate falls off a cliff, from ~1,000+ calls/sec to **tens** (prompt
injection) or **single digits** (output moderation). And read down any column: the
model filters barely speed up with more CPUs (17 → 44 calls/sec from 1 to 8 CPUs), because
each check already uses several CPUs internally. **You cannot fix safety throughput by
buying one bigger machine**; the way to scale it today is to run more safety gateways
side by side.

**What this means in plain terms:**

- **PII masking is essentially free.** It is a fast pattern match, so throughput barely
  changes from safety‑off. If all you need is to stop personal data leaking, you pay
  almost nothing.
- **The two AI‑model filters (prompt‑injection and output‑moderation) are the real
  cost.** They run a small AI model on every call, on the CPU, and that dominates
  everything else. Turning them on drops a machine's throughput by a large factor.
- **Output moderation is the heaviest** (it is the slower of the two models), and **all
  three together** run at roughly the speed of the slowest single filter.
- **A 2 GB machine cannot run full safety at all**: it runs out of memory loading both
  models and restarts in a loop. A machine needs at least **4 GB of RAM** to run the two
  models together, and realistically more CPU to run them at any useful speed.

The practical takeaway: **if you turn on the AI‑model safety filters, budget many more
gateways than the safety‑off numbers suggest.** These are CPU numbers; the classifiers
run inside each gateway on its CPU today. Size to your real call rate: because a real AI
call takes 0.1-2 s, a team doing tens of calls per second is served by a small number of
safety gateways.

### Moving safety off the gateway: a shared or GPU service

The numbers above are for **embedded** safety: each gateway loads the models and runs
them on its own CPU. Niyam also runs the safety models **once** on a separate box (ideally
a GPU one) as **the same `niyam` binary** in `mode = "safety-server"`, and your gateways
point at it (`[safety] mode = "remote"`, `service_url = ...`). The gateway then makes a
network call instead of running the model itself, so one GPU box serves many gateways at a
throughput a CPU cannot reach, and you scale safety separately from gateways. There is no
extra product to install and nothing third‑party: the same binary is the gateway on one
box and the safety service on another. If the service is ever unreachable, the gateway
**blocks** the call rather than letting it through ungoverned (the default; you can opt out).

**Measured on a real GPU (NVIDIA A40).** We ran the safety service on an A40 and drove it
at saturation. Per‑check throughput vs the CPU numbers above:

| Check | CPU (in‑gateway) | A40 GPU service | Speed‑up |
|---|---|---|---|
| Prompt‑injection | 17-44 / sec | **~196 / sec** | ~5-11x |
| Output moderation | 1-4 / sec | **~100 / sec** | ~25-100x |

A single check on the GPU takes about **6 ms**. One A40 saturates at roughly these rates
(more simultaneous callers just wait in line, they don't add throughput), so size the
number of GPU boxes to your real safety‑call rate. This turns the two AI‑model filters from
the throughput ceiling into a comfortably provisioned shared service.

**Re‑confirmed on the shipped GPU image.** We re‑ran the safety service on an A40 as the
packaged GPU image (`deploy/Dockerfile.gpu`: the binary built `--features gpu`, the CUDA
onnxruntime bundled, models on the CUDA execution provider). The models loaded on the GPU,
`nvidia-smi` showed the process using about **2.3 GB** of GPU memory, `/readyz` returned
healthy, and the four decisions (benign allowed, injection blocked, personal data masked,
unsafe response blocked) were identical to embedded and CPU safety end‑to‑end through a
remote‑mode gateway. The image is the same composition as the throughput run above, so those
A40 rates are the reference.

**Keep the gateway and the safety box close.** Run the gateway and the safety service in the
**same region / private network** so the round trip is a few milliseconds, not more than the
inference itself. Never send safety traffic across the public internet: it carries the very
prompts and personal data the checks inspect. (An earlier cross‑region test measured about a
**1 second** proxy hop per call, dwarfing the inference; that is a deployment mistake, not
the product.)

The decisions are identical whether safety runs embedded or on the GPU service: we verified
the same four outcomes (benign allowed, injection blocked, personal data masked, unsafe
response blocked) end‑to‑end through the GPU image, matching in‑gateway safety exactly.

Safety was also confirmed to actually *work* on the cloud, not just cost time: a prompt
injection attack was blocked (rejected), a benign prompt passed, personal data in a
request was masked before it reached the provider, and an unsafe response was blocked.

## The control plane: huge for reads, limited for writes

The central brain does two very different kinds of work, and they are 400x apart.

- **Handing out the rules (reads): effectively unlimited.** One 4‑CPU control plane
  served **58,000-77,000 rule‑checks per second** with zero errors. Every gateway asks
  for the current rules on a timer, so this is the number that decides how big a fleet one
  control plane can serve: comfortably **well over 100,000 gateways**. This is not a
  worry.
- **Recording things (writes): no longer the bottleneck.** Enrolling a gateway and
  collecting the tamper-proof record both write to the central store, which now writes
  per change (not a whole-file rewrite) into SQLite (default) or Postgres. Measured on a
  4-core control plane, sign-ups per second:

  | Store | Write rate | As the store grows |
  |---|---|---|
  | **SQLite (default)** | **~1,700-1,860 / sec** | **steady past 100,000 gateways** (measured to 138k) |
  | Postgres (co-located, durable) | ~200 / sec | steady |
  | (old single-file JSON, for context) | ~50-85 / sec | got slower as it grew |

  SQLite is now roughly **20x** the old ceiling and, crucially, **stays fast as the
  store grows** (per-row writes, not a whole-file rewrite). Collecting the tamper-proof
  record additionally verifies each record's signature (a CPU cost that did not change);
  the store itself is no longer what limits it.

- **Collecting the tamper-proof record (audit ingest): measured at scale.** A fleet of 16
  gateways pushing signed records to one control plane was independently re-verified and
  stored at **~2,000-2,900 records/sec (SQLite)** early, easing to **~800/sec** once the
  file passed several GB (SQLite append cost grows with size), and **~1,100/sec (Postgres,
  512-record batched segments)**. This is the supply the 16 gateways produced; the control
  plane's own signature-verify now runs off the async workers in parallel (it was ~50-85/sec
  single-threaded before), so the centre is **no longer the ingest bottleneck** at this fleet
  size. Scale beyond it by adding control planes (split by team).
- **The record can grow to gigabytes and the control plane's memory stays flat.** During the
  soak the stored record grew to **5.8 GB on disk** while the control plane's resident memory
  stayed **bounded at a few hundred MB** the whole time (it holds only a small per-node
  summary and reads the record from its store on demand). No memory leak: RSS never tracked
  the on-disk size.

**Which store should you use?**

- **SQLite (the default): almost everyone.** It is in-process, needs no database to run,
  is a single file to back up, and is actually the **fastest** here (no network hop). It
  comfortably serves large fleets. Start here.
- **Postgres: choose it for operations, not speed.** Pick Postgres when you want the
  control-plane state in a managed database with your standard backups, replication, and
  point-in-time recovery, or when you keep a very large tamper-proof history off the
  control-plane box. Because the control plane records one change at a time, Postgres's
  raw single-writer rate here is lower than SQLite's (it pays a network hop and a durable
  commit per write), so the reason to choose it is the enterprise database story - HA and
  backups - not throughput. Turn it on with `store_backend = "postgres"` and the shared
  `[postgres]` block (one Niyam, one Postgres).

If one control plane is ever not enough, you can also **run more than one, split by team
or business unit** - the design supports independent control planes, each adding its own
full capacity. The control plane's memory stays bounded no matter how large the record
grows: it keeps only a small summary per node in memory (how many entries, the latest
hash, whether it verified) and reads the actual tamper-proof record from its store on
demand when the console or an export asks for it. So you size its RAM for the number of
nodes, not for the total history; the history lives on disk (or Postgres).

**High availability, validated live.** With two control planes sharing one Postgres (one
active, one warm standby that reconciles its in-memory cache on a timer, both sharing the
issuer key), we enrolled and minted on the active and watched the standby converge with no
split state; then we **killed the active** and confirmed the gateways kept enforcing on their
cached rules the whole time (valid calls allowed, unauthorized calls refused, records buffered
locally). Pointing the traffic at the standby, each gateway **reconnected without re-enrolling
and resumed pushing its buffered records from exactly where it left off** (an incremental
catch-up, not a full resend), and the standby independently re-verified them. Failover loses
no records and mis-governs nothing. See `docs/OPERATIONS.md` for the supported topology.

## The SDK gate (check built into your own code)

About **450 decisions per second per CPU**, and it scales cleanly across CPUs when the
same permission is reused (up to ~4,500/sec on an 8‑CPU machine). A real agent makes far
fewer tool calls than that, so an embedded gate is never the bottleneck.

## Does it leak memory over time? No.

Held under steady traffic for an extended soak while watching memory, open connections,
and threads: on the gateway they all rise to a steady level and stop, flat, no leak. The
tamper‑proof record is capped in memory and spills older entries to disk. The control
plane, too, no longer holds the aggregated record in memory - it keeps only a per‑node
summary and serves the record from its store - so its memory is bounded by the number of
nodes, not by total history. The one thing that grows is the central record store on disk
(it keeps everything, by design, until you set retention); that is the same write‑store
item above, not a leak.

## Sizing, in one paragraph

Decide your peak AI calls per second. If you do **not** run the AI‑model safety filters,
one modern gateway handles ~1,000-4,000 calls/sec, so a couple of them behind a load
balancer covers most companies. If you **do** run prompt‑injection or output‑moderation
(recommended for real use), plan for far lower per‑gateway rates (see the safety table)
and add gateways accordingly. Run **one** control plane (plus a
standby) per company for up to ~85 total calls/sec of live central recording; past that,
split into several control planes by team. Give safety gateways at least 4 GB RAM.

## Reproduce these numbers on your own hardware

The complete test kit is in `loadtest/`: load scripts, the safety‑config switcher, a
stand‑in provider, the SDK driver, the fleet launcher, and the memory‑soak watcher, with a
README describing the method. Run it against your own machine types for numbers on your
hardware. The machine counts in the kit exist to measure several gateway sizes at once; a
real deployment is one control plane plus however many gateways your traffic needs.
