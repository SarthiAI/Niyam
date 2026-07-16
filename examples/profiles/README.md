# Profile config templates

Ready-to-run configs, one per deployment profile. Each declares its `profile` so
you can run it directly, or override with `--profile`:

```
niyam run --profile control --config control.toml
niyam run --profile gateway --config gateway.toml
niyam run --profile safety  --config safety.toml
niyam run --profile full    --config full.toml
```

A profile composes the planes to a known-good shape over the same binary; the
config supplies the specifics (binds, tokens, paths, enrollment). Change every
`CHANGE_ME_*` token before real use, and prefer injecting secrets via environment.

- `control.toml` - the central brain (one per enterprise).
- `gateway.toml` - LLM traffic gateway + gate + audit.
- `safety.toml` - gateway + Drishti content safety (uses `drishti.toml`).
- `full.toml` - safety + the Marg admin router.
- `node.marg.toml` - the Marg config shared by the data-plane profiles.
- `drishti.toml` - the safety config (PII via regex; add `[prompt]`/`[output]` for the ONNX classifiers - see `deploy/README.md`).

The `gate` profile is not here: it is the embedded `niyam-sdk`. Install it into your
app (`pip install niyam-sdk` / `niyam-sdk`), enroll, and wrap tool dispatch.
