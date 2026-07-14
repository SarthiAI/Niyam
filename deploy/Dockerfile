# One image for every service profile (control / gateway / safety / full). The
# profile is chosen at run time with `--profile`, never baked in (ADR-004,
# ADR-015). The console UI is embedded at compile time (rust-embed).
#
# The binary is glibc-DYNAMIC, not fully-static musl (ADR-016): Drishti's ONNX
# runtime uses `ort` load-dynamic, so libonnxruntime is dlopen'd at run time and a
# fully-static binary cannot dlopen. libonnxruntime is bundled as a pinned,
# sha256-verified, independently-patchable sidecar at ORT_DYLIB_PATH. control and
# gateway carry it on disk but never load it (ort only opens it when safety runs).
# Models are NOT baked in; they live in the mounted cache volume (ADR-017).

# ---- build: dynamic glibc binary ----
FROM rust:1-bookworm AS build
RUN apt-get update \
 && apt-get install -y --no-install-recommends bash gawk grep \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
ENV SQLX_OFFLINE=true
# Coherence gate (single Kavach trust-root line) before we build the release binary.
RUN bash scripts/check-coherence.sh Cargo.lock
RUN cargo build -p niyam --release \
 && cp target/release/niyam /niyam

# ---- runtime library: fetch + sha256-verify the pinned ONNX runtime per arch ----
# Pinned in version-train.toml [external.onnx_runtime]; keep the two in sync.
FROM debian:bookworm-slim AS runtime-lib
ARG TARGETARCH
ARG ORT_VERSION=1.24.4
ARG ORT_SHA256_AMD64=3a211fbea252c1e66290658f1b735b772056149f28321e71c308942cdb54b747
ARG ORT_SHA256_ARM64=866109a9248d057671a039b9d725be4bd86888e3754140e6701ec621be9d4d7e
RUN apt-get update \
 && apt-get install -y --no-install-recommends curl ca-certificates tar \
 && rm -rf /var/lib/apt/lists/*
RUN set -eux; \
    case "$TARGETARCH" in \
      amd64) rt="onnxruntime-linux-x64-${ORT_VERSION}";     sha="$ORT_SHA256_AMD64" ;; \
      arm64) rt="onnxruntime-linux-aarch64-${ORT_VERSION}"; sha="$ORT_SHA256_ARM64" ;; \
      *) echo "unsupported TARGETARCH: $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    curl -sSL -o /tmp/ort.tgz "https://github.com/microsoft/onnxruntime/releases/download/v${ORT_VERSION}/${rt}.tgz"; \
    echo "${sha}  /tmp/ort.tgz" | sha256sum -c -; \
    mkdir -p /opt/niyam/lib; \
    tar -xzf /tmp/ort.tgz -C /tmp; \
    cp -P /tmp/${rt}/lib/libonnxruntime.so* /opt/niyam/lib/

# ---- runtime: minimal glibc, non-root, runtime bundled ----
FROM debian:bookworm-slim
# libstdc++6 + libgomp1 are what libonnxruntime needs at run time. ca-certificates
# lets the operator fetch models over HTTPS (present-or-fetch) if not pre-provisioned.
RUN apt-get update \
 && apt-get install -y --no-install-recommends libstdc++6 libgomp1 ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd -u 10001 -m -d /var/lib/niyam niyam \
 && mkdir -p /var/lib/niyam/drishti-models && chown -R niyam /var/lib/niyam
COPY --from=build /niyam /usr/local/bin/niyam
COPY --from=runtime-lib /opt/niyam/lib /opt/niyam/lib
COPY --from=build /src/version-train.toml /etc/niyam/version-train.toml
COPY --from=build /src/examples/profiles /etc/niyam/profiles
# ort load-dynamic finds the runtime here (ADR-016).
ENV ORT_DYLIB_PATH=/opt/niyam/lib/libonnxruntime.so
# Bound glibc allocator arena retention under bursty gateway load (P13). Freed
# memory under a request flood is retained-not-leaked in per-thread malloc arenas;
# capping arenas returns it to the OS and keeps steady-state RSS flat. See
# docs/CAPACITY.md "Gateway process memory".
ENV MALLOC_ARENA_MAX=2
USER niyam
WORKDIR /var/lib/niyam
# Control-plane console/admin (9090) and data-plane listener (8080). Publish what
# the chosen profile actually serves.
EXPOSE 8080 9090
ENTRYPOINT ["niyam"]
# Override at run time, e.g.:
#   docker run niyam run --profile gateway --config /etc/niyam/profiles/gateway.toml
# safety/full also need the model cache provisioned (a mounted volume; see
# deploy/README.md "Model cache" and scripts/provision-models.sh).
CMD ["bom"]
