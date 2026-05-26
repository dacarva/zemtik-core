# ============================================================
# Stage 1: Builder
# ============================================================
# BUILD_FEATURES controls which Cargo features are compiled in:
#   regex-only  (default) — no fastembed/ONNX; ~150MB image, fast start, regex intent matching
#   embed       — includes fastembed BGE-small-en ONNX; ~450MB image, semantic intent matching
#                 (model downloaded to ~/.zemtik/models/ on first proxy start, ~130MB)
#
# BUILDER_IMAGE / RUNTIME_IMAGE base image selection:
#   regex-only  → rust:1.88-bookworm builder + debian:bookworm-slim runtime (default)
#   embed       → ubuntu:24.04 builder + ubuntu:24.04 runtime
#                 Required: ort-sys (ONNX Runtime) links against glibc 2.38+ symbols
#                 (__isoc23_strtoll, __cxa_call_terminate) not present in glibc 2.36
#                 (Debian Bookworm). Ubuntu 24.04 ships glibc 2.39.
ARG BUILDER_IMAGE=rust:1.88-bookworm
ARG RUNTIME_IMAGE=debian:bookworm-slim
ARG BUILD_FEATURES=regex-only

FROM ${BUILDER_IMAGE} AS builder

ARG BUILD_FEATURES

# When using ubuntu:24.04 as BUILDER_IMAGE (needed for embed/ONNX builds),
# Rust is not pre-installed. Bootstrap it via rustup with the same toolchain
# version used by the standard rust:1.88-bookworm image.
RUN if ! command -v cargo > /dev/null 2>&1; then \
    apt-get update -qq \
    && apt-get install -y -qq --no-install-recommends \
        curl gcc g++ pkg-config libssl-dev ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
         | sh -s -- -y --profile minimal --default-toolchain 1.88 \
    && echo '. $HOME/.cargo/env' >> /root/.bashrc; \
  fi

ENV PATH="/root/.cargo/bin:${PATH}"

WORKDIR /build

# Cache dependency compilation layer separately from source changes.
COPY Cargo.toml Cargo.lock build.rs ./
# Proto definitions are needed by build.rs (tonic_build) to generate gRPC stubs.
# Must be present before the stub dep-caching build so OUT_DIR is populated.
COPY proto/ proto/
# Create stub lib/main so `cargo build --release` can resolve the manifest.
RUN mkdir -p src && echo 'fn main(){}' > src/main.rs && echo '' > src/lib.rs
RUN cargo build --release --no-default-features --features ${BUILD_FEATURES} 2>&1 | tail -5 || true

# Copy real sources and rebuild (only zemtik crate recompiles — deps are cached).
COPY src/ src/
# Touch all .rs files so Cargo detects the source change (Docker COPY may preserve
# original mtime, making files appear older than the cached stub compilation).
RUN find src -name '*.rs' -exec touch {} +

RUN cargo build --release --no-default-features --features ${BUILD_FEATURES} \
    && strip target/release/zemtik

# ============================================================
# Stage 2: Runtime
# ============================================================
ARG RUNTIME_IMAGE
FROM ${RUNTIME_IMAGE}

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        libssl3 \
        curl \
    && rm -rf /var/lib/apt/lists/* \
    # Non-root user for security hardening
    && groupadd -g 1001 zemtik \
    && useradd -u 1001 -g zemtik -m -d /home/zemtik zemtik

# Copy the binary
COPY --from=builder /build/target/release/zemtik /usr/local/bin/zemtik

# Bundle the demo schema config. Operators can override by mounting their own
# schema_config.json at /home/zemtik/.zemtik/schema_config.json.
COPY config/schema_config.demo.json /home/zemtik/.zemtik/schema_config.json

# Create required runtime directories with correct ownership.
RUN mkdir -p /home/zemtik/.zemtik/keys \
             /home/zemtik/.zemtik/runs \
             /home/zemtik/.zemtik/receipts \
    && chown -R zemtik:zemtik /home/zemtik/.zemtik

USER zemtik
WORKDIR /home/zemtik

EXPOSE 4000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -f http://localhost:4000/health || exit 1

ENTRYPOINT ["zemtik"]
CMD ["proxy"]
