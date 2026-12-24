# syntax=docker/dockerfile:1
#
# modwarden container image.
#
# Targets (docker build --target <name>):
#   slim  (default)  small runtime, no Rust toolchain. Runs `modwarden serve` WITHOUT auto-postmortem
#                    (it cannot compile guards). Run the postmortem as a separate Job from the `full` image.
#   full             adds cargo + the wasm32-wasip2 target, so `serve` auto-postmortem and
#                    `modwarden postmortem` can compile guards at runtime. Much larger.
#
# Usage (slim):
#   docker build -t modwarden .
#   docker volume create modwarden-data
#   # one-time: admit both handlers into /data (fake-approve = static checks only; use an LLM reviewer for real)
#   docker run --rm -v modwarden-data:/data modwarden admit guests/hello --reviewer fake-approve
#   docker run --rm -v modwarden-data:/data modwarden admit guests/profile --reviewer fake-approve
#   docker run --rm -v modwarden-data:/data -p 127.0.0.1:3000:3000 modwarden
#   curl http://127.0.0.1:3000/health
#
# State (admission records, baselines, alerts, KV) lives in /data: mount a persistent volume there.
# Keep ONE replica: hot-attached guards and per-module state are per process (see docs/monitor-rules.md).
#
# SECURITY: POST /admin/pipeline/guards has no authentication. The CMD binds 0.0.0.0 so the container is
# reachable; publish the port only on a trusted network (e.g. `-p 127.0.0.1:3000:3000`, a ClusterIP
# Service plus a NetworkPolicy) and never behind a public Ingress until admin auth exists.
# Secrets (OPENAI_API_KEY, ANTHROPIC_API_KEY, GEMINI_API_KEY, ...) are passed as environment variables
# at run time; nothing is baked into the image (.env is excluded by .dockerignore).

ARG RUST_IMAGE=rust:1-bookworm
ARG RUNTIME_IMAGE=debian:bookworm-slim

# ---- builder: compile the host binary and the demo handler guests -----------------------------------
FROM ${RUST_IMAGE} AS builder
RUN rustup target add wasm32-wasip2
WORKDIR /src
COPY . .
RUN cargo build --release --locked \
 && ./target/release/modwarden build guests/hello \
 && ./target/release/modwarden build guests/profile

# ---- full: toolchain + sources, for runtime guard synthesis ----------------------------------------
FROM ${RUST_IMAGE} AS full
RUN rustup target add wasm32-wasip2 \
 && useradd --system --uid 10001 --create-home --home-dir /home/modwarden modwarden \
 && mkdir -p /data && chown modwarden /data
WORKDIR /app
COPY --from=builder /src/target/release/modwarden /usr/local/bin/modwarden
COPY --from=builder /src/wit ./wit
COPY --from=builder /src/docs/hello-spec.md /src/docs/profile-spec.md ./docs/
COPY --from=builder /src/guests ./guests
RUN chown -R modwarden /app
USER modwarden
VOLUME /data
EXPOSE 3000
ENTRYPOINT ["modwarden", "--state", "/data"]
CMD ["serve", "guests/hello", "guests/profile", "--addr", "0.0.0.0:3000"]

# ---- slim (default): runtime only ------------------------------------------------------------------
FROM ${RUNTIME_IMAGE} AS slim
RUN useradd --system --uid 10001 --create-home --home-dir /home/modwarden modwarden \
 && mkdir -p /data /app/guests/hello /app/guests/profile && chown modwarden /data
WORKDIR /app
COPY --from=builder /src/target/release/modwarden /usr/local/bin/modwarden
COPY --from=builder /src/guests/hello/module.toml /src/guests/hello/module.wasm ./guests/hello/
COPY --from=builder /src/guests/profile/module.toml /src/guests/profile/module.wasm ./guests/profile/
USER modwarden
VOLUME /data
EXPOSE 3000
# Probe GET /health (e.g. a Kubernetes httpGet probe); the slim image has no curl.
ENTRYPOINT ["modwarden", "--state", "/data"]
CMD ["serve", "guests/hello", "guests/profile", "--addr", "0.0.0.0:3000", "--no-auto-postmortem"]
