# Isolates the engine from the host. The image also provides the Linux loader, libc and tools
# that emulated programs see. Building it needs nothing but Docker:
#   docker build -t pretend:local .                      add --build-arg JOBS=4 to use fewer cores

# the version of rust-toolchain.toml
ARG RUST=1.95.0
FROM rust:${RUST}-slim-bookworm AS build
ARG JOBS
WORKDIR /src
COPY . .
# a second build only compiles what has changed
RUN --mount=type=cache,target=/usr/local/cargo/registry --mount=type=cache,target=/src/target \
    cargo build --release --locked -p pretend ${JOBS:+-j $JOBS} && strip -o /pretend target/release/pretend

# used by pretend solve, lift and clean
FROM python:3.12-slim AS solver
RUN pip install --no-cache-dir --root-user-action=ignore --prefix=/solver z3-solver==4.13.0.0

FROM python:3.12-slim
COPY --from=build /pretend /usr/local/bin/
COPY --from=solver /solver/bin/z3 /usr/local/bin/
ENV PRETEND_HOME=/tmp/pretend PRETEND_PLACE=here PRETEND_SYSROOT=/sysroot PRETEND_PYTHON=/usr/local/bin/python3 PYTHONDONTWRITEBYTECODE=1
USER 1000:1000
ENTRYPOINT []
# the first line of standard input is the key that signs the snapshots in saved sessions
CMD ["pretend", "daemon", "key"]
