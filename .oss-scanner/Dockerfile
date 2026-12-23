# Build environment for Anthropic's OSS Scanner. The scanner clones the
# repository, builds this file with network access, then works offline in /src.
FROM rust:1

# gcc-multilib links the 32-bit tests.
RUN apt-get update \
    && apt-get install -y --no-install-recommends gcc-multilib \
    && rm -rf /var/lib/apt/lists/*

# cargo-fuzz and Miri need nightly.
RUN rustup target add i686-unknown-linux-gnu \
    && rustup toolchain install nightly --profile minimal --component miri,rust-src \
    && cargo install --locked cargo-fuzz

COPY . /src
WORKDIR /src

# The scanner does not clone submodules. The tests and fuzz targets need this one.
RUN git submodule update --init

# Cargo.lock is not in the repository, so this also selects the versions that
# the offline builds use.
RUN cargo fetch \
    && cargo fetch --manifest-path fuzz/Cargo.toml \
    && cargo +nightly miri setup

RUN cargo test --no-run \
    && cargo test --no-run --all-features \
    && cargo test --no-run --features mmap --target i686-unknown-linux-gnu \
    && cargo +nightly fuzz build

RUN cargo test --all-features || echo "WARNING: cargo test reported failures"

ENV CARGO_NET_OFFLINE=true
