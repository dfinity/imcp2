# The reproducible build of the imcp2 session canister: a digest-pinned
# toolchain image that runs scripts/build-session-canister.sh over the
# checkout and exports its four release files. Driven by
# scripts/build-session-canister-docker.sh, which is what CI, the candidate
# and release workflows and the canister deploy all run:
#
#   docker buildx build --platform linux/amd64 --target out \
#     --build-arg GIT_SHA="$(git rev-parse HEAD)" \
#     --output type=local,dest=build-out/session-canister \
#     -f scripts/session-canister.Dockerfile .
#
# What makes the bytes reproducible is pinned here, and nowhere else:
#   * the base image by digest, which fixes rustc and cargo (1.99.1), the
#     shell tools the script uses and gzip (whose output differs between
#     implementations and versions);
#   * the wasm32-unknown-unknown standard library, which rustup fetches for
#     exactly that toolchain and checks against its channel manifest;
#   * ic-wasm, at an exact version with its own lockfile (--locked).
# The script adds the rest: --locked dependencies, remapped paths, ic-wasm
# shrink, and gzip -n. Always build for linux/amd64, also on an arm64 host
# (under emulation): the release digests come from amd64 runners, and only the
# same toolchain binary is guaranteed to give the same bytes.
#
# Changing any pin changes the module's bytes, so the digest attached to a
# release only matches a rebuild from the same commit, which carries its own
# copy of this file. To update: bump the tag and its digest together (the
# digest of the multi-arch index, as `docker buildx imagetools inspect
# rust:<tag>` prints it), and keep the version in step with the stable
# toolchain the rest of CI uses.

ARG RUST_IMAGE=rust:1.99.1-slim-trixie@sha256:f6c4a35d21dbb3c89d7a8d056c193e94fc09037f2b58dd858b09c39a47dd02d7

FROM ${RUST_IMAGE} AS toolchain
ARG IC_WASM_VERSION=0.11.1
RUN rustup target add wasm32-unknown-unknown \
    && cargo install ic-wasm --locked --version "${IC_WASM_VERSION}" --root /usr/local \
    && rm -rf "${CARGO_HOME}/registry" "${CARGO_HOME}/git" \
    && rustc -vV && ic-wasm --version && gzip --version | head -n 1

FROM toolchain AS build
# Where the checkout sits inside the image. The script remaps it out of the
# module, so the bytes do not depend on it; the reproducibility check builds a
# second time from another path to prove that.
ARG SRC_DIR=/src
# The commit get_status reports, compiled into the module. Required: there is
# no .git in the build context to read it from.
ARG GIT_SHA
ARG RUST_IMAGE
WORKDIR ${SRC_DIR}
# Only what the workspace needs to resolve and the canister to compile; the
# rest of the tree (and .dockerignore's target/ and .git) stays out.
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY crates ./crates
COPY scripts/build-session-canister.sh ./scripts/
RUN : "${GIT_SHA:?pass --build-arg GIT_SHA=<commit>}" \
    && GIT_SHA="${GIT_SHA}" SESSION_CANISTER_OUT_DIR=/out scripts/build-session-canister.sh \
    && echo "image: ${RUST_IMAGE}" >>/out/build-info.txt

FROM scratch AS out
COPY --from=build /out/ /
