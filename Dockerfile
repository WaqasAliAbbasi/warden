FROM rust:1.101-bookworm AS build
WORKDIR /src
# Dependencies first, against a stub main: this layer is cached until Cargo.toml or Cargo.lock change.
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo 'fn main() {}' > src/main.rs && cargo build --release --locked && rm -rf src
COPY src ./src
# The commit this image was built from, compiled in and reported by /health so a deploy can wait for the new release.
ARG GIT_SHA=unknown
ENV GIT_SHA=$GIT_SHA
# touch: newer than the stub's build, so cargo rebuilds warden itself.
RUN touch src/main.rs && cargo build --release --locked

# No shell, no package manager: just glibc and the binary.
FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/target/release/warden /warden
EXPOSE 3000
ENTRYPOINT ["/warden"]
