FROM rust:1.90-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
# The commit this image was built from, compiled in and reported by /health so a deploy can wait for the new release.
ARG GIT_SHA=unknown
ENV GIT_SHA=$GIT_SHA
RUN cargo build --release --locked

# No shell, no package manager: just glibc and the binary.
FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/target/release/warden /warden
EXPOSE 3000
ENTRYPOINT ["/warden"]
