# syntax=docker/dockerfile:1

FROM rust:1-bookworm AS build
WORKDIR /src
COPY rust ./rust
COPY public ./public
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/rust/target \
    cargo build --release --locked -p symbioted --manifest-path rust/Cargo.toml \
 && install -m 0755 rust/target/release/symbiote /symbiote \
 && mkdir -p /data-skel

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /symbiote /usr/local/bin/symbiote
COPY --from=build --chown=65532:65532 /data-skel /data
ENV CONSOLE_HOST=0.0.0.0 \
    PROXY_HOST=0.0.0.0 \
    SYMBIOTE_PORT=3001 \
    PROXY_PORT=8080 \
    DATA_DIR=/data \
    RUST_LOG=symbioted=info,symbiote=info
USER 65532:65532
VOLUME ["/data"]
EXPOSE 3001 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 CMD ["/usr/local/bin/symbiote", "health"]
ENTRYPOINT ["/usr/local/bin/symbiote"]
CMD ["run"]
