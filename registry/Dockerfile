# Build from the repository root:
#   docker build -f registry/Dockerfile -t sac-registry .
FROM rust:1.97.1-trixie AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock README.md ./
COPY src src
COPY registry registry
RUN cargo build --release --locked -p sac-registry

FROM debian:trixie-slim
# Certificates for pushing to and pulling from OCI registries.
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /src/target/release/sac-registry /usr/local/bin/
RUN useradd --system --uid 10001 --create-home sac && install -d -o sac /data
USER sac
VOLUME /data
EXPOSE 8788
ENV SAC_REGISTRY=/data
ENTRYPOINT ["sac-registry"]
CMD ["serve", "--listen", "0.0.0.0:8788"]
