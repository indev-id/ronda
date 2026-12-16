# syntax=docker/dockerfile:1

FROM rust:1-alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src src
COPY catalog catalog
COPY examples examples
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked && cp target/release/ronda /ronda
RUN mkdir /data

# Static binary, CA certificates and an unprivileged user. No shell.
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /ronda /usr/local/bin/ronda
COPY LICENSE /LICENSE
COPY --from=build --chown=nonroot:nonroot /data /data
ENV RONDA_CONFIG=/etc/ronda/ronda.yaml \
    RONDA_STATE_FILE=/data/state.json
VOLUME /data
ENTRYPOINT ["/usr/local/bin/ronda"]
CMD ["watch"]
