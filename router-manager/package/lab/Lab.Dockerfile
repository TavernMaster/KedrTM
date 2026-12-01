FROM rust@sha256:a339861ae23e9abb272cea45dfafde21760d2ce6577a70f8a926153677902663 AS lab-tools
WORKDIR /build
COPY rust-build/Cargo.toml rust-build/Cargo.lock ./
COPY rust-build/src ./src
RUN host=$(rustc -vV | sed -n 's/^host: //p') && \
    RUSTFLAGS='-C target-feature=+crt-static' cargo build --locked --release --target "$host" && \
    strip "target/$host/release/kedrtm-build" && \
    cp "target/$host/release/kedrtm-build" /kedrtm-build

FROM alpine@sha256:28bd5fe8b56d1bd048e5babf5b10710ebe0bae67db86916198a6eec434943f8b
RUN apk add --no-cache qemu-system-aarch64=11.0.3-r0 openssh-client
COPY --from=lab-tools /kedrtm-build /usr/local/bin/kedrtm-build
ENTRYPOINT ["qemu-system-aarch64"]
