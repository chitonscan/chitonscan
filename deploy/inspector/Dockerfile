# The inspector's tools, for amd64 and arm64. chitond is added when it has the inspect command.
# See docs/lld/inspect.md in chitonscan-design.

FROM docker.io/library/rust:1-trixie@sha256:df62ac7989cb1de3fe91497ed50fdb5148534baafcb75bdabef0a5f7b965f7a2 AS build
RUN apt-get update && apt-get install -y --no-install-recommends libfontconfig1-dev liblzma-dev
COPY binwalk-pipe /src/binwalk-pipe
RUN cargo build --release --locked --manifest-path /src/binwalk-pipe/Cargo.toml \
    && install -D /src/binwalk-pipe/target/release/binwalk-pipe /out/bin/binwalk-pipe
COPY magika-pipe /src/magika-pipe
RUN cargo build --release --locked --manifest-path /src/magika-pipe/Cargo.toml \
    && install -D /src/magika-pipe/target/release/magika-pipe /out/bin/magika-pipe

FROM docker.io/library/debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
RUN apt-get update && apt-get install -y --no-install-recommends libfontconfig1 liblzma5 && rm -rf /var/lib/apt/lists/*
COPY --from=build /out/bin/binwalk-pipe /out/bin/magika-pipe /usr/local/bin/
USER 65532:65532
