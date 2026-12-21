# The inspector: chitond, run as `chitond inspect`, inspect-exec, which starts each tool under the filter, and the
# tools, for amd64 and arm64.
# Build from the repository root:
#   docker build --build-arg VERSION="$(deploy/version.sh)" -f deploy/inspector/Dockerfile .
# The entry point is chitond, as in its own image: the pod runs it with the argument `inspect`.

FROM docker.io/library/rust:1-trixie@sha256:df62ac7989cb1de3fe91497ed50fdb5148534baafcb75bdabef0a5f7b965f7a2 AS build
RUN apt-get update && apt-get install -y --no-install-recommends libfontconfig1-dev liblzma-dev
COPY deploy/inspector/binwalk-pipe /src/binwalk-pipe
RUN cargo build --release --locked --manifest-path /src/binwalk-pipe/Cargo.toml \
    && install -D /src/binwalk-pipe/target/release/binwalk-pipe /out/bin/binwalk-pipe
COPY deploy/inspector/magika-pipe /src/magika-pipe
RUN cargo build --release --locked --manifest-path /src/magika-pipe/Cargo.toml \
    && install -D /src/magika-pipe/target/release/magika-pipe /out/bin/magika-pipe

FROM docker.io/library/golang:1.26@sha256:5f240956f965ebed294243ca174e775f8357e25d3a7bce8923d69c0909b08f7f AS chitond
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# The version, from deploy/version.sh run in the checkout: .git is not in the build context. Without it, (devel).
ARG VERSION=
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-X github.com/chitonscan/chitonscan/internal/obs.version=${VERSION}" \
    -o /out/chitond ./cmd/chitond \
    && CGO_ENABLED=0 go build -trimpath -o /out/inspect-exec ./cmd/inspect-exec

FROM docker.io/library/debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
RUN apt-get update && apt-get install -y --no-install-recommends libfontconfig1 liblzma5 7zip && rm -rf /var/lib/apt/lists/*
COPY --from=build /out/bin/binwalk-pipe /out/bin/magika-pipe /usr/local/bin/
COPY --from=chitond /out/chitond /out/inspect-exec /usr/local/bin/
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/chitond"]
