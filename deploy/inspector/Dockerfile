# The inspector: chitond, run as `chitond inspect`, inspect-exec, which starts each tool under the filter, and the
# tools, for amd64 and arm64.
# Build from the repository root:
#   docker build --build-arg VERSION="$(deploy/version.sh)" -f deploy/inspector/Dockerfile .
# The entry point is chitond, as in its own image: the pod runs it with the argument `inspect`.

FROM docker.io/library/rust:1-trixie@sha256:d8efef4176c256ac3b3a94cb964ce570e37906df5a818b4e8a0993a886b5932f AS build
RUN apt-get update && apt-get install -y --no-install-recommends libfontconfig1-dev liblzma-dev
COPY deploy/inspector/binwalk-pipe /src/binwalk-pipe
RUN cargo build --release --locked --manifest-path /src/binwalk-pipe/Cargo.toml \
    && install -D /src/binwalk-pipe/target/release/binwalk-pipe /out/bin/binwalk-pipe
COPY deploy/inspector/magika-pipe /src/magika-pipe
RUN cargo build --release --locked --manifest-path /src/magika-pipe/Cargo.toml \
    && install -D /src/magika-pipe/target/release/magika-pipe /out/bin/magika-pipe

FROM docker.io/library/golang:1.27@sha256:3e9fdd830830e9c6005d172aefd8a14aa1fd193c9975c6cb244b7810173f6d1a AS chitond
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# The version, from deploy/version.sh run in the checkout: .git is not in the build context. Without it, (devel).
ARG VERSION=
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-X github.com/chitonscan/chitonscan/internal/obs.version=${VERSION}" \
    -o /out/chitond ./cmd/chitond \
    && CGO_ENABLED=0 go build -trimpath -o /out/inspect-exec ./cmd/inspect-exec

FROM docker.io/library/debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
RUN apt-get update && apt-get install -y --no-install-recommends libfontconfig1 liblzma5 7zip && rm -rf /var/lib/apt/lists/*
COPY --from=build /out/bin/binwalk-pipe /out/bin/magika-pipe /usr/local/bin/
COPY --from=chitond /out/chitond /out/inspect-exec /usr/local/bin/
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/chitond"]
