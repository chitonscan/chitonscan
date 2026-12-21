# chitond for the ingress, worker, web and command containers: the static binary, which holds the dashboard, and CA
# certificates, nothing else. Build from the repository root:
#   docker build --build-arg VERSION="$(deploy/version.sh)" -f deploy/chitond/Dockerfile .

# The dashboard, built to static files that the binary embeds.
FROM docker.io/library/node:24-trixie-slim@sha256:dba4ec110a0d6a2f5c030319586a231e634325e344b80577e25f9cbf303aa6f7 AS ui
WORKDIR /ui
COPY internal/web/ui/package.json internal/web/ui/package-lock.json ./
RUN npm ci --ignore-scripts
COPY internal/web/ui/ ./
RUN npm run build

FROM docker.io/library/golang:1.26@sha256:5f240956f965ebed294243ca174e775f8357e25d3a7bce8923d69c0909b08f7f AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=ui /ui/dist ./internal/web/ui/dist
# The version, from deploy/version.sh run in the checkout: .git is not in the build context. Without it, (devel).
ARG VERSION=
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-X github.com/chitonscan/chitonscan/internal/obs.version=${VERSION}" \
    -o /out/chitond ./cmd/chitond

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/chitond /usr/local/bin/chitond
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/chitond"]
