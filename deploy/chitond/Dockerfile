# chitond for the ingress, worker, web and command containers: the static binary, which holds the dashboard, and CA
# certificates, nothing else. Build from the repository root:
#   docker build --build-arg VERSION="$(deploy/version.sh)" -f deploy/chitond/Dockerfile .

# The dashboard, built to static files that the binary embeds.
FROM docker.io/library/node:24-trixie-slim@sha256:fc3d17e5f2086c620cceb5410af6a7b1e44e6e3079865fbd991101784c896fe6 AS ui
WORKDIR /ui
COPY internal/web/ui/package.json internal/web/ui/package-lock.json ./
RUN npm ci --ignore-scripts
COPY internal/web/ui/ ./
RUN npm run build

FROM docker.io/library/golang:1.27@sha256:3e9fdd830830e9c6005d172aefd8a14aa1fd193c9975c6cb244b7810173f6d1a AS build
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
