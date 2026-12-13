# chitond for the ingress, worker and command containers: the static binary and CA certificates, nothing else.
# Build from the repository root: docker build -f deploy/chitond/Dockerfile .

FROM docker.io/library/golang:1.26@sha256:5f240956f965ebed294243ca174e775f8357e25d3a7bce8923d69c0909b08f7f AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -o /out/chitond ./cmd/chitond

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/chitond /usr/local/bin/chitond
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/chitond"]
