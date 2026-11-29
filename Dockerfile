# Optional: BASE_REGISTRY=registry.example.com/dockerhub/ pulls the base images through a mirror or pull-through cache.
ARG BASE_REGISTRY=
FROM ${BASE_REGISTRY}golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG TARGETARCH
ARG VERSION=dev
RUN CGO_ENABLED=0 GOOS=linux GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w -X github.com/chitonscan/chitonscan/internal/app.Version=${VERSION} -X github.com/chitonscan/chitonscan/internal/server.Version=${VERSION}" -o /out/chitond ./cmd/chitond

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/chitond /usr/local/bin/chitond
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/chitond"]
