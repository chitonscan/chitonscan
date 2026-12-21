# The signature mirror: cvdupdate, which fetches ClamAV's databases, and nginx, which serves them over TLS, for amd64
# and arm64. One image, run as two containers that share a volume: `mirror-update` and `mirror-serve`.
# Build from the repository root: docker build -f deploy/mirror/Dockerfile .

FROM docker.io/library/debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS build
RUN apt-get update && apt-get install -y --no-install-recommends python3 python3-venv && rm -rf /var/lib/apt/lists/*
COPY deploy/mirror/requirements.txt /requirements.txt
RUN python3 -m venv /opt/cvdupdate && /opt/cvdupdate/bin/pip install --no-cache-dir --require-hashes -r /requirements.txt

FROM docker.io/library/debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
RUN apt-get update && apt-get install -y --no-install-recommends python3 nginx-light && rm -rf /var/lib/apt/lists/* \
    && rm -rf /etc/nginx/sites-enabled /etc/nginx/conf.d /var/log/nginx
COPY --from=build /opt/cvdupdate /opt/cvdupdate
COPY deploy/mirror/nginx.conf /etc/nginx/nginx.conf
COPY deploy/mirror/mirror-update deploy/mirror/mirror-serve /usr/local/bin/
ENV PATH=/opt/cvdupdate/bin:$PATH
USER 65532:65532
