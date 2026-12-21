# ChitonScan

A distributed, horizontally scalable malware scanning service for Kubernetes, built on ClamAV. It scans very large
files in overlapping chunks, walks nested archives, and spreads the work across workers.

The Helm chart is in [chitonscan-helm](https://github.com/chitonscan/chitonscan-helm).

## Layout

| Path | Holds |
|---|---|
| `cmd/chitond` | The service: one binary, its role chosen with `CHITOND_ROLE` |
| `cmd/chitonscan` | The client, which uses only the public `/v1` API |
| `internal/<module>` | One package per module |
| `api/`, `schemas/` | The contracts: OpenAPI and JSON Schema |
| `internal/web/ui` | The web dashboard: Svelte, built to static files the service embeds |
| `deploy/compose` | The stack the integration tests run against |

## Status

Under construction.

## Licence

Apache-2.0.
