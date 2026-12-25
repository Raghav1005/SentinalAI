# 003 — Isolated Keycloak development runtime

Accepted for the synthetic Phase 1 environment on 25 December 2026.

## Decision

Use the distribution tree from the digest-pinned [Keycloak 26.8.4 release](https://github.com/keycloak/keycloak/releases/tag/26.8.4)
and the musl JRE from Temurin 21 on a separate, digest-pinned Alpine base.
The source distributions had findings in packages outside those trees.
Keep source image scans separate from scans of the assembled runtime.
The Compose build and standalone identity fixture use the same Dockerfile.
The old Ubuntu trial depended on mutable package indexes and is retired.

The [OpenTelemetry Java advisory](https://github.com/advisories/GHSA-ccrj-gw8r-854m)
identifies 1.67.0 as the fix for CVE-2026-118259. Upgrade all 14 matching
OpenTelemetry Java core artifacts as a set, including the corresponding
incubator alpha. The instrumentation and semantic conventions libraries
have separate release cycles. The Maven Central hashes in otel.sha256
are reviewed pins. They detect drift but cannot establish publisher identity
independently of the original repository.

Check each download before caching it. Recheck inside the network-disabled
build. Replace the distribution's old library files with symlinks to the
new files before Quarkus augmentation. The original path names remain
because Quarkus metadata references them. Verify the bytes through those
paths in the running container. Copy only the optimized tree to the final
stage so the old files are absent from its layers.

The server runs as UID 1000 on a read-only filesystem. Only temporary data
and scratch storage are writable. The management probe uses loopback HTTP
within the container. Public management ports are prohibited. The realm
fixture uses TLS, confidential client authentication, PKCE and no full role
scope. The application resolves current grants in PostgreSQL.

## Consequences and retirement

This is a project-maintained derivative. The upstream compatibility guarantee
does not cover the changed library set. Only the tested browser flow and
local synthetic realm are in scope. External tracing exporters, federation,
extensions, clustering, persistent identity storage and production operations
require separate verification. No production promotion follows from a clean
scan. Scout findings may change as advisory data changes.

For every upgrade compare the upstream library inventory with the lock,
verify release hashes and rebuild from clean inputs. Repeat the runtime,
identity and regression checks in README. Prefer returning to an unmodified
upstream distribution once both the bundled dependency and runtime scans
pass. On any failed check stop the rollout and keep the service isolated.
