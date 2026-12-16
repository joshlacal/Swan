# Documentation index

This directory contains technical documentation for Swan, a Swift-native AT Protocol Personal Data Server (PDS) and AT Protocol Spaces (`#atproto_spaces`) host running profile `permissioned-data-0016-2026-11-12` (canonical `at:space/` URIs, STAR v0.2 repository transport, and Partridge `blue.catbird.partridge.*` Spaces wire support from `#18`).

## Core documentation

- [Swan architecture](architecture.md): Hummingbird 2 runtime, the three isolated SQLite storage planes, OAuth 2.1 with proactive `DPoP-Nonce` rotation (`#9`), the public firehose, the `#atproto_spaces` permissioned Spaces engine (`#17`, `#18`), MFA step-up (`#7`), and invite-gated inbound PDS migration (`#13`).
- [Server surfaces](server-surfaces.md): `DPoP-Nonce` emission and CORS exposure, `#atproto_spaces` & `blue.catbird.partridge.*` local routing, invite-gated inbound PDS migration fencing, foreign handle resolution, OAuth browser CSP stylesheets, the SvelteKit Account Portal, and XRPC pipethrough rules.
- [API reference](api-reference.md): Endpoint specifications for public AT Protocol XRPC methods, `--enable-inbound-migration` routes, the permissioned Spaces plane, OAuth 2.1 authorization endpoints, `/account/api/*` portal REST routes, and loopback management operations.
- [Deployment guide](deployment-guide.md): Production deployment with native `linux/amd64` provenance-attested GHCR images (`#10`) and systemd, file-mounted secrets, CLI flags, and reverse proxy configuration.
- [Operational runbook](operational-runbook.md): Health monitoring, offline encrypted account backups, disaster recovery, key rotation, invite generation, and SQLite maintenance.
- [Interoperability lab](interop-lab.md): Offline semantic verification and live multi-host harnesses validating Swan against reference AT Protocol implementations.
- [Forum lab](forum-lab.md): Multi-writer permissioned-data test vehicle and deterministic thread merge fixtures.

## Security and protocol specifications

- [Threat boundaries](threat-boundaries.md): Access control `AuthorizationContext` boundaries, LtHash16 commitments, HPKE `Export` response MACs, and bounded-staleness PLC key caches.
- [OAuth scope limits](oauth-scope-limits.md): Raw vs. expanded OAuth grant budgets (`#11`), collection-enumerated `space:blue.catbird.partridge.*` write admission (`#18`), and deliberate divergences from upstream TypeScript `@atproto/oauth-provider`.

## Upgrade a Spaces installation

See the [November 12 migration](migrations/2026-11-12-spaces.md) for STAR v0.2 snapshots, HPKE `Export` authenticated reads, and `authorizeSpaceSync` registration, and deploy `blue.catbird.partridge.*` clients/servers together following the `#18` namespace cutover.

## Research notes

- [Permissioned data repin scope](notes/permissioned-data-repin-scope.md): Engineering analysis of lexicon differences, scope grammars, and type requirements across upstream permissioned-data branches.

The directories `.superpowers/` and `docs/security/` hold historical audit and engineering provenance records.
