# Swan threat boundaries

Permissioned data provides access control, not end-to-end confidentiality. A
repo or space host can read data it serves. Swan’s alpha therefore focuses on
preventing accidental public exposure and unauthorized cross-space access.

- `AuthorizationContext` is explicit: public, account OAuth, validated
  delegation exchange, self-only read, space credential, and service contexts
  are distinct. No repository API takes an authenticated boolean.
- Delegation JWTs are valid only for one short authority exchange and have no
  repository permission. They resolve exclusively through local or pinned
  `#atproto` keys; unknown issuers never cause DID/PLC/DNS/HTTP lookup.
- A space credential is read-only at the repo host and bound to its client
  through `cnf.kid`, a P-256 `did:key`. Each use carries an `atproto-space-credential`
  HTTP message signature over the credential and the request's audience DID
  (the repo owner, or the bare authority DID for space-host operations), so
  a host that receives a credential cannot present it to another audience
  without the client's private key. A signature is deliberately reusable for
  the same credential and audience; the credential's short lifetime and the
  authority's revocations bound that reuse. Writes require a scope covering
  the authenticated account's own `(space, repo)`.
- Each protected read uses a fresh key exchange against the repository author's P-256 `#atproto_kem` key. The response MAC binds the exact record URI and CID or the repository commit through HTTP Message Signatures. Both parties can compute the MAC. It authenticates the response to that reader and provides no third-party proof of authorship. A reader still verifies record CIDs and, for full recovery, recomputes the repository commitment. See the [active profile and wire migration](migrations/2026-11-12-spaces.md).
- A pinned writer revision gives a reader a local rollback check. Swan’s replica recovery rejects an older revision or the same revision with a different commitment. The source supplies the freshness witness, so an independent observation would be needed to corroborate what it serves on first contact.
- The PLC space-credential/delegation public-key cache has a 60 s bounded
  staleness (`Sources/SwanOAuth/PLCSpaceCredentialPublicKeyResolver.swift:105-106`,
  default `lifetime: 60`, ceiling 300 s) with active eviction of the cached
  entry when a refresh fails (`:477-486`). That 60 s is the accepted key-
  revocation latency window. It was deliberately not tightened to a refresh
  per verification: a remote credential holder would then be able to drive
  one PLC directory request per presented credential, which is a network
  amplification primitive against the PLC directory.
- Account keys are encrypted in owner-only files with a process/mounted-secret
  master key. The master key, tokens, passwords, DPoP private keys, and IKM
  cannot be fixture or logging values.
- Remote OAuth metadata/JWKS retrieval must be HTTPS and reject unsafe
  destinations and redirects except explicit loopback laboratory settings.
- Operator management is a separate loopback listener protected by an operator
  secret; it is not a browser administration surface.

The current in-process HMAC credential authority exists only to exercise local
policy semantics. It is not a replacement for signed JWT delegation tokens or
space credentials on the wire.
