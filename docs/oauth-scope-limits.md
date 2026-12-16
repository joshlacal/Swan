# OAuth scope limits and divergences

Swan's OAuth authorization server applies explicit size budgets and admission rules that upstream `@atproto` does not. Both are deliberate, and both are documented here rather than advertised through a nonstandard authorization-server metadata field.

Upstream imposes no scope length limit: `OAuthClientMetadata.scope` is validated only by `oauthScopeSchema` (`packages/oauth/oauth-types/src/oauth-scope.ts:17-19`, `OAUTH_SCOPE_REGEXP`), a charset and separator grammar with no quantifier bound and no dictionary of permission families. A conformant client can therefore construct a syntactically valid scope string that Swan refuses at the exact thresholds below.

## Two budgets (`#11`)

The two budgets measure different strings, run at different stages, and attribute overflow to the party responsible:

| budget | measures | enforced at | reported as |
|---|---|---|---|
| **raw input** | exact wire bytes the client sent in `scope`, before any Swan transformation | `/oauth/par` and the localhost development bridge | `invalid_request` — the client sent an oversized wire scope string |
| **expanded grant** | what Swan holds *after* its own rewrites: `include:` permission-set expansion, `expandSpaceCollections`, and `authority=self` resolved to the subject DID | token mint and grant persistence | server-side failure — Swan's expansion exceeded the internal grant ceiling |

| bound | raw input | expanded grant |
|---|---|---|
| bytes per scope | 1024 | 16384 |
| scopes per request / grant | 64 | 256 |
| bytes per whole `scope` set | 8192 | 32768 |

A compact wire request can exceed raw-input bounds once expanded: for example, Bluesky's `include:app.bsky.authFullApp` expands into a multi-`lxm` `rpc` scope covering 113+ methods (~4.3 KiB) plus 18+ `repo` collections, and combining `include:app.bsky.authFullApp`, `include:chat.bsky.authFullChatClient`, Circle Space scopes, and Catbird's explicit Partridge encrypted-backup Space scopes (`space:blue.catbird.partridge.mailbox?...` and `space:blue.catbird.partridge.conversation?...` from `#18`, each enumerating every permitted `collection=blue.catbird.partridge.*` target within the 1,024-byte per-scope wire budget) routinely expands past 160 scopes / 12–16 KiB (`#11`). Separating the raw-input cap from the 16 KiB / 32 KiB expanded-grant ceiling admits real multi-service permission sets while keeping untrusted wire input tightly bounded.

## Divergences from upstream

**Swan rejects an unparseable requested scope; upstream silently drops it.**
Upstream's provider filters unrecognised scopes out of the request (`request-manager.ts:177-185`) and relies on later re-consent. Swan rejects any unparseable requested scope at PAR as `invalid_scope` so a client asking for `atproto` plus a malformed `space:` grant never silently receives an under-scoped token that fails with an opaque `401` on the resource plane. Conversely, an already-issued stored scope that a future binary cannot parse safely grants nothing without crashing or failing open.

**Swan's base-scope floor admits standalone `space:` sessions.**
Upstream requires the literal `atproto` scope unconditionally (`request-manager.ts:241-243`). Swan accepts `atproto` **or** any valid `space:` grant so dedicated Space-sync sessions remain valid.

**A stated write action on a `space:` scope must name explicit `collection`s (`#18`).**
A `space:` grant that explicitly lists `action=create`, `action=update`, or `action=delete` without at least one `collection=` parameter is rejected at PAR as `invalid_scope` rather than silently defaulting to an empty write target set (`space-permission.ts:193-198`). Clients requesting write access to Catbird Spaces therefore pass explicit collection-enumerated Partridge scopes (`space:blue.catbird.partridge.mailbox?action=create&action=delete&action=read&action=update&collection=blue.catbird.partridge.attachmentManifest&...&manage=create&manage=delete` and `space:blue.catbird.partridge.conversation?action=create&action=delete&action=read&action=update&authority=*&collection=blue.catbird.partridge.attachmentManifest&collection=blue.catbird.partridge.authorRedaction&collection=blue.catbird.partridge.batch&collection=blue.catbird.partridge.mek`, replacing the retired `blue.catbird.labyrinth.*` scopes in `#18`) rather than bare `space:blue.catbird.partridge.mailbox?manage=create&manage=delete` shorthands. Grants that omit `action=` altogether remain valid read/manage-only scopes.

**`openid` is refused.**
The literal `openid` token is rejected at tokenization as `invalid_scope`, matching upstream (`request-manager.ts:243-248`).

## What registration does not do

Client metadata `scope` is checked only lexically and against the raw-input budget. **Registration grants nothing:** a client metadata document may declare future or optional scope families (such as `space:blue.catbird.partridge.*` on PDSes or profiles that have not enabled Spaces), and validation occurs at PAR only for the scopes actually requested in that authorization flow.
