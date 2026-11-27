# Lightweight - OAuth DPoP Util - Requirements

Status: v1 implementation contract, reconciled with the standalone `oauth` package.
Source is in [`../force-app`](../force-app); validation status and unverified release
gates are recorded in [TESTING.md](TESTING.md). See [DESIGN.md](DESIGN.md) for rationale.

## 1. Purpose and boundaries

Provide a standalone managed package through which an Auth Provider publishes
a nonce after successful DPoP token acquisition and a resource-call library reads
that nonce before signing an API request.

The package must work for per-user and named-principal authentication. It must
not acquire access tokens, perform token or resource HTTP requests, manage user
mappings, store refresh tokens, or alter Named Credential configuration.

The package is a dependency of DPoP integrations, but must not depend on
Lightweight Auth Provider Util or any general-purpose secrets package. Existing
user-resolution logic remains responsible for supplying the correct source user.

Reusable proof generation, encoding, key identity and challenge-inspection helpers
are included alongside nonce persistence. They do not execute HTTP requests or
acquire/store OAuth tokens. Resource formulas support the verified RSA/RS256 path;
native token/resource helpers delegate other algorithm support to Salesforce.

## 2. Package and code conventions

- Package: `Lightweight - OAuth DPoP Util`.
- Managed namespace: `oauth`.
- Global API example: `oauth.NonceStore.write(...)`.
- Use unqualified internal Apex type references; subscriber Apex uses the installed `oauth` namespace.
- Match the existing projects' PascalCase class names, camelCase methods,
  uppercase constants, descriptive ApexDoc, section separators, and explicit
  sharing declarations. Keep privileged storage operations in narrow internal
  classes with documented permission checks.
- Only stable consumer contracts are `global`; handlers and persistence helpers
  remain package-internal. Avoid transaction-global mutable execution context.
- Use platform-native facilities and Apex tests; no third-party package is required.
- Use API 68.0, as configured in [`../sfdx-project.json`](../sfdx-project.json).
- Keep source in the default `force-app` package directory, using the layout in
  [README.md](../README.md). Register `DPoPNonceInstall` as the post-install handler.
- Consumer package projects must explicitly declare this managed-package dependency.

## 3. Principal isolation

There are two explicit storage scopes:

| Scope | Write identity | Read identity |
|---|---|---|
| User | Executing user, or explicit user through an authorized delegated API | Executing user only |
| Shared | Authorized shared writer | Any caller granted shared-read permission |

Ordinary callers cannot select an arbitrary read user. There is no public
cross-user read method in v1. Delegated writes require a separate custom permission;
passing another user's ID in a key must never bypass ownership enforcement.

For the Salesforce Auth Provider, delegated user writes use `loggedInUserId`:
resolved from the browser user during initial authentication and restored from
the existing refresh-token user-ID convention during JWT bearer renewal.
The resource library normally reads as `UserInfo.getUserId()`. Background work
must execute with the appropriate principal; shared mode must be selected explicitly.

The nonce itself is not a credential and does not replace possession of the
DPoP private key or the access token. User isolation still applies to stored state.

## 4. Context and record identity

Provide one canonical context builder used by all writers and readers. Its
inputs must identify:

- Consumer-defined prefix/integration identifier.
- Auth Provider or equivalent stable authentication configuration identifier.
- OAuth client/application identifier, required even when only one client currently
  uses a provider. Supply the client ID, never the client secret.
- Target authorization-server origin.
- DPoP key identity, preferably a public-key thumbprint; certificate name alone
  is insufficient to detect replacement of the key under the same name.

The package adds storage scope, effective source user for user scope, and source
org identity. Encode components unambiguously before hashing; do not rely on
delimiter concatenation that can create equivalent keys from different inputs.
The implementation hashes a versioned JSON array with SHA-256 for the context;
the scoped storage identity is a second versioned hash truncated to 38 hexadecimal
characters. Every context component must be nonblank and at most 512 Apex string
characters. Both callers must supply identical opaque identifiers.

Normalize origin consistently: HTTPS scheme, case-normalized hostname, explicit
policy for default port (omit 443), no credentials/path/query/fragment except an
optional root slash, which is removed. Retain nondefault ports. Do not lowercase
opaque integration IDs, usernames, or other case-sensitive context components.

This v1 stores authorization-server nonces for the tested Salesforce flow.
Do not assume all OAuth resource servers accept authorization-server nonces.
If resource-server nonce storage is added, distinguish authority and nonce purpose
in the context instead of overwriting the authorization-server entry.

## 5. Public API contract

Implemented consumer API (using the installed namespace):

```apex
// Creates a validated canonical context.
oauth.NonceContext context = oauth.NonceStore.createContext(
    prefix, authProviderId, clientId, authorizationServerOrigin, keyThumbprint
);

// All write methods publish asynchronously; none does synchronous record DML.
oauth.NonceWriteResult result = oauth.NonceStore.write(context, nonce, obtainedAt, expiresAt);
oauth.NonceStore.writeForUser(userId, context, nonce, obtainedAt, expiresAt);
oauth.NonceStore.writeShared(context, nonce, obtainedAt, expiresAt);

// Read methods never write, publish events, create savepoints, or perform HTTP.
oauth.NonceValue value = oauth.NonceStore.read(context);
oauth.NonceValue sharedValue = oauth.NonceStore.readShared(context);

// Invalidation also publishes asynchronously and returns NonceWriteResult.
oauth.NonceStore.invalidate(context);
oauth.NonceStore.invalidateShared(context);
```

All write overloads return the same result type, containing a correlation ID
and publication acceptance status. Rejected publication raises a documented
package exception with a safe error code. Acceptance means the event was queued,
not that storage is already committed. Delivery/persistence errors must remain
observable independently.

`NonceValue` exposes read-only nonce, obtained-at, and expires-at values. It
must not automatically serialize plaintext nonce values into logs. Missing,
expired and invalidated entries return `null`. Source-org identity is included in
the lookup, so copied records normally do not match. If a selected encrypted
payload fails authentication, source-org validation or stored-context validation,
the read raises `NonceStoreException`; it does not silently treat corruption as
a cache miss. Permission denial also raises a documented exception.

Validate blank context components/nonce, malformed user IDs, future acquisition
timestamps beyond a documented clock tolerance, and expiry at or before acquisition.
Require explicit expiry after acquisition and at most 24 hours later; acquisition
may be at most five minutes in the future. Reject already-expired publication.
Limit nonce values to 512 Apex string characters and authenticated encrypted
envelopes to 2,040 characters, rejecting oversize UTF-8 payloads before publication
without silent truncation. These bounds do not define a server's actual lifetime.
Nonce values are opaque and must not be trimmed or normalized.

Proof helpers must generate a fresh proof/formula for every request attempt,
including retries. Native token and plaintext-token resource proofs delegate to
`Auth.JWTUtil`; Named Credential formulas insert the stored token hash and sign
at execution, supporting RSA/RS256 only. Reject expected evaluated proof headers
over 1,300 characters or formulas over 3,900 characters. Proof targets must be
absolute HTTPS URLs without credentials; exclude query and fragment from `htu`
while preserving path encoding. RFC 7638 RSA/EC thumbprint helpers identify keys
but do not validate proof signatures. Response inspection recognizes 400/401
`use_dpop_nonce` challenges in the authentication header or JSON error body.

## 6. Storage and encryption

Use protected list custom settings for nonce payloads and org-specific keys.
Each context/principal consumes one nonce record with up to eight 255-character
ciphertext chunks, acquisition/expiry timestamps and version metadata. Custom-setting
org storage limits still apply; monitor cardinality and cleanup backlog.

Encrypt persisted nonce values with a package-owned key. Keep key material in
protected package configuration, unavailable through global APIs. Initialize
idempotently at installation; reading must never lazily create encryption keys.
No fallback to plaintext when encryption or setup fails. Use AES-256 with a managed
IV and a separate HMAC-SHA256 key; authenticate ciphertext before decrypting.

Bind identities/encryption to the source org and provide explicit reinitialization
behaviour after sandbox refresh. No caller should be able to retrieve copied
production values merely because the storage records were copied.

Certificate private keys remain in Certificate and Key Management; never copy
them into this store. The utility stores nonces, not OAuth tokens or JWT assertions.

## 7. Asynchronous publication and persistence

- Writes must be callable from Auth Provider callback and renewal execution.
- No savepoints, rollback calls, synchronous storage DML, lazy setup DML, or
  internal callouts in the publishing path.
- Use a platform event and a bulk-capable subscriber. Process every delivered
  event, including mixed user/shared events and repeated contexts in one batch.
- Use Publish Immediately; an accepted event can survive a later failure in the
  publisher transaction. Publish only after a successful token exchange.
- Protect event nonce content with encryption and authenticated integrity. Reject
  forged payloads, modified principal/context/expiry, and cross-org replay; callers
  publishing directly to the event must not bypass delegated-write authorization.
- Keep the public-write authorization check separate from trusted subscriber
  persistence. The subscriber runs as Automated Process with batch size 100 and
  uses the authenticated internal storage boundary, not public API permissions.
- Include correlation ID, acquisition time, expiry, and version/idempotency data.
- Duplicate delivery must be harmless. Reject already-expired writes.
- Check publication results and provide a testable, non-secret diagnostic path
  for subscriber failures. Do not report enqueue success as persistence success.

## 8. Ordering and concurrency

Order writes by acquisition milliseconds, then invalidation precedence at equal
times, then the lexicographically greater correlation ID. Duplicate delivery is
harmless. A delayed older event must not overwrite a newer persisted version;
subscriber arrival time is not the freshness signal.

Handle concurrent first creation and updates using unique identities and a
singleton custom-object row lock shared by persistence and cleanup. Transient
persistence failures request a platform-event batch retry. Bulk ordering checks must not
allow older values through a race between separate subscriber transactions.

This ordering protects local state; it does not prove that the server revokes
older nonces when it issues newer ones. Treat that as server-specific behaviour.

Any transaction-local cache must include context, scope, and effective user.
Avoid mutable user overrides entirely where possible. If used internally, restore
them in `finally`; cache invalidation must follow effective-identity changes.

## 9. Read path and resource-library integration

Reads must perform zero DML, including savepoints, reference statistics, expired
record deletion, key creation, event publication, and setup initialization.
They must be usable immediately before a callout from synchronous Apex,
Queueable, Batch, and Scheduled Apex where that execution type permits callouts.

The resource library owns HTTP request construction, proof generation, renewal,
and retry. This store must not refresh a token or make a nonce-bootstrap request.

An event may not have committed when a reader first runs. Document missing and
expired state as normal conditions. Do not poll/sleep inside Apex or fall back
to another user's record. Immediate post-renewal resource calls are an explicit
integration test: a store alone cannot guarantee atomic visibility with the
Named Credential's token update.

## 10. Permissions

Provide separate custom permissions and practical permission sets for:

- `Nonce_Read_Own`: read the executing user's nonce.
- `Nonce_Write_Own`: publish or invalidate the executing user's nonce.
- `Nonce_Write_Delegated`: publish for a resolved source-org user.
- `Nonce_Read_Shared`: read shared state.
- `Nonce_Write_Shared`: publish or invalidate shared state.
- `Nonce_Admin`: initialize and schedule cleanup, with safe diagnostic access.

The `DPoP_Utilities` permission set grants proof/key/encoding/response class access
without nonce permissions. Proof helpers do not require nonce custom permissions.
Public nonce reads/writes/invalidation and administration check their corresponding
custom permission on each operation; context construction does not require one.

Do not rely on which global class was initialized first, guess-resistant key
names, or access to the event object.
Default event access must not grant unauthorized writes or plaintext disclosure.
Internal system-mode persistence must be narrow and follow verified event authorization.

Keep privileged cross-user publishers distinct from ordinary resource readers.
Auth Provider Util must not be required to assign or evaluate these permissions.

## 11. Expiry, invalidation, and cleanup

- The writer supplies the server-specific expiry. For the tested Salesforce
  flow, use its documented nonce lifetime with a conservative caller-defined margin.
- Readers enforce expiry immediately without deleting records.
- Provide asynchronous invalidation for own/shared contexts with appropriate
  permissions. A delayed earlier write must not resurrect an invalidated entry;
  retain expired records for another 25 hours as version tombstones.
- Changing DPoP key identity naturally selects a different context. Reauthentication
  remains the caller's responsibility after key rotation.
- Implement bounded cleanup outside the read path. Cleanup must not delete a
  concurrently refreshed entry based on stale expiry data. Schedule hourly cleanup
  under the shared lock, deleting at most 1,000 old nonce records and 1,000 diagnostics
  per run. Retain diagnostics for seven days.
- Diagnostics contain correlation IDs and safe error codes, not nonce payloads,
  encryption keys, access tokens, or assertions.

## 12. Acceptance tests

1. User A writes and reads a nonce; User B cannot read it using the same context.
2. A delegated authorized writer publishes for User A; only User A can read it.
3. Unauthorized delegated/shared operations fail before event publication.
4. User and shared entries remain distinct for identical caller context inputs.
5. Different providers, clients, origins, orgs, or key thumbprints do not collide.
6. Encoding handles delimiter-containing and Unicode context inputs deterministically.
7. Missing/expired reads return null with zero DML and zero event publication.
8. Reading then making a mocked HTTP callout succeeds; repeat in supported async contexts.
9. Publication itself introduces no savepoint or synchronous storage DML.
10. A delivered batch persists every event, including different users sharing a name.
11. Duplicate, older, and out-of-order events preserve the intended latest value.
12. Concurrent creation/update and invalidation cannot resurrect stale values.
13. Forged or altered event envelopes and cross-org copied values are rejected.
14. Publication failure and subscriber persistence failure are independently observable.
15. Invalid input and oversize payloads fail explicitly without truncation.
16. Installation/upgrade initialization is idempotent; reads never initialize storage.
17. Cleanup preserves fresh records and respects permissions/version checks.
18. Managed-package consumer code can call the global API across namespaces;
    consumers cannot directly read protected nonce/key storage.
19. Proof utilities cover Base64url round trips, token hashing, RSA/EC key identity,
    HTTPS htu normalization, input validation, nonce challenge inspection, and
    RSA/RS256 Named Credential formula construction and size/algorithm rejection.
20. Native certificate-backed signing and Named Credential formula evaluation
    succeed in live integration; mocks alone do not establish platform compatibility.

Manual integration gates in a scratch org:

1. Auth Provider completes the nonce challenge and obtains a DPoP token.
2. Auth Provider publishes the successful exchange's nonce for the resolved principal.
3. After event delivery, anonymous Apex reads the nonce without hardcoding it and
   successfully calls the Salesforce limits endpoint using the existing proof formula.
4. Repeat for two mapped users, named principal, and JWT bearer renewal.
5. Exercise the immediate post-renewal visibility race and document caller recovery.
6. Repeat cross-package tests in the `oauth` managed namespace before release.

## 13. Out of scope for v1

No general secret-management UI, REST API, API-enabled secret types, password utilities,
translation framework, per-read usage statistics, arbitrary cross-user reads,
configurable encryption modes, OAuth token storage, certificate storage, Auth
Provider implementation, resource-call wrapper, or automatic token renewal.

The package should solve nonce persistence and isolation without importing the
broader secret-management feature set. Tests and documentation must distinguish verified
behaviour from design intentions, especially async visibility and concurrency.
