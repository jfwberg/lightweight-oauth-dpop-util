# Lightweight - OAuth DPoP Util

Standalone managed-package implementation for DPoP proof generation, key identity,
encoding, response inspection, and nonce storage shared by an Auth Provider and a
separate resource-call library.

See [REQUIREMENTS.md](docs/REQUIREMENTS.md) for the implementation contract and
acceptance criteria. See [TESTING.md](docs/TESTING.md) for validation and integration gates.

The managed namespace is `oauth`. Consumer Apex uses entry points such as
`oauth.NonceStore.write()`; package-internal Apex uses unqualified class names.

## Package Info

| | | | |
|---|---|---|---|
| Package Name | **Lightweight - OAuth DPoP Util** | | |
| Project / Repository | `lightweight-oauth-dpop-util` | | |
| Package Version | `0.1.0-3` | | |
| Last updated date | Nov 27, 2026 | | |
| Managed Package | <ul><li>`sf package install --wait 30 --security-type AllUsers --package 04tP3000002MBTVIA4`</li><li>`/packaging/installPackage.apexp?p0=04tP3000002MBTVIA4`</li></ul> | [Install in Production](https://login.salesforce.com/packaging/installPackage.apexp?p0=04tP3000002MBTVIA4) | [Install in Sandbox](https://test.salesforce.com/packaging/installPackage.apexp?mgd=true&p0=04tP3000002MBTVIA4) |
| Namespace | `oauth` | | |
| Package ID | `0HoP3000000026fKAA` | | |
| Package Version ID | `04tP3000002MBTVIA4` | | |
| Salesforce API Version | `68.0` | | |
| Source Directory | `force-app` | | |
| Post-install Handler | `DPoPNonceInstall` | | |

Package version and IDs above match the latest alias recorded in
[sfdx-project.json](sfdx-project.json). Release validation is tracked in
[TESTING.md](docs/TESTING.md). Package creation/version commands are in
[scripts/01_create_package.bat](scripts/01_create_package.bat).

Source layout:

```text
force-app/
  Global/classes/                  Consumer API and immutable value/context types
  Handlers/classes/                Event validation and publication callbacks
  Core/classes/                    Storage, encryption, identity, formulas, cleanup
  Core/objects/                    Protected storage, keys, locks and diagnostics
  Core/customPermissions/          Separate read/write and administration operations
  Core/permissionsets/             Caller permission bundles
  PlatformEvent/objects/           Nonce write event
  PlatformEvent/triggers/          Bulk event subscriber
  PostInstall/classes/             Idempotent package initialization
  ApexTests/classes/               Behaviour and isolation tests
scripts/                          Package creation/version commands
```

No Auth Provider Util, REST Util, or external test package is required. Consumers
must declare this managed package as a dependency in their own package project.
See [DESIGN.md](docs/DESIGN.md) for identity and security decisions, including why the
OAuth client ID is part of the nonce context. Historical integration results and
outstanding release gates are recorded in [TESTING.md](docs/TESTING.md).

## Public API

### Proof and request utilities

```apex
// Native proof for a token endpoint: no ath claim, optional challenge nonce.
String proof = oauth.DPoPProof.token('POST', tokenUrl, certificateName, nonce);

// Native resource proof when the caller already owns the plaintext token.
String resourceProof = oauth.DPoPProof.resource('GET', resourceUrl, certificateName, nonce, accessToken);

// Stored-token resource calls: formulas hash the credential token and sign at execution.
req.setHeader('Authorization', oauth.DPoPProof.authorizationFormula());
req.setHeader('DPoP', oauth.DPoPProof.forNamedCredential('GET', resourceUrl, certificateName, nonce));

String keyIdentity = oauth.DPoPKey.thumbprintFromCertificate(certificateName);
String hash = oauth.DPoPEncoding.hashToken(accessToken);
String encoded = oauth.DPoPEncoding.encode(binaryData);
Blob decoded = oauth.DPoPEncoding.decode(encoded);
Boolean challenged = oauth.DPoPResponse.isNonceChallenge(response);
String returnedNonce = oauth.DPoPResponse.nonce(response);
```

Native proof generation delegates to `Auth.JWTUtil`; the platform supplies the
public JWK, algorithm, request claims, unique jti, timestamp and signature.
Certificate thumbprints require no exported public JWK and no HTTP callout.
`DPoPProof.targetUri()` removes query/fragment from htu and validates HTTPS URLs.

Generate a new formula/proof immediately before each attempt; do not cache a proof
or reuse it for another method/URL. The formula helper currently supports RSA/RS256.
It rejects unsupported algorithms and expected JWT/header formulas over Salesforce's
1,300-character evaluated-header / 3,900-character formula limits. Native token and
plaintext-token resource proofs retain the algorithms supported by Salesforce.

For a stored-token resource call, resolve the Named Credential's actual target
URL, read the matching nonce, apply the formula headers above, and execute the
request. The Named Credential must allow the header formulas to evaluate. HTTP
execution, token acquisition, and retry remain caller responsibilities.

### Nonce storage

Examples use the installed `oauth` namespace. Both writers and readers must supply
the same context components; see [Context identity](docs/DESIGN.md#context-identity).

```apex
oauth.NonceContext context = oauth.NonceStore.createContext(
    'salesforce-dpop', 'MyAuthProvider', 'oauth-client-id',
    'https://example.my.salesforce.com', 'public-key-thumbprint'
);
Datetime obtainedAt = System.now();

// Own-user write; asynchronous event publication only.
oauth.NonceWriteResult receipt = oauth.NonceStore.write(
    context, nonce, obtainedAt, obtainedAt.addHours(23)
);

// Auth Provider writes for its already resolved source user.
oauth.NonceStore.writeForUser(
    loggedInUserId, context, nonce, obtainedAt, obtainedAt.addHours(23)
);

// Named principal: explicitly select shared storage.
oauth.NonceStore.writeShared(context, nonce, obtainedAt, obtainedAt.addHours(23));

// Resource library reads without DML; null means unavailable or expired.
oauth.NonceValue value = oauth.NonceStore.read(context);
String nonceForProof = value == null ? null : value.getNonce();
oauth.NonceValue sharedValue = oauth.NonceStore.readShared(context);

// Asynchronous invalidation, with a retained version tombstone.
oauth.NonceStore.invalidate(context);
oauth.NonceStore.invalidateShared(context);
```

An explicit expiry is mandatory. This first version accepts nonce values up to
512 Apex string characters and lifetimes up to 24 hours, allowing up to five
minutes of acquisition-clock skew. Do not trim server nonce values. The writer
must use the server's actual lifetime with a suitable margin, not assume 24 hours
for an arbitrary OAuth server. Key thumbprints distinguish certificate replacements.
The encrypted envelope must also fit 2,040 characters; unusually large UTF-8
values are rejected before publication even when under the character limit.

`DPoPKey.thumbprint(jwk)` and `DPoPKey.thumbprintFromProof(proof)` compute RFC 7638
RSA/EC key identities. They exclude optional JWK members and are identity helpers,
not proof-signature validators. A token writer can extract the key from its own
generated proof; a resource caller can derive the same thumbprint from the certificate.

`write*()` returns acceptance and a correlation ID. It does not promise that the
subscriber has persisted the value. No read operation waits for event delivery,
refreshes OAuth tokens, or silently changes to shared scope.

## Setup and permissions

For a source deployment, assign the `Nonce_Admin` permission set and initialize
explicitly. This is intentionally DML and must run in a separate setup transaction:

```apex
oauth.NonceAdmin.initialize();
oauth.NonceAdmin.scheduleCleanup();
```

The project registers `DPoPNonceInstall` as the managed-package post-install handler.
Its installer initializes keys idempotently and schedules hourly cleanup. Upgrades
reuse existing keys. After an org refresh, initialize for the new source org ID.

Permission sets are granular and match their custom permission names:

| Permission set | Capability |
|---|---|
| `DPoP_Utilities` | Access proof, key, encoding and response helper classes; no nonce permissions |
| `Nonce_Read_Own` | Read only the executing user's nonce |
| `Nonce_Write_Own` | Publish/invalidate the executing user's nonce |
| `Nonce_Write_Delegated` | Publish for an explicit user, for Auth Provider integrations |
| `Nonce_Read_Shared` | Read a shared nonce |
| `Nonce_Write_Shared` | Publish/invalidate shared nonces |
| `Nonce_Admin` | Initialize, schedule cleanup, inspect safe failure diagnostics |

Assign only the capabilities needed by each reader/publisher. Subscriber storage
operations run through a narrow explicit system-mode boundary after envelope
authentication. The Automated Process subscriber needs no broad end-user permission
set; it does not call the public API. The configured batch size is 100.

## Persistence and operational behaviour

- Nonce payloads and the org-specific AES/HMAC keys reside in protected list
  custom settings. Protection is effective in a managed subscriber installation;
  a source deployment is a development environment, not that isolation boundary.
- Events and stored payloads use AES-256 with a managed IV, then an HMAC-SHA256
  computed with a separate key. The subscriber authenticates before decrypting.
  Principal, scope, source org, expiry, and correlation ID are authenticated.
- Events use Publish Immediately, suitable for the Auth Provider's restricted
  persistence context. Publish only after successful token acquisition. An already
  accepted event can outlive a later failure in the publisher transaction.
- One private custom-object lock serializes subscriber persistence and cleanup.
  This deliberately favours simple ordering guarantees over parallel write throughput.
- Acquisition milliseconds and a deterministic correlation-ID tie-breaker order
  writes. At identical acquisition times, invalidation wins over a value write.
  This is local ordering, not an assertion about the OAuth server's nonce policy.
- Reads use fresh SOQL, with no savepoints, statistics updates, cleanup, or key creation.
  All required fields are selected explicitly. There is no mutable user override/cache.
- Cleanup deletes at most 1,000 sufficiently old nonce records and 1,000 diagnostics
  per run, retaining expired nonce records for 25 hours to prevent delayed-event
  resurrection. Diagnostics retain seven days. Monitor storage at higher volumes.
- Each context consumes one protected custom-setting record with up to eight 255-character
  ciphertext chunks. Custom-setting org storage limits still apply; cleanup is not unlimited.

Invalid/tampered event envelopes produce safe `DPoPNonceFailure__c` diagnostics.
Asynchronous event-bus failures are recorded by the publish callback. Transient
subscriber persistence failures request a platform-event batch retry; exhausted
retries must be monitored through Salesforce's event subscription status and
subscriber logs. The public receipt alone cannot establish persistence success.

Immediate resource calls after authentication or automatic renewal can race event
delivery. The caller owns recovery for null/expired state; the package does not
make nonce and Named Credential token updates atomic. Obtain/read the appropriate
nonce before constructing the resource proof. Do not log nonce values in production.
The example's 23-hour retention is measured from nonce observation, not a
server-issued expiry timestamp. A reused server nonce can expire earlier;
resource callers still need a recovery path when the server rejects it.

## Release validation

Before publishing, complete the managed subscriber installation/upgrade and
cross-namespace consumer gates in [TESTING.md](docs/TESTING.md). Historical source-org
results do not establish managed-package isolation or subscriber compatibility.
