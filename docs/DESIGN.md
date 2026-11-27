# Design decisions

This document describes the implemented library. [REQUIREMENTS.md](REQUIREMENTS.md)
records its contract; [TESTING.md](TESTING.md) distinguishes verified behaviour
from outstanding integration and managed-package release gates.

## Context identity

Writers and readers construct the same `oauth.NonceContext` from five required
inputs. None is inferred from a Named Credential or Auth Provider record: the
library has no dependency on either consumer's configuration model.

| Input | Reason for inclusion |
|---|---|
| `prefix` | Separates integrations or nonce purposes that use the same other components. |
| `provider` | Identifies the stable authentication configuration, so independent providers do not overwrite each other. |
| `clientId` | Separates OAuth applications that share a provider, server and signing key. Supply the actual OAuth client/application identifier, never the client secret. |
| `origin` | Separates authorization servers and environments. Supply the authorization-server origin agreed by both callers. |
| `keyThumbprint` | Separates signing keys, including certificate replacement under an unchanged certificate name. |

The client ID is deliberately mandatory even if a particular integration currently
has one client per provider. It avoids an identity convention that would collide
when that configuration changes. It is an identity component, not a credential,
and the utility does not send it in a proof or use it to acquire a token. Callers
must make it available consistently to both sides. Changing it selects a different
entry; it does not migrate an existing nonce. A hash does not make a client secret
an appropriate substitute.

Each component must be nonblank and at most 512 Apex string characters. Opaque
identifiers remain case-sensitive and are not trimmed. Only the origin is
normalized: HTTPS, lowercase hostname, default port 443 omitted, optional root
slash removed. Nondefault ports remain significant. Credentials, resource paths,
queries and fragments are rejected. This origin rule is stricter than the proof
target URL rule, which preserves the resource path and removes query/fragment.

The context hash is SHA-256 over a JSON array containing the format version and
five components. JSON preserves component boundaries even when values contain
delimiters. Storage adds the source org, explicit USER/SHARED scope and effective
source user, hashes another versioned JSON array, and uses its first 38 hexadecimal
characters as the protected-setting record name. Readers cannot choose another
user. Delegated writers require a separate permission; shared storage is explicit.

This version targets authorization-server nonce reuse in the tested Salesforce
flow. It does not assert that other resource servers accept those nonces. Use a
distinct purpose/prefix and agreed authority if integrating separate nonce domains.

## Proofs and token ownership

Native proof generation delegates to `Auth.JWTUtil` so certificate private keys
remain in Salesforce Certificate and Key Management. Key identities use RFC 7638
required RSA/EC JWK members rather than certificate names or optional JWK metadata.
Extracting a thumbprint from a proof does not verify that proof's signature.

Plaintext-token callers can generate a native resource proof directly. For stored
Named Credential tokens, the formula computes `ath` and signs at request execution
so Apex does not need the stored token. That formula path supports RSA/RS256 and
rejects expected headers over 1,300 characters or formulas over 3,900 characters.
The native proof supplies the request claims, timestamp and unique identifier;
callers must regenerate the proof/formula for every attempt, including retries.
The package does not execute HTTP, renew tokens, or manage retry policy.

## Publication and isolation

Nonce writes publish immediately rather than synchronously updating storage. This
supports Auth Provider execution restrictions and keeps reads usable before a
callout. Publication acceptance is not persistence success, and an accepted event
can survive a later failure in the publisher transaction. Publish only after
successful token acquisition. A resource caller can race delivery and must handle
missing, expired or rejected nonce state; token updates and nonce visibility are
not atomic.

Protected list custom settings hold org-specific independent AES/HMAC keys and
encrypted payloads. Envelopes use AES-256 with a managed IV followed by HMAC-SHA256;
authentication precedes decryption. The encrypted authenticated envelope binds
context, principal, source org, timestamps and correlation ID. Managed installation
provides the protected-storage boundary; source deployments do not reproduce it.

Public operations check their own granular custom permission. Internal system-mode
storage accepts authenticated events after validation. Keys are initialized
explicitly or by the installer, never lazily by reads or writes. Initialization
preserves existing keys during upgrades; after an org refresh, initialize for the
new org ID. The package stores neither OAuth tokens nor certificate private keys.

## Ordering, expiry and capacity

A singleton custom-object row lock serializes subscriber writes and cleanup,
including first creation. This favours predictable ordering over parallel write
throughput. Acquisition milliseconds determine freshness; at equal times a
tombstone wins over a value, then the lexicographically greater correlation ID
wins. This is a deterministic local rule, not a statement about server revocation.

Expiry is supplied by the caller using the server's lifetime and a safety margin.
The implementation caps lifetime at 24 hours, acquisition-clock skew at five
minutes, nonce length at 512 characters and encrypted envelopes at 2,040 characters.
These are bounds, not a generic server lifetime. Nonces remain opaque and are
never truncated. UTF-8 expansion can exceed the envelope bound before the string
character bound is reached.

Reads use fresh SOQL and enforce expiry without DML, key initialization, cleanup,
event publication or HTTP. Hourly cleanup retains expired entries for another
25 hours to prevent delayed-event resurrection and diagnostics for seven days;
each run removes at most 1,000 of each. One stored context/principal consumes a
protected-setting record with up to eight 255-character ciphertext chunks. Monitor
custom-setting capacity and cleanup backlog for larger deployments.

Safe diagnostics contain codes and correlation IDs. Publish callbacks report
asynchronous event-bus failures; transient persistence failures request subscriber
batch retry. Exhausted retries require subscription/log monitoring. A receipt alone
cannot prove delivery, and plaintext nonces must not be logged by consumers.
