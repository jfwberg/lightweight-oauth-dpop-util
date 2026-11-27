# Nonce Utility Validation

The results below are historical checks from the source project before extraction.
This standalone project now uses namespace `oauth` and source directory `force-app`.
The referenced integration scripts and provider components belong to the original
integration project; they are not included here. No new managed subscriber validation
is claimed by this documentation update.

## Reusable proof utilities verified on 24 November 2026

Deployment `0AfTA00000T3taM0AR` succeeded with all 30 tests passing: 14 nonce-store,
4 proof-utility, and 12 Auth Provider tests. The utility cleanup job was restored
after deployment. The simplified resource script then returned HTTP 200 on its
first attempt using a certificate-derived key identity and the reusable formula
builder, without an exported JWK or hardcoded nonce.

Proof tests cover Base64url round trips, a known SHA-256 token hash, formula
structure/size limits, URI query/fragment exclusion, input injection rejection,
certificate identity, unsupported formula algorithms, and body/header nonce
challenge detection. Certificate-backed generation/signing is additionally
exercised by the successful live resource test.

## Live deployment and smoke test on 24 November 2026

Deployment `0AfTA00000T3r5V0AR` succeeded in the existing `lwt` scratch org:
26 tests passed (14 utility tests and 12 Auth Provider tests), zero failures.
Utility permissions were assigned to the executing test user, protected storage
was initialized, and hourly cleanup was scheduled. Cleanup was temporarily paused
for the deployment and restored afterward (job `08eTA00000YQPdd`).

`scripts/19_Test_Token_Nonce_Publication.apex` invoked the real provider's JWT bearer
renewal path. Salesforce returned a nonce challenge, then a successful DPoP token
response, and the provider accepted nonce publication. The returned access token
was discarded; this script does not update the Named Credential's stored token.

In a separate transaction, `scripts/16_Test_DPoP_Resource.apex` read the shared nonce
from protected storage and used the Named Credential's existing DPoP token, bound
to the same key. The limits GET endpoint returned HTTP 200 on the first attempt.
No nonce is hardcoded in that resource script now.

This verifies the named-principal token-exchange/event-persistence/resource-read
path. Browser callback execution, a live two-user integration, renewal visibility
races, and final managed-package installation remain separate gates below.

## Verified on 24 November 2026

Combined check-only deployment `0AfTA00000T3qsb0AB` succeeded in the existing
`lwt` scratch org: 25 tests passed, zero failures (13 nonce utility tests and
12 Auth Provider tests). All per-component deployment coverage checks passed.
No components were deployed. XML parsing and Git whitespace checks also passed.

The working provider/scripts baseline is preserved in commit `27eab12`.
The only subsequent provider-package change is updating its exception test to
expect the stack trace already present in the provider's debug error handling.

Validated utility behaviour includes real permission-set assignments, batched
event delivery, same-time invalidation precedence, preservation of acquisition
milliseconds, and rejection of oversize UTF-8 envelopes before publication.

## Automated checks

From the repository root, run a check-only deployment in the configured
namespace-enabled scratch org:

```powershell
sf project deploy start --dry-run --source-dir force-app --test-level RunSpecifiedTests --tests NonceStoreTest --tests DPoPUtilityTest --wait 10
```

The test class covers user/shared storage, delegated writes, real custom permission
assignments, unauthorized reads, event publication/delivery, mixed event batches,
expiry, duplicate/out-of-order events, invalidation, tampering, source-org binding,
input bounds, maximum nonce length, idempotent initialization, diagnostics,
scheduled cleanup, and read-only access in synchronous and Queueable execution.

Check-only deployments do not install components or change the Auth Provider.
Deployment coverage thresholds must pass; a compilation-only result is insufficient.

## Remaining integration/release gates

- Real browser Auth Provider callback; direct renewal was verified as described above.
- Live per-user writeForUser/read integration for two mapped users. Shared mode
  and a real resource call are verified; delegated isolation is covered by unit tests.
- Event visibility immediately after token renewal, including recovery when the
  nonce write has not committed. Existing event state is not a delivery barrier.
- True concurrency under separate subscriber/cleanup transactions. Unit tests
  exercise ordering sequentially; row locking is the implementation strategy,
  not evidence of a completed concurrent load test.
- Sustained load, custom-setting capacity, exhausted subscription retries, and
  event-bus failure callback execution on the Salesforce platform.
- Batch and Scheduled Apex consumer callouts; Queueable read coverage alone does
  not verify every real integration context.
- Managed subscriber-org install/upgrade, protected-setting isolation, permissions,
  post-install scheduling, and consumer Apex under the oauth namespace.
- Sandbox-refresh initialization with copied settings and a different org ID.

Do not treat local lwt scratch-org validation as proof of these managed-package gates.
