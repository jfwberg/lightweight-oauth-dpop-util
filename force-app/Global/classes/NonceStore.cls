/**
 * @description Managed-package nonce API exposed as oauth.NonceStore.
 *              Writes enqueue authenticated events; reads are strictly read-only.
 *              Every operation checks permissions independently of prior API calls.
 */
global with sharing class NonceStore {

    /**
     * @description Creates the canonical context shared by nonce publishers and readers.
     * @param prefix Stable integration identifier; case-sensitive, nonblank and at most 512 characters.
     * @param provider Stable Auth Provider/configuration identifier; case-sensitive, nonblank and at most 512 characters.
     * @param clientId OAuth client/application ID, not the client secret; nonblank and at most 512 characters.
     * @param origin HTTPS authorization-server origin with no credentials, resource path, query or fragment.
     * @param keyThumbprint Public-key thumbprint identifying the signing key; nonblank and at most 512 characters.
     * @return Immutable canonical nonce context.
     * @throws NonceStoreException If any context component or HTTPS origin is invalid.
     */
    global static NonceContext createContext(String prefix, String provider, String clientId, String origin, String keyThumbprint) {
        return new NonceContext(prefix, provider, clientId, origin, keyThumbprint);
    }

    /**
     * @description Requires Nonce_Write_Own and enqueues a nonce for the executing user; persistence is asynchronous.
     * @param context Validated canonical nonce context; must not be null.
     * @param nonce Opaque server nonce; value writes require a nonblank value of at most 512 characters, never trimmed.
     * @param obtainedAt Nonce acquisition time, not event delivery time; at most five minutes in the future.
     * @param expiresAt Explicit expiry after acquisition and at most 24 hours later; use server lifetime minus a safety margin.
     * @return Accepted publication receipt, not a persistence guarantee.
     * @throws NonceStoreException If permission is denied, input/setup is invalid, envelope integrity fails, or publication is rejected.
     */
    global static NonceWriteResult write(NonceContext context, String nonce, Datetime obtainedAt, Datetime expiresAt) {
        DPoPConfig.requirePermission('Nonce_Write_Own');
        return publish(context, DPoPConfig.USER_SCOPE, UserInfo.getUserId(), nonce, obtainedAt, expiresAt, false);
    }

    /**
     * @description Requires Nonce_Write_Delegated and enqueues a nonce for the resolved source-org user.
     * @param userId Resolved source-org User ID; required for delegated writes.
     * @param context Validated nonce context, or the platform callback context for lifecycle methods.
     * @param nonce Opaque server nonce; value writes require a nonblank value of at most 512 characters, never trimmed.
     * @param obtainedAt Nonce acquisition time, not event delivery time; at most five minutes in the future.
     * @param expiresAt Explicit expiry after acquisition and at most 24 hours later; use server lifetime minus a safety margin.
     * @return Accepted publication receipt, not a persistence guarantee.
     * @throws NonceStoreException If permission is denied, input/setup is invalid, envelope integrity fails, or publication is rejected.
     */
    global static NonceWriteResult writeForUser(String userId, NonceContext context, String nonce, Datetime obtainedAt, Datetime expiresAt) {
        DPoPConfig.requirePermission('Nonce_Write_Delegated');
        DPoPConfig.validateUser(userId);
        return publish(context, DPoPConfig.USER_SCOPE, String.valueOf(Id.valueOf(userId)), nonce, obtainedAt, expiresAt, false);
    }

    /**
     * @description Requires Nonce_Write_Shared and explicitly enqueues a named-principal nonce.
     * @param context Validated nonce context, or the platform callback context for lifecycle methods.
     * @param nonce Opaque server nonce; value writes require a nonblank value of at most 512 characters, never trimmed.
     * @param obtainedAt Nonce acquisition time, not event delivery time; at most five minutes in the future.
     * @param expiresAt Explicit expiry after acquisition and at most 24 hours later; use server lifetime minus a safety margin.
     * @return Accepted publication receipt, not a persistence guarantee.
     * @throws NonceStoreException If permission is denied, input/setup is invalid, envelope integrity fails, or publication is rejected.
     */
    global static NonceWriteResult writeShared(NonceContext context, String nonce, Datetime obtainedAt, Datetime expiresAt) {
        DPoPConfig.requirePermission('Nonce_Write_Shared');
        return publish(context, DPoPConfig.SHARED_SCOPE, null, nonce, obtainedAt, expiresAt, false);
    }

    /**
     * @description Requires Nonce_Read_Own and reads only the executing user without DML or callouts.
     * @param context Validated nonce context, or the platform callback context for lifecycle methods.
     * @return Current nonce snapshot, or null when missing, expired or invalidated.
     * @throws NonceStoreException If Nonce_Read_Own is denied, context is null, setup is missing, or stored integrity fails.
     */
    global static NonceValue read(NonceContext context) {
        DPoPConfig.requirePermission('Nonce_Read_Own');
        return DPoPNonceData.read(context, DPoPConfig.USER_SCOPE, UserInfo.getUserId());
    }

    /**
     * @description Requires Nonce_Read_Shared and reads shared state without DML or callouts.
     * @param context Validated nonce context, or the platform callback context for lifecycle methods.
     * @return Current shared nonce snapshot, or null when unavailable.
     * @throws NonceStoreException If Nonce_Read_Shared is denied, context is null, setup is missing, or stored integrity fails.
     */
    global static NonceValue readShared(NonceContext context) {
        DPoPConfig.requirePermission('Nonce_Read_Shared');
        return DPoPNonceData.read(context, DPoPConfig.SHARED_SCOPE, null);
    }

    /**
     * @description Requires Nonce_Write_Own and publishes an asynchronous tombstone for the executing user.
     * @param context Validated nonce context, or the platform callback context for lifecycle methods.
     * @return Accepted tombstone publication receipt.
     * @throws NonceStoreException If permission is denied, input/setup is invalid, envelope integrity fails, or publication is rejected.
     */
    global static NonceWriteResult invalidate(NonceContext context) {
        DPoPConfig.requirePermission('Nonce_Write_Own');
        Datetime now = System.now();
        return publish(context, DPoPConfig.USER_SCOPE, UserInfo.getUserId(), null, now, now.addHours(24), true);
    }

    /**
     * @description Requires Nonce_Write_Shared and publishes an asynchronous shared tombstone.
     * @param context Validated nonce context, or the platform callback context for lifecycle methods.
     * @return Accepted shared tombstone publication receipt.
     * @throws NonceStoreException If permission is denied, input/setup is invalid, envelope integrity fails, or publication is rejected.
     */
    global static NonceWriteResult invalidateShared(NonceContext context) {
        DPoPConfig.requirePermission('Nonce_Write_Shared');
        Datetime now = System.now();
        return publish(context, DPoPConfig.SHARED_SCOPE, null, null, now, now.addHours(24), true);
    }

    /**
     * @description Validates and encrypts a payload, then publishes immediately with a failure callback; performs no storage DML.
     * @param context Validated nonce context, or the platform callback context for lifecycle methods.
     * @param scope Explicit USER or SHARED storage scope.
     * @param userId Source-org User ID for user scope; null for shared scope.
     * @param nonce Opaque server nonce; value writes require a nonblank value of at most 512 characters, never trimmed.
     * @param obtainedAt Nonce acquisition time, not event delivery time; at most five minutes in the future.
     * @param expiresAt Explicit expiry after acquisition and at most 24 hours later; use server lifetime minus a safety margin.
     * @param invalidated True to publish a tombstone with a null nonce.
     * @return Accepted publication receipt, not a persistence guarantee.
     * @throws NonceStoreException If permission is denied, input/setup is invalid, envelope integrity fails, or publication is rejected.
     */
    private static NonceWriteResult publish(NonceContext context, String scope, String userId,
        String nonce, Datetime obtainedAt, Datetime expiresAt, Boolean invalidated) {
        if (context == null) { throw new NonceStoreException('NONCE_INVALID_CONTEXT'); }
        DPoPEnvelope payload = new DPoPEnvelope();
        payload.orgId = UserInfo.getOrganizationId();
        payload.contextHash = context.getKey();
        payload.scope = scope;
        payload.userId = userId;
        payload.nonce = nonce;
        payload.obtainedAt = obtainedAt;
        payload.expiresAt = expiresAt;
        payload.invalidated = invalidated;
        payload.correlationId = EncodingUtil.convertToHex(Crypto.generateAesKey(128));
        payload.validate();
        if (expiresAt <= System.now()) { throw new NonceStoreException('NONCE_EXPIRED_WRITE'); }
        DPoPNonceWrite__e event = (DPoPNonceWrite__e) DPoPNonceWrite__e.SObjectType.newSObject(null, true);
        String encrypted = DPoPCrypto.seal(payload);
        // UTF-8 size, not just Apex character count, determines ciphertext capacity.
        // Reject before enqueueing so callers do not receive unusable acceptance receipts.
        if (encrypted.length() > DPoPConfig.MAX_ENVELOPE_LENGTH) {
            throw new NonceStoreException('NONCE_PAYLOAD_TOO_LARGE');
        }
        event.Envelope__c = encrypted;
        event.CorrelationId__c = payload.correlationId;
        Database.SaveResult result = EventBus.publish(event,
            new DPoPNoncePublishCallback(event.EventUuid, payload.correlationId));
        if (!result.isSuccess()) { throw new NonceStoreException('NONCE_PUBLICATION_REJECTED:' + payload.correlationId); }
        return new NonceWriteResult(payload.correlationId);
    }
}
