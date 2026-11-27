/**
 * @description Narrow privileged storage boundary. Public API permissions are checked
 *              before reads; writes accept only authenticated internal event payloads.
 *              A single lock row serializes writers and cleanup, including first insert.
 */
public without sharing class DPoPNonceData {
    /**
     * @description Reads and authenticates current state in system mode after public API permission checks; performs no DML.
     * @param context Validated canonical nonce context; must not be null.
     * @param scope Explicit USER or SHARED storage scope.
     * @param userId Source-org User ID for user scope; null for shared scope.
     * @return Current nonce snapshot, or null when missing, expired or invalidated.
     * @throws NonceStoreException If context is null, setup is missing, or stored payload authentication/context validation fails.
     */
    public static NonceValue read(NonceContext context, String scope, String userId) {
        if (context == null) { throw new NonceStoreException('NONCE_INVALID_CONTEXT'); }
        String name = DPoPConfig.recordName(context.getKey(), scope, userId);
        // Explicit SOQL also avoids stale getInstance() values after event delivery
        // or multiple updates in one transaction. Authorization stays in NonceStore.
        List<DPoPNonceStore__c> records = [SELECT ExpiresAt__c, Envelope01__c, Envelope02__c,
            Envelope03__c, Envelope04__c, Envelope05__c, Envelope06__c, Envelope07__c, Envelope08__c
            FROM DPoPNonceStore__c WHERE Name = :name WITH SYSTEM_MODE LIMIT 1];
        DPoPNonceStore__c record = records.isEmpty() ? null : records[0];
        if (record == null || record.ExpiresAt__c <= System.now()) { return null; }
        String encrypted = '';
        for (Integer i = 1; i <= 8; i++) {
            String part = (String) record.get('Envelope0' + i + '__c');
            if (part != null) { encrypted += part; }
        }
        DPoPEnvelope payload = DPoPCrypto.open(encrypted);
        if (payload.getRecordName() != name || payload.contextHash != context.getKey() ||
            payload.scope != scope || payload.userId != userId) {
            throw new NonceStoreException('NONCE_INVALID_STORED_CONTEXT');
        }
        return payload.invalidated || payload.expiresAt <= System.now() ? null :
            new NonceValue(payload.nonce, payload.obtainedAt, payload.expiresAt);
    }

    /**
     * @description Acquires the singleton storage row lock to serialize persistence and cleanup.
     * @throws NonceStoreException If the singleton storage lock has not been initialized.
     */
    public static void lockStore() {
        List<DPoPNonceLock__c> locks = [SELECT Id FROM DPoPNonceLock__c
            WHERE Name = 'NonceStore' WITH SYSTEM_MODE LIMIT 1 FOR UPDATE];
        if (locks.isEmpty()) { throw new NonceStoreException('NONCE_SETUP_REQUIRED'); }
    }

    /**
     * @description Persists only the newest authenticated payloads under the shared lock using system-mode DML.
     * @param payloads Validated authenticated envelopes from the trusted event handler.
     * @throws NonceStoreException If the lock is missing, key setup is unavailable, or an encrypted payload exceeds storage bounds.
     */
    public static void persist(List<DPoPEnvelope> payloads) {
        if (payloads.isEmpty()) { return; }
        lockStore();
        Map<String,DPoPEnvelope> newest = new Map<String,DPoPEnvelope>();
        for (DPoPEnvelope payload : payloads) {
            String name = payload.getRecordName();
            if (payload.isNewerThan(newest.get(name))) { newest.put(name, payload); }
        }
        Set<String> names = newest.keySet();
        Map<String,DPoPNonceStore__c> existing = new Map<String,DPoPNonceStore__c>();
        // Use fresh SOQL under the lock, never custom-setting cache for ordering decisions.
        for (DPoPNonceStore__c record : [SELECT Id, Name, ObtainedAtMillis__c, Version__c, Invalidated__c
            FROM DPoPNonceStore__c WHERE Name IN :names WITH SYSTEM_MODE]) {
            existing.put(record.Name, record);
        }
        List<DPoPNonceStore__c> changes = new List<DPoPNonceStore__c>();
        for (String name : names) {
            DPoPEnvelope payload = newest.get(name);
            DPoPNonceStore__c previous = existing.get(name);
            if (previous != null) {
                DPoPEnvelope previousVersion = new DPoPEnvelope();
                // Salesforce DateTime fields can lose sub-second precision. Ordering
                // must preserve the acquisition millisecond used in the signed event.
                previousVersion.obtainedAt = Datetime.newInstance(previous.ObtainedAtMillis__c.longValue());
                previousVersion.correlationId = previous.Version__c;
                previousVersion.invalidated = previous.Invalidated__c;
                if (!payload.isNewerThan(previousVersion)) { continue; }
            }
            String encrypted = DPoPCrypto.seal(payload);
            if (encrypted.length() > DPoPConfig.MAX_ENVELOPE_LENGTH) { throw new NonceStoreException('NONCE_PAYLOAD_TOO_LARGE'); }
            DPoPNonceStore__c record = new DPoPNonceStore__c(Name = name,
                Id = previous?.Id, ObtainedAt__c = payload.obtainedAt,
                ObtainedAtMillis__c = payload.obtainedAt.getTime(),
                ExpiresAt__c = payload.expiresAt, Version__c = payload.correlationId,
                Invalidated__c = payload.invalidated);
            for (Integer i = 0; i < 8; i++) {
                Integer start = i * 255;
                record.put('Envelope0' + (i + 1) + '__c', start < encrypted.length() ?
                    encrypted.substring(start, Math.min(start + 255, encrypted.length())) : '');
            }
            changes.add(record);
        }
        upsert as system changes;
    }
}
