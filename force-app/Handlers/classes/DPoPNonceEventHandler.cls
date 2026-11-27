/**
 * @description Verifies every event before persistence; never trusts event owner fields.
 */
public with sharing class DPoPNonceEventHandler {
    /**
     * @description Authenticates each event, records safe invalid-envelope diagnostics and requests retry on persistence failure.
     * @param events Delivered batch of encrypted nonce-write events.
     * @throws EventBus.RetryableException If authenticated payload persistence fails and the batch must be retried.
     */
    public static void handle(List<DPoPNonceWrite__e> events) {
        List<DPoPEnvelope> payloads = new List<DPoPEnvelope>();
        List<DPoPNonceFailure__c> failures = new List<DPoPNonceFailure__c>();
        for (DPoPNonceWrite__e event : events) {
            try {
                DPoPEnvelope payload = DPoPCrypto.open(event.Envelope__c);
                if (payload.correlationId != event.CorrelationId__c) {
                    throw new NonceStoreException('NONCE_INVALID_ENVELOPE');
                }
                if (payload.expiresAt > System.now()) { payloads.add(payload); }
            } catch (Exception e) {
                // Safe codes only: never persist plaintext payloads or raw crypto exceptions.
                failures.add(new DPoPNonceFailure__c(Code__c = 'NONCE_INVALID_ENVELOPE',
                    CorrelationId__c = safeCorrelation(event.CorrelationId__c)));
            }
        }
        try {
            DPoPNonceData.persist(payloads);
        } catch (Exception e) {
            // Salesforce retries the batch and surfaces exhausted failures on the subscription.
            throw new EventBus.RetryableException('NONCE_PERSISTENCE_RETRY');
        }
        if (!failures.isEmpty()) { insert as system failures; }
    }

    /**
     * @description Accepts only a 32-character lowercase hexadecimal correlation ID for diagnostics.
     * @param value Input to hash or validate.
     * @return Validated correlation ID, or null for invalid input.
     */
    public static String safeCorrelation(String value) {
        return value != null && Pattern.matches('[a-f0-9]{32}', value) ? value : null;
    }
}
