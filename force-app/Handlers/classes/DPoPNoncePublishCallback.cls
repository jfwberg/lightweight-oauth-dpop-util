/**
 * @description Records asynchronous event-bus delivery failures without nonce values.
 */
public without sharing class DPoPNoncePublishCallback implements EventBus.EventPublishFailureCallback {
    private final String eventUuid;
    private final String correlationId;

    /**
     * @description Captures the event UUID and safe correlation ID for asynchronous failure reporting.
     * @param eventUuid UUID of the published platform event.
     * @param correlationId Safe 32-character lowercase hexadecimal publication identifier.
     */
    public DPoPNoncePublishCallback(String eventUuid, String correlationId) {
        this.eventUuid = eventUuid;
        this.correlationId = correlationId;
    }

    /**
     * @description Records delivery failure for the captured event without exposing nonce values.
     * @param result Platform event publication failure details.
     */
    public void onFailure(EventBus.FailureResult result) {
        recordFailures(result.getEventUuids());
    }

    /**
     * @description Writes a safe diagnostic only when the captured event UUID is in the failed set.
     * @param failedUuids Event UUIDs reported as failed by the event bus.
     */
    @TestVisible
    private void recordFailures(List<String> failedUuids) {
        if (failedUuids.contains(eventUuid)) {
            insert as system new DPoPNonceFailure__c(Code__c = 'NONCE_EVENT_DELIVERY_FAILED', CorrelationId__c = correlationId);
        }
    }
}
