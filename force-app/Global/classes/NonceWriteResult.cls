/**
 * @description Event acceptance receipt. Acceptance is not a persistence guarantee.
 */
global with sharing class NonceWriteResult {
    private final String correlationId;

    /**
     * @description Constructs a receipt after event publication is accepted.
     * @param correlationId Safe 32-character lowercase hexadecimal publication identifier.
     */
    public NonceWriteResult(String correlationId) { this.correlationId = correlationId; }
    /**
     * @description Returns the safe identifier used to correlate publication diagnostics.
     * @return Safe publication correlation ID.
     */
    global String getCorrelationId() { return correlationId; }
    /**
     * @description Reports publication acceptance only; does not guarantee subscriber persistence.
     * @return True because this receipt exists only after publication acceptance.
     */
    global Boolean isAccepted() { return true; }
}
