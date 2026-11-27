/**
 * @description Read-only nonce data. Plaintext is excluded from automatic serialization.
 */
global with sharing class NonceValue {
    private final transient String nonce;
    private final Datetime obtainedAt;
    private final Datetime expiresAt;

    /**
     * @description Constructs a read-only nonce snapshot; the plaintext field is transient.
     * @param nonce Opaque server nonce; value writes require a nonblank value of at most 512 characters, never trimmed.
     * @param obtainedAt Nonce acquisition time, not event delivery time; at most five minutes in the future.
     * @param expiresAt Explicit expiry after acquisition and at most 24 hours later; use server lifetime minus a safety margin.
     */
    public NonceValue(String nonce, Datetime obtainedAt, Datetime expiresAt) {
        this.nonce = nonce;
        this.obtainedAt = obtainedAt;
        this.expiresAt = expiresAt;
    }

    /**
     * @description Returns the opaque plaintext nonce; callers must avoid logging it.
     * @return Opaque plaintext nonce.
     */
    global String getNonce() { return nonce; }
    /**
     * @description Returns the acquisition timestamp supplied by the publisher.
     * @return Publisher-supplied acquisition time.
     */
    global Datetime getObtainedAt() { return obtainedAt; }
    /**
     * @description Returns the expiry timestamp enforced by readers.
     * @return Nonce expiry time.
     */
    global Datetime getExpiresAt() { return expiresAt; }
}
