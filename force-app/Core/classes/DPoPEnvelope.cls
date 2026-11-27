/**
 * @description Complete authenticated event payload. Scope, owner and timestamps
 *              travel inside encryption so subscribers cannot be tricked by metadata edits.
 */
public with sharing class DPoPEnvelope {
    public String orgId;
    public String contextHash;
    public String scope;
    public String userId;
    public String nonce;
    public Datetime obtainedAt;
    public Datetime expiresAt;
    public String correlationId;
    public Boolean invalidated;

    /**
     * @description Enforces source org, identity, scope, nonce and timestamp bounds before accepting a payload.
     * @throws NonceStoreException If org, context, principal, nonce or timestamp bounds are invalid.
     */
    public void validate() {
        if (orgId != UserInfo.getOrganizationId() || String.isBlank(contextHash) ||
            !Pattern.matches('[a-f0-9]{64}', contextHash) ||
            !new Set<String>{DPoPConfig.USER_SCOPE, DPoPConfig.SHARED_SCOPE}.contains(scope) ||
            String.isBlank(correlationId) || !Pattern.matches('[a-f0-9]{32}', correlationId) ||
            obtainedAt == null || expiresAt == null || obtainedAt > System.now().addMinutes(5) ||
            expiresAt <= obtainedAt || expiresAt > obtainedAt.addHours(DPoPConfig.MAX_TTL_HOURS) ||
            invalidated == null) {
            throw new NonceStoreException('NONCE_INVALID_PAYLOAD');
        }
        if (scope == DPoPConfig.USER_SCOPE) {
            DPoPConfig.validateUser(userId);
        } else if (userId != null) {
            throw new NonceStoreException('NONCE_INVALID_PAYLOAD');
        }
        if (!invalidated && (String.isBlank(nonce) || nonce.length() > DPoPConfig.MAX_NONCE_LENGTH)) {
            throw new NonceStoreException('NONCE_INVALID_VALUE');
        }
        if (invalidated && nonce != null) {
            throw new NonceStoreException('NONCE_INVALID_PAYLOAD');
        }
    }

    /**
     * @description Derives the org/principal-scoped protected storage name.
     * @return Scoped protected storage record name.
     */
    public String getRecordName() {
        return DPoPConfig.recordName(contextHash, scope, userId);
    }

    /**
     * @description Orders by acquisition milliseconds, then invalidation precedence, then correlation ID.
     * @param previous Prior payload version, or null if no version exists.
     * @return True when this payload wins the deterministic ordering comparison.
     */
    public Boolean isNewerThan(DPoPEnvelope previous) {
        return previous == null || obtainedAt > previous.obtainedAt ||
            (obtainedAt == previous.obtainedAt &&
             (invalidated && !previous.invalidated ||
              invalidated == previous.invalidated && correlationId.compareTo(previous.correlationId) > 0));
    }
}
