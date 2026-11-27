/**
 * @description Immutable identity shared by nonce writers and readers.
 *              User scope is added internally; it cannot be selected by a reader.
 */
global with sharing class NonceContext {
    private final String contextHash;

    /**
     * @description Builds immutable context identity from five required components; normalizes only the HTTPS origin.
     * @param prefix Stable integration identifier; case-sensitive, nonblank and at most 512 characters.
     * @param provider Stable Auth Provider/configuration identifier; case-sensitive, nonblank and at most 512 characters.
     * @param clientId OAuth client/application ID, not the client secret; nonblank and at most 512 characters.
     * @param origin HTTPS authorization-server origin with no credentials, resource path, query or fragment.
     * @param keyThumbprint Public-key thumbprint identifying the signing key; nonblank and at most 512 characters.
     * @throws NonceStoreException If any context component or HTTPS origin is invalid.
     */
    global NonceContext(String prefix, String provider, String clientId, String origin, String keyThumbprint) {
        for (String value : new List<String>{prefix, provider, clientId, origin, keyThumbprint}) {
            if (String.isBlank(value) || value.length() > 512) {
                throw new NonceStoreException('NONCE_INVALID_CONTEXT');
            }
        }
        // An origin has no resource path. Normalization must match on both sides.
        Url parsed;
        try {
            parsed = new Url(origin);
        } catch (Exception e) {
            throw new NonceStoreException('NONCE_INVALID_ORIGIN');
        }
        if (parsed.getProtocol() != 'https' || String.isBlank(parsed.getHost()) ||
            String.isNotBlank(parsed.getUserInfo()) || String.isNotBlank(parsed.getQuery()) ||
            String.isNotBlank(parsed.getRef()) ||
            (String.isNotBlank(parsed.getPath()) && parsed.getPath() != '/')) {
            throw new NonceStoreException('NONCE_INVALID_ORIGIN');
        }
        String normalized = 'https://' + parsed.getHost().toLowerCase();
        if (parsed.getPort() != -1 && parsed.getPort() != 443) {
            normalized += ':' + parsed.getPort();
        }
        // JSON arrays preserve boundaries even when identifiers contain delimiters.
        contextHash = DPoPConfig.digest(JSON.serialize(new List<String>{
            'v1', prefix, provider, clientId, normalized, keyThumbprint
        }));
    }

    /**
     * @description Returns the SHA-256 hexadecimal context identity; scope, user and org are added by storage.
     * @return 64-character lowercase hexadecimal context hash.
     */
    global String getKey() {
        return contextHash;
    }
}
