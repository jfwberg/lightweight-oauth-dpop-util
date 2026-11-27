/**
 * @description Encrypt-then-MAC with independent AES and HMAC keys.
 *              Read/publish paths never initialize keys or execute DML.
 */
public with sharing class DPoPCrypto {
    /**
     * @description Loads existing org-specific key configuration without creating keys or performing DML.
     * @return Existing configuration containing independent encryption and HMAC keys.
     * @throws NonceStoreException If current-org encryption or HMAC keys have not been initialized.
     */
    private static DPoPNonceSetup__c configuration() {
        DPoPNonceSetup__c config = DPoPNonceSetup__c.getInstance(UserInfo.getOrganizationId());
        if (config == null || String.isBlank(config.EncryptionKey__c) || String.isBlank(config.SigningKey__c)) {
            throw new NonceStoreException('NONCE_SETUP_REQUIRED');
        }
        return config;
    }

    /**
     * @description Encrypts the serialized payload with AES-256 and authenticates ciphertext with a separate HMAC key.
     * @param payload Internal nonce envelope to encrypt and authenticate.
     * @return Authenticated encrypted envelope.
     * @throws NonceStoreException If current-org key configuration is missing.
     */
    public static String seal(DPoPEnvelope payload) {
        DPoPNonceSetup__c config = configuration();
        Blob encrypted = Crypto.encryptWithManagedIV('AES256',
            EncodingUtil.base64Decode(config.EncryptionKey__c), Blob.valueOf(JSON.serialize(payload)));
        Blob mac = Crypto.generateMac('hmacSHA256', encrypted, EncodingUtil.base64Decode(config.SigningKey__c));
        return EncodingUtil.base64Encode(mac) + '.' + EncodingUtil.base64Encode(encrypted);
    }

    /**
     * @description Authenticates before decrypting, then validates the payload including source-org identity.
     * @param envelope Base64 HMAC and ciphertext separated by a period.
     * @return Authenticated and validated envelope.
     * @throws NonceStoreException If current-org keys are missing or envelope authentication/decryption/validation fails.
     */
    public static DPoPEnvelope open(String envelope) {
        DPoPNonceSetup__c config = configuration();
        try {
            List<String> parts = envelope.split('\\.');
            if (parts.size() != 2) { throw new NonceStoreException('NONCE_INVALID_ENVELOPE'); }
            Blob ciphertext = EncodingUtil.base64Decode(parts[1]);
            // Authentication is checked before decryption, preventing a CBC padding oracle.
            if (!Crypto.verifyHMac('hmacSHA256', ciphertext,
                EncodingUtil.base64Decode(config.SigningKey__c), EncodingUtil.base64Decode(parts[0]))) {
                throw new NonceStoreException('NONCE_INVALID_ENVELOPE');
            }
            DPoPEnvelope payload = (DPoPEnvelope) JSON.deserialize(
                Crypto.decryptWithManagedIV('AES256', EncodingUtil.base64Decode(config.EncryptionKey__c), ciphertext).toString(),
                DPoPEnvelope.class);
            payload.validate();
            return payload;
        } catch (Exception e) {
            throw new NonceStoreException('NONCE_INVALID_ENVELOPE');
        }
    }
}
