/**
 * @description Internal constants, identity construction, and per-operation authorization.
 */
public with sharing class DPoPConfig {
    public static final Integer MAX_NONCE_LENGTH = 512;
    public static final Integer MAX_ENVELOPE_LENGTH = 2040;
    public static final Integer MAX_TTL_HOURS = 24;
    public static final String USER_SCOPE = 'USER';
    public static final String SHARED_SCOPE = 'SHARED';
    @TestVisible private static Set<String> testPermissions;

    /**
     * @description Checks the custom permission on each operation; test overrides apply only during tests.
     * @param name Package custom permission API name.
     * @throws NonceStoreException If the named custom permission is denied.
     */
    public static void requirePermission(String name) {
        Boolean allowed = Test.isRunningTest() && testPermissions != null ?
            testPermissions.contains(name) : FeatureManagement.checkPermission(name);
        if (!allowed) {
            throw new NonceStoreException('NONCE_PERMISSION_DENIED:' + name);
        }
    }

    /**
     * @description Hashes a UTF-8 string using SHA-256 and returns lowercase hexadecimal.
     * @param value Input to hash or validate.
     * @return Lowercase hexadecimal SHA-256 digest.
     */
    public static String digest(String value) {
        return EncodingUtil.convertToHex(Crypto.generateDigest('SHA-256', Blob.valueOf(value)));
    }

    /**
     * @description Derives the running package namespace without hardcoding a prefix.
     * @return Running namespace, or null in an unnamespaced org.
     */
    public static String namespacePrefix() {
        String className = String.valueOf(DPoPConfig.class);
        return className.contains('.') ? className.substringBefore('.') : null;
    }

    /**
     * @description Hashes version, source org, context, scope and user to a 38-character storage name.
     * @param contextHash SHA-256 hexadecimal canonical context identity.
     * @param scope Explicit USER or SHARED storage scope.
     * @param userId Source-org User ID for user scope; null for shared scope.
     * @return 38-character scoped storage record name.
     */
    public static String recordName(String contextHash, String scope, String userId) {
        // Protected custom-setting names are bounded. 152 hash bits retain ample entropy.
        return digest(JSON.serialize(new List<String>{
            'v1', UserInfo.getOrganizationId(), contextHash, scope, userId
        })).substring(0, 38);
    }

    /**
     * @description Validates that an ID identifies the User sObject type; does not query user existence.
     * @param userId Source-org User ID for user scope; null for shared scope.
     * @throws NonceStoreException If the supplied ID is malformed or is not a User ID.
     */
    public static void validateUser(String userId) {
        try {
            Id userRecordId = Id.valueOf(userId);
            if (userRecordId.getSObjectType() != User.SObjectType) {
                throw new NonceStoreException('NONCE_INVALID_USER');
            }
        } catch (Exception e) {
            throw new NonceStoreException('NONCE_INVALID_USER');
        }
    }
}
