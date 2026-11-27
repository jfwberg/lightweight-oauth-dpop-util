/**
 * @description Shared RFC 4648 Base64url encoding and RFC 9449 access-token hashing.
 */
global with sharing class DPoPEncoding {
    /**
     * @description Encodes binary data as unpadded RFC 4648 Base64url.
     * @param value Binary input; must not be null.
     * @return Unpadded Base64url text.
     * @throws NonceStoreException If binary input is null.
     */
    global static String encode(Blob value) {
        if (value == null) { throw new NonceStoreException('DPOP_INVALID_ENCODING_INPUT'); }
        return EncodingUtil.base64Encode(value).replace('+', '-').replace('/', '_').replace('=', '');
    }

    /**
     * @description Decodes unpadded Base64url; rejects invalid characters and lengths.
     * @param value Unpadded Base64url input; must not be null.
     * @return Decoded binary data.
     * @throws NonceStoreException If input is null or has invalid Base64url characters/length.
     */
    global static Blob decode(String value) {
        if (value == null || !Pattern.matches('[A-Za-z0-9_-]*', value) || Math.mod(value.length(), 4) == 1) {
            throw new NonceStoreException('DPOP_INVALID_ENCODING_INPUT');
        }
        String padded = value.replace('-', '+').replace('_', '/');
        while (Math.mod(padded.length(), 4) != 0) { padded += '='; }
        return EncodingUtil.base64Decode(padded);
    }

    /**
     * @description Computes the SHA-256 Base64url ath claim for a nonblank plaintext access token.
     * @param token Plaintext access token; null for a token-endpoint proof.
     * @return Unpadded Base64url SHA-256 token hash.
     * @throws NonceStoreException If the access token is blank.
     */
    global static String hashToken(String token) {
        if (String.isBlank(token)) { throw new NonceStoreException('DPOP_TOKEN_REQUIRED'); }
        return encode(Crypto.generateDigest('SHA-256', Blob.valueOf(token)));
    }
}
