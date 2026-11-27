/**
 * @description Request-specific proofs without HTTP execution or token acquisition.
 *              Named Credential formulas keep the stored OAuth token out of Apex.
 *              Build a new proof/formula for every attempt, including retries.
 */
global with sharing class DPoPProof {
    @TestVisible private static String testNativeProof;

    /**
     * @description Builds a fresh native token-endpoint proof without an ath claim.
     * @param method HTTP method consisting of letters; converted to uppercase for native generation.
     * @param uri Absolute HTTPS request URL; query and fragment are excluded from htu.
     * @param certificateName Certificate unique name in Certificate and Key Management.
     * @param nonce Optional opaque server challenge nonce; null when no nonce is available.
     * @return Fresh compact DPoP JWT.
     * @throws NonceStoreException If the HTTP method, HTTPS URI or certificate name is invalid.
     */
    global static String token(String method, String uri, String certificateName, String nonce) {
        return generate(method, uri, certificateName, nonce, null);
    }

    /**
     * @description Builds a fresh native resource proof bound to a nonblank plaintext access token.
     * @param method HTTP method consisting of letters; converted to uppercase for native generation.
     * @param uri Absolute HTTPS request URL; query and fragment are excluded from htu.
     * @param certificateName Certificate unique name in Certificate and Key Management.
     * @param nonce Optional opaque server challenge nonce; null when no nonce is available.
     * @param accessToken Nonblank plaintext access token to bind through the ath claim.
     * @return Fresh compact DPoP JWT including ath.
     * @throws NonceStoreException If the access token is blank or request inputs are invalid.
     */
    global static String resource(String method, String uri, String certificateName, String nonce, String accessToken) {
        if (String.isBlank(accessToken)) { throw new NonceStoreException('DPOP_TOKEN_REQUIRED'); }
        return generate(method, uri, certificateName, nonce, accessToken);
    }

    /**
     * @description Builds an RSA/RS256 header formula that hashes the stored token and signs at execution; regenerate for every attempt.
     * @param method HTTP method consisting of letters; converted to uppercase for native generation.
     * @param uri Absolute HTTPS request URL; query and fragment are excluded from htu.
     * @param certificateName Certificate unique name in Certificate and Key Management.
     * @param nonce Optional opaque server challenge nonce; null when no nonce is available.
     * @return DPoP header formula for Named Credential evaluation.
     * @throws NonceStoreException If request inputs are invalid or the formula algorithm/header size is unsupported.
     */
    global static String forNamedCredential(String method, String uri, String certificateName, String nonce) {
        String proof = token(method, uri, certificateName, nonce);
        return DPoPFormula.build(proof, certificateName);
    }

    /**
     * @description Returns the DPoP authorization header formula for the stored Named Credential token.
     * @return Authorization header formula with the DPoP scheme.
     */
    global static String authorizationFormula() {
        return 'DPoP {!$Credential.OAuthToken}';
    }

    /**
     * @description Validates an absolute HTTPS target and removes query/fragment while preserving path encoding.
     * @param uri Absolute HTTPS request URL; query and fragment are excluded from htu.
     * @return Validated HTTPS URI without query or fragment.
     * @throws NonceStoreException If the URI is blank, malformed, non-HTTPS, contains credentials or surrounding whitespace.
     */
    global static String targetUri(String uri) {
        if (String.isBlank(uri) || uri != uri.trim()) { throw new NonceStoreException('DPOP_INVALID_URI'); }
        try {
            Url parsed = new Url(uri);
            if (parsed.getProtocol() != 'https' || String.isBlank(parsed.getHost()) || String.isNotBlank(parsed.getUserInfo())) {
                throw new NonceStoreException('DPOP_INVALID_URI');
            }
        } catch (Exception e) { throw new NonceStoreException('DPOP_INVALID_URI'); }
        return uri.substringBefore('#').substringBefore('?');
    }

    /**
     * @description Validates method, certificate name and target before delegating proof generation to Auth.JWTUtil.
     * @param method HTTP method consisting of letters; converted to uppercase for native generation.
     * @param uri Absolute HTTPS request URL; query and fragment are excluded from htu.
     * @param certificateName Certificate unique name in Certificate and Key Management.
     * @param nonce Optional opaque server challenge nonce; null when no nonce is available.
     * @param token Plaintext access token; null for a token-endpoint proof.
     * @return Fresh native compact DPoP JWT.
     * @throws NonceStoreException If the HTTP method, HTTPS URI or certificate name is invalid.
     */
    private static String generate(String method, String uri, String certificateName, String nonce, String token) {
        if (String.isBlank(method) || !Pattern.matches('[A-Za-z]+', method)) {
            throw new NonceStoreException('DPOP_INVALID_METHOD');
        }
        // Certificate unique names cannot contain formula quotes/operators.
        if (String.isBlank(certificateName) || certificateName.length() > 80 ||
            !Pattern.matches('[A-Za-z][A-Za-z0-9_]*', certificateName)) {
            throw new NonceStoreException('DPOP_INVALID_CERTIFICATE_NAME');
        }
        String target = targetUri(uri);
        if (Test.isRunningTest() && testNativeProof != null) { return testNativeProof; }
        return Auth.JWTUtil.generateDPoPProofForToken(method.toUpperCase(), target, certificateName, nonce, token);
    }
}
