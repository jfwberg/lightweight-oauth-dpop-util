/**
 * @description Formula limits, request binding, hashing, key extraction and challenge semantics.
 */
@IsTest
private class DPoPUtilityTest {
    /**
     * @description Builds a synthetic proof to test formula construction without certificate signing.
     * @param algorithm JWT algorithm to include in the synthetic proof.
     * @param nonce Opaque server nonce; optional for proof generation, required for value writes and never trimmed.
     * @param signatureLength Synthetic signature length used to exercise size limits.
     * @return Synthetic compact proof for unit tests.
     */
    private static String nativeProof(String algorithm, String nonce, Integer signatureLength) {
        Map<String,Object> claims = new Map<String,Object>{'htm' => 'GET', 'htu' => 'https://example.com/api',
            'jti' => 'unique-native-id', 'iat' => 1795537190};
        if (nonce != null) { claims.put('nonce', nonce); }
        return DPoPEncoding.encode(Blob.valueOf(JSON.serialize(new Map<String,Object>{
            'typ' => 'dpop+jwt', 'alg' => algorithm,
            'jwk' => new Map<String,Object>{'kty' => 'RSA', 'e' => 'AQAB', 'n' => 'abc'}
        }))) + '.' + DPoPEncoding.encode(Blob.valueOf(JSON.serialize(claims))) + '.' + 'x'.repeat(signatureLength);
    }

    /**
     * @description Verifies encoding and token hash.
     */
    @IsTest
    static void testEncodingAndTokenHash() {
        for (String text : new List<String>{'', 'hello', 'Scotland! 界', '+/='}) {
            Assert.areEqual(text, DPoPEncoding.decode(DPoPEncoding.encode(Blob.valueOf(text))).toString());
        }
        // SHA-256 of the UTF-8 string abc, encoded as unpadded Base64url.
        Assert.areEqual('ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0', DPoPEncoding.hashToken('abc'));
        for (String invalid : new List<String>{null, 'a', 'abc=', '++//'}) {
            try { DPoPEncoding.decode(invalid); Assert.fail('Invalid Base64url accepted'); }
            catch (NonceStoreException e) { Assert.areEqual('DPOP_INVALID_ENCODING_INPUT', e.getMessage()); }
        }
        try { DPoPEncoding.encode(null); Assert.fail('Null binary accepted'); }
        catch (NonceStoreException e) { Assert.areEqual('DPOP_INVALID_ENCODING_INPUT', e.getMessage()); }
        try { DPoPEncoding.hashToken(' '); Assert.fail('Missing token accepted'); }
        catch (NonceStoreException e) { Assert.areEqual('DPOP_TOKEN_REQUIRED', e.getMessage()); }
    }

    /**
     * @description Verifies formula and certificate identity.
     */
    @IsTest
    static void testFormulaAndCertificateIdentity() {
        String proof = nativeProof('RS256', 'opaque-nonce', 342);
        DPoPProof.testNativeProof = proof;
        String formula = DPoPProof.forNamedCredential('get', 'https://example.com/api?query=1#fragment', 'smallCert', 'opaque-nonce');
        Assert.isTrue(formula.contains('$Credential.OAuthToken'));
        Assert.isTrue(formula.contains('SIGN_WITH_CERTIFICATE(\'RSA-SHA256\''));
        Assert.isTrue(formula.startsWith('{!') && formula.endsWith('}'));
        Assert.isFalse(formula.substring(2, formula.length() - 1).contains('}'), 'No literal JSON braces in formula');
        Assert.areEqual('DPoP {!$Credential.OAuthToken}', DPoPProof.authorizationFormula());
        Assert.areEqual(proof, DPoPProof.token('POST', 'https://example.com/token', 'smallCert', null));
        Assert.areEqual(proof, DPoPProof.resource('GET', 'https://example.com/api', 'smallCert', 'nonce', 'token'));
        Assert.areEqual(DPoPKey.thumbprintFromProof(proof), DPoPKey.thumbprintFromCertificate('smallCert'));
        String second = nativeProof('RS256', 'changed-nonce', 342);
        DPoPProof.testNativeProof = second;
        Assert.areNotEqual(formula, DPoPProof.forNamedCredential('GET', 'https://example.com/api', 'smallCert', 'changed-nonce'));
        try { DPoPProof.resource('GET', 'https://example.com', 'smallCert', null, null); Assert.fail('Token required'); }
        catch (NonceStoreException e) { Assert.areEqual('DPOP_TOKEN_REQUIRED', e.getMessage()); }
    }

    /**
     * @description Verifies input validation and formula bounds.
     */
    @IsTest
    static void testInputValidationAndFormulaBounds() {
        DPoPProof.testNativeProof = nativeProof('RS256', null, 342);
        Assert.areEqual('https://example.com/a%20b', DPoPProof.targetUri('https://example.com/a%20b?x=1#f'));
        for (String uri : new List<String>{null, 'http://example.com', 'https://user:password@example.com', ' invalid '}) {
            try { DPoPProof.targetUri(uri); Assert.fail('Invalid URI accepted'); }
            catch (NonceStoreException e) { Assert.areEqual('DPOP_INVALID_URI', e.getMessage()); }
        }
        try { DPoPProof.token('GET\n', 'https://example.com', 'smallCert', null); Assert.fail('Invalid method'); }
        catch (NonceStoreException e) { Assert.areEqual('DPOP_INVALID_METHOD', e.getMessage()); }
        try { DPoPProof.token('GET', 'https://example.com', 'cert\'injection', null); Assert.fail('Invalid certificate'); }
        catch (NonceStoreException e) { Assert.areEqual('DPOP_INVALID_CERTIFICATE_NAME', e.getMessage()); }
        try { DPoPFormula.build('invalid', 'smallCert'); Assert.fail('Invalid proof'); }
        catch (NonceStoreException e) { Assert.areEqual('DPOP_INVALID_PROOF', e.getMessage()); }
        try { DPoPFormula.build(nativeProof('ES256', null, 86), 'cert'); Assert.fail('Unverified algorithm'); }
        catch (NonceStoreException e) { Assert.areEqual('DPOP_FORMULA_ALGORITHM_UNSUPPORTED', e.getMessage()); }
        try { DPoPFormula.build(nativeProof('RS256', 'n'.repeat(1000), 683), 'cert'); Assert.fail('Truncated proof'); }
        catch (NonceStoreException e) { Assert.areEqual('DPOP_FORMULA_TOO_LARGE', e.getMessage()); }
    }

    /**
     * @description Verifies nonce challenges.
     */
    @IsTest
    static void testNonceChallenges() {
        Assert.isFalse(DPoPResponse.isNonceChallenge(null));
        Assert.isNull(DPoPResponse.nonce(null));
        HttpResponse response = new HttpResponse();
        response.setStatusCode(400);
        response.setBody('{"error":"use_dpop_nonce"}');
        Assert.isTrue(DPoPResponse.isNonceChallenge(response), 'Missing header is still an identifiable challenge');
        response.setHeader('DPoP-Nonce', 'opaque');
        Assert.areEqual('opaque', DPoPResponse.nonce(response));
        response.setStatusCode(401);
        response.setBody('not-json');
        response.setHeader('WWW-Authenticate', 'DPoP error = "use_dpop_nonce"');
        Assert.isTrue(DPoPResponse.isNonceChallenge(response));
        response.setHeader('WWW-Authenticate', 'Token');
        Assert.isFalse(DPoPResponse.isNonceChallenge(response));
        response.setBody('[{"message":"INVALID_AUTH_HEADER"}]');
        Assert.isFalse(DPoPResponse.isNonceChallenge(response));
        response.setBody('{"error":"invalid_grant","description":"use_dpop_nonce"}');
        Assert.isFalse(DPoPResponse.isNonceChallenge(response), 'Do not substring-match arbitrary body text');
        response.setStatusCode(200);
        response.setBody('{"error":"use_dpop_nonce"}');
        Assert.isFalse(DPoPResponse.isNonceChallenge(response));
    }
}
