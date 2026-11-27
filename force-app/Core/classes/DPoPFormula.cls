/**
 * @description Internal Named Credential formula builder using a trusted native proof.
 *              Fixed JSON is encoded in Apex. The formula only inserts the stored token
 *              hash and signs; no literal closing JSON brace enters the merge parser.
 */
public with sharing class DPoPFormula {
    /**
     * @description Builds a stored-token ath/signature formula from a trusted native RSA proof and enforces header/formula size limits.
     * @param nativeProof Trusted locally generated compact RSA/RS256 proof.
     * @param certificateName Certificate unique name in Certificate and Key Management.
     * @return Bounded RSA/RS256 Named Credential proof formula.
     * @throws NonceStoreException If the proof structure, RSA/RS256 algorithm or formula/header size is unsupported.
     */
    public static String build(String nativeProof, String certificateName) {
        List<String> parts = nativeProof.split('\\.');
        if (parts.size() != 3) { throw new NonceStoreException('DPOP_INVALID_PROOF'); }
        Map<String,Object> header = (Map<String,Object>) JSON.deserializeUntyped(DPoPEncoding.decode(parts[0]).toString());
        if (header.get('alg') != 'RS256' ||
            ((Map<String,Object>) header.get('jwk'))?.get('kty') != 'RSA') {
            throw new NonceStoreException('DPOP_FORMULA_ALGORITHM_UNSUPPORTED');
        }
        Map<String,Object> claims = (Map<String,Object>) JSON.deserializeUntyped(DPoPEncoding.decode(parts[1]).toString());
        claims.remove('ath');
        String json = JSON.serialize(claims);
        String prefix = json.substring(0, json.length() - 1) + ',"ath":"';
        // Each preceding Base64 chunk must end on a three-byte boundary. JSON
        // whitespace changes no claims and works even with UTF-8 nonce values.
        while (Math.mod(Blob.valueOf(prefix).size(), 3) != 0) { prefix = '{ ' + prefix.substring(1); }
        String hash = urlEncodeExpression('BASE64ENCODE(HASH(\'SHA-256\', BLOB($Credential.OAuthToken)))');
        // 43 characters of ath + closing quote + space = 45 bytes (60 Base64 characters).
        String middle = urlEncodeExpression('BASE64ENCODE(BLOB(' + hash + ' & \'" \'))');
        String encodedPrefix = DPoPEncoding.encode(Blob.valueOf(prefix));
        String payload = '\'' + encodedPrefix + '\' & ' + middle + ' & \'fQ\'';
        String signingInput = '\'' + parts[0] + '.\' & ' + payload;
        String signature = urlEncodeExpression('BASE64ENCODE(SIGN_WITH_CERTIFICATE(\'RSA-SHA256\', BLOB(' +
            signingInput + '), \'' + certificateName + '\'))');
        String formula = '{!' + signingInput + ' & \'.\' & ' + signature + '}';
        Integer expectedLength = parts[0].length() + 1 + encodedPrefix.length() + 60 + 2 + 1 + parts[2].length();
        // Salesforce can silently truncate evaluated headers: reject before sending.
        if (expectedLength > 1300 || formula.length() > 3900) {
            throw new NonceStoreException('DPOP_FORMULA_TOO_LARGE');
        }
        return formula;
    }

    /**
     * @description Wraps a formula expression with unpadded Base64url substitutions.
     * @param expression Formula expression producing standard Base64 text.
     * @return Formula expression producing unpadded Base64url.
     */
    private static String urlEncodeExpression(String expression) {
        return 'SUBSTITUTE(SUBSTITUTE(SUBSTITUTE(' + expression +
            ', \'+\', \'-\'), \'/\', \'_\'), \'=\', \'\')';
    }
}
