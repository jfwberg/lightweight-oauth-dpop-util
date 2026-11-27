/**
 * @description Nonce/challenge inspection shared by token and resource callers. No HTTP execution.
 */
global with sharing class DPoPResponse {
    /**
     * @description Reads the opaque DPoP-Nonce header without trimming it; accepts a null response.
     * @param response HTTP response to inspect; may be null.
     * @return Opaque nonce header, or null when absent or the response is null.
     */
    global static String nonce(HttpResponse response) {
        return response == null ? null : response.getHeader('DPoP-Nonce');
    }

    /**
     * @description Detects use_dpop_nonce in a 400/401 challenge header or JSON error, even without a nonce header.
     * @param response HTTP response to inspect; may be null.
     * @return True for a recognized 400/401 nonce challenge; false otherwise.
     */
    global static Boolean isNonceChallenge(HttpResponse response) {
        if (response == null || (response.getStatusCode() != 400 && response.getStatusCode() != 401)) { return false; }
        String challenge = response.getHeader('WWW-Authenticate');
        if (challenge != null && Pattern.compile('(?i)error\\s*=\\s*"use_dpop_nonce"').matcher(challenge).find()) { return true; }
        try {
            Map<String,Object> body = (Map<String,Object>) JSON.deserializeUntyped(response.getBody());
            return body != null && body.get('error') == 'use_dpop_nonce';
        } catch (Exception e) { return false; }
    }
}
