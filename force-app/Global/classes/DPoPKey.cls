/**
 * @description RFC 7638 public-key identity for matching token/resource nonce contexts.
 *              This extracts identity only; it does not validate a proof signature.
 */
global with sharing class DPoPKey {
    /**
     * @description Extracts an RSA/EC JWK identity from a proof header without verifying its signature.
     * @param proof Compact proof whose header supplies the public JWK; signature is not verified.
     * @return RFC 7638 Base64url key thumbprint.
     * @throws NonceStoreException If the proof header or its RSA/EC JWK cannot be read.
     */
    global static String thumbprintFromProof(String proof) {
        try {
            Map<String,Object> header = (Map<String,Object>) JSON.deserializeUntyped(
                DPoPEncoding.decode(proof.substringBefore('.')).toString());
            return thumbprint((Map<String,Object>) header.get('jwk'));
        } catch (Exception e) {
            throw new NonceStoreException('NONCE_INVALID_PUBLIC_KEY');
        }
    }

    /**
     * @description Derives the certificate key identity through a local native proof; performs no HTTP callout.
     * @param certificateName Certificate unique name in Certificate and Key Management.
     * @return RFC 7638 Base64url key thumbprint.
     * @throws NonceStoreException If certificate-name validation or proof-header extraction fails.
     */
    global static String thumbprintFromCertificate(String certificateName) {
        return thumbprintFromProof(DPoPProof.token('POST', 'https://localhost.invalid/', certificateName, null));
    }

    /**
     * @description Hashes only the required canonical RSA/EC JWK members according to RFC 7638.
     * @param jwk RSA or EC public JWK containing all required identity members.
     * @return RFC 7638 Base64url key thumbprint.
     * @throws NonceStoreException If the JWK is missing, has an unsupported key type, or lacks a required member.
     */
    global static String thumbprint(Map<String,Object> jwk) {
        if (jwk == null) { throw new NonceStoreException('NONCE_INVALID_PUBLIC_KEY'); }
        List<String> members;
        if (jwk.get('kty') == 'RSA') {
            members = new List<String>{'e', 'kty', 'n'};
        } else if (jwk.get('kty') == 'EC') {
            members = new List<String>{'crv', 'kty', 'x', 'y'};
        } else {
            throw new NonceStoreException('NONCE_INVALID_PUBLIC_KEY');
        }
        List<String> encodedMembers = new List<String>();
        for (String member : members) {
            String value = (String) jwk.get(member);
            if (String.isBlank(value)) { throw new NonceStoreException('NONCE_INVALID_PUBLIC_KEY'); }
            encodedMembers.add(JSON.serialize(member) + ':' + JSON.serialize(value));
        }
        // Member lists above are alphabetic. Exclude alg/kid and other optional metadata.
        String canonical = '{' + String.join(encodedMembers, ',') + '}';
        return DPoPEncoding.encode(Crypto.generateDigest('SHA-256', Blob.valueOf(canonical)));
    }
}
