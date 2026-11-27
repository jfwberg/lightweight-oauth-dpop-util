/**
 * @description Behaviour tests for public permissions, event integrity, ordering,
 *              user isolation, expiry and the DML-free retrieval boundary.
 *              Real Auth Provider and cross-namespace checks remain integration gates.
 */
@IsTest
private class NonceStoreTest {
    /**
     * @description Initializes protected storage and cleanup fixtures for isolated tests.
     */
    @TestSetup
    static void setup() {
        DPoPNonceInstall.initialize();
        DPoPEnvelope payload = makePayload('initial', UserInfo.getUserId(), System.now().addMinutes(-2));
        DPoPNonceData.persist(new List<DPoPEnvelope>{payload});
    }

    /**
     * @description Enables all nonce permissions through the test-only override.
     */
    private static void allowAll() {
        DPoPConfig.testPermissions = new Set<String>{'Nonce_Read_Own', 'Nonce_Read_Shared',
            'Nonce_Write_Own', 'Nonce_Write_Delegated', 'Nonce_Write_Shared', 'Nonce_Admin'};
    }

    /**
     * @description Builds a deterministic shared test context.
     * @return Deterministic canonical context for tests.
     */
    private static NonceContext context() {
        return NonceStore.createContext('salesforce-dpop', 'provider', 'client',
            'https://example.my.salesforce.com', 'public-key-thumbprint');
    }

    /**
     * @description Builds a valid authenticated-envelope fixture.
     * @param nonce Opaque server nonce; optional for proof generation, required for value writes and never trimmed.
     * @param userId Source-org User ID for user scope; null for shared scope.
     * @param obtainedAt Nonce acquisition time, not event delivery time; at most five minutes in the future.
     * @return Valid internal envelope fixture.
     */
    private static DPoPEnvelope makePayload(String nonce, String userId, Datetime obtainedAt) {
        DPoPEnvelope payload = new DPoPEnvelope();
        payload.orgId = UserInfo.getOrganizationId();
        payload.contextHash = context().getKey();
        payload.scope = userId == null ? DPoPConfig.SHARED_SCOPE : DPoPConfig.USER_SCOPE;
        payload.userId = userId;
        payload.nonce = nonce;
        payload.obtainedAt = obtainedAt;
        payload.expiresAt = obtainedAt.addHours(23);
        payload.correlationId = EncodingUtil.convertToHex(Crypto.generateAesKey(128));
        payload.invalidated = false;
        return payload;
    }

    /**
     * @description Verifies read without dml before callout.
     */
    @IsTest
    static void testReadWithoutDmlBeforeCallout() {
        allowAll();
        Test.setMock(HttpCalloutMock.class, new ResourceMock());
        Test.startTest();
        Integer beforeRead = Limits.getDmlStatements();
        NonceValue value = NonceStore.read(context());
        Assert.areEqual('initial', value.getNonce());
        Assert.isNotNull(value.getObtainedAt());
        Assert.isNotNull(value.getExpiresAt());
        Assert.isFalse(JSON.serialize(value).contains('initial'), 'Nonce must not auto-serialize');
        Assert.areEqual(beforeRead, Limits.getDmlStatements());
        Assert.isNull(NonceStore.read(new NonceContext('missing', 'provider', 'client',
            'https://example.my.salesforce.com', 'key')));
        Assert.areEqual(beforeRead, Limits.getDmlStatements());
        HttpRequest req = new HttpRequest();
        req.setEndpoint('https://example.my.salesforce.com/services/data/v68.0/limits');
        req.setMethod('GET');
        Assert.areEqual(200, new Http().send(req).getStatusCode());
        Test.stopTest();
    }

    /**
     * @description Verifies publish and deliver user and shared.
     */
    @IsTest
    static void testPublishAndDeliverUserAndShared() {
        allowAll();
        Test.startTest();
        NonceWriteResult receipt = NonceStore.write(context(), 'next', System.now(), System.now().addHours(23));
        Assert.isTrue(receipt.isAccepted());
        Assert.areEqual(32, receipt.getCorrelationId().length());
        NonceStore.writeShared(context(), 'shared', System.now(), System.now().addHours(23));
        Test.getEventBus().deliver();
        Test.stopTest();
        Assert.areEqual('next', NonceStore.read(context()).getNonce());
        Assert.areEqual('shared', NonceStore.readShared(context()).getNonce());
    }

    /**
     * @description Verifies different users and delegation.
     */
    @IsTest
    static void testDifferentUsersAndDelegation() {
        User secondUser = new User(Alias = 'nonceusr', LastName = 'Nonce User',
            Email = 'nonce@example.com', Username = 'nonce-' +
            EncodingUtil.convertToHex(Crypto.generateAesKey(128)) + '@example.com',
            TimeZoneSidKey = 'Europe/London', LocaleSidKey = 'en_GB',
            EmailEncodingKey = 'UTF-8', LanguageLocaleKey = 'en_US', ProfileId = UserInfo.getProfileId());
        insert as system secondUser;
        allowAll();
        System.runAs(secondUser) {
            Assert.isNull(NonceStore.read(context()), 'Another user must not see initial user nonce');
        }
        Test.startTest();
        NonceStore.writeForUser(secondUser.Id, context(), 'delegated', System.now(), System.now().addHours(23));
        Test.getEventBus().deliver();
        Test.stopTest();
        Assert.areEqual('initial', NonceStore.read(context()).getNonce());
        System.runAs(secondUser) {
            Assert.areEqual('delegated', NonceStore.read(context()).getNonce());
        }
    }

    /**
     * @description Verifies permissions checked every time.
     */
    @IsTest
    static void testPermissionsCheckedEveryTime() {
        allowAll();
        Assert.isNotNull(NonceStore.read(context()));
        DPoPConfig.testPermissions = new Set<String>();
        try {
            NonceStore.read(context());
            Assert.fail('Missing permission must fail even after a successful read');
        } catch (NonceStoreException e) {
            Assert.isTrue(e.getMessage().startsWith('NONCE_PERMISSION_DENIED'));
        }
        try {
            NonceStore.writeForUser(UserInfo.getUserId(), context(), 'bad', System.now(), System.now().addHours(1));
            Assert.fail('Delegation requires its own permission');
        } catch (NonceStoreException e) {
            Assert.isTrue(e.getMessage().contains('Nonce_Write_Delegated'));
        }
    }

    /**
     * @description Verifies ordering duplicate and invalidation.
     */
    @IsTest
    static void testOrderingDuplicateAndInvalidation() {
        allowAll();
        Datetime now = System.now();
        DPoPEnvelope older = makePayload('older', UserInfo.getUserId(), now.addSeconds(-10));
        DPoPEnvelope newest = makePayload('newest', UserInfo.getUserId(), now);
        DPoPNonceData.persist(new List<DPoPEnvelope>{newest, older, newest});
        DPoPNonceData.persist(new List<DPoPEnvelope>{older});
        Assert.areEqual('newest', NonceStore.read(context()).getNonce());
        DPoPEnvelope tombstone = makePayload(null, UserInfo.getUserId(), now);
        tombstone.invalidated = true;
        DPoPNonceData.persist(new List<DPoPEnvelope>{tombstone});
        DPoPNonceData.persist(new List<DPoPEnvelope>{newest});
        Assert.isNull(NonceStore.read(context()), 'Same-time invalidation must dominate writes');
        Test.startTest();
        NonceStore.invalidateShared(context());
        Test.getEventBus().deliver();
        Test.stopTest();
        Assert.isNull(NonceStore.readShared(context()));
    }

    /**
     * @description Verifies expired reads and cleanup.
     */
    @IsTest
    static void testExpiredReadsAndCleanup() {
        allowAll();
        delete as system [SELECT Id FROM DPoPNonceStore__c WITH SYSTEM_MODE];
        DPoPEnvelope expired = makePayload('expired', UserInfo.getUserId(), System.now().addHours(-50));
        DPoPNonceData.persist(new List<DPoPEnvelope>{expired});
        Integer beforeRead = Limits.getDmlStatements();
        Assert.isNull(NonceStore.read(context()));
        Assert.areEqual(beforeRead, Limits.getDmlStatements());
        new DPoPNonceCleanup().execute(null);
        Assert.areEqual(0, [SELECT COUNT() FROM DPoPNonceStore__c WITH SYSTEM_MODE]);
    }

    /**
     * @description Verifies tampered and cross org events.
     */
    @IsTest
    static void testTamperedAndCrossOrgEvents() {
        allowAll();
        DPoPEnvelope payload = makePayload('do-not-leak', UserInfo.getUserId(), System.now());
        String encrypted = DPoPCrypto.seal(payload);
        Assert.isFalse(encrypted.contains('do-not-leak'));
        DPoPEnvelope crossOrg = makePayload('wrong-org', UserInfo.getUserId(), System.now());
        crossOrg.orgId = '00D000000000001';
        DPoPNonceEventHandler.handle(new List<DPoPNonceWrite__e>{
            new DPoPNonceWrite__e(Envelope__c = encrypted, CorrelationId__c = 'forged'),
            new DPoPNonceWrite__e(Envelope__c = 'tampered', CorrelationId__c = payload.correlationId),
            new DPoPNonceWrite__e(Envelope__c = DPoPCrypto.seal(crossOrg), CorrelationId__c = crossOrg.correlationId),
            new DPoPNonceWrite__e(Envelope__c = (encrypted.startsWith('A') ? 'B' : 'A') + encrypted.substring(1),
                CorrelationId__c = payload.correlationId)
        });
        Assert.areEqual(4, [SELECT COUNT() FROM DPoPNonceFailure__c WITH SYSTEM_MODE]);
        Assert.areEqual('initial', NonceStore.read(context()).getNonce());
    }

    /**
     * @description Verifies context normalization and invalid input.
     */
    @IsTest
    static void testContextNormalizationAndInvalidInput() {
        allowAll();
        Assert.areEqual(context().getKey(), new NonceContext('salesforce-dpop', 'provider', 'client',
            'https://EXAMPLE.my.salesforce.com:443/', 'public-key-thumbprint').getKey());
        Assert.areNotEqual(context().getKey(), new NonceContext('salesforce-dpop', 'provider', 'client',
            'https://example.my.salesforce.com', 'different-key').getKey());
        for (String origin : new List<String>{'http://example.com', 'https://example.com/path', 'invalid'}) {
            try {
                new NonceContext('prefix', 'provider', 'client', origin, 'key');
                Assert.fail('Invalid origin accepted');
            } catch (NonceStoreException e) { Assert.areEqual('NONCE_INVALID_ORIGIN', e.getMessage()); }
        }
        for (String nonce : new List<String>{null, ' ', 'x'.repeat(513)}) {
            try {
                NonceStore.write(context(), nonce, System.now(), System.now().addHours(1));
                Assert.fail('Invalid nonce accepted');
            } catch (NonceStoreException e) { Assert.areEqual('NONCE_INVALID_VALUE', e.getMessage()); }
        }
        try {
            NonceStore.write(context(), 'nonce', System.now(), System.now().addHours(25));
            Assert.fail('Unbounded lifetime accepted');
        } catch (NonceStoreException e) { Assert.areEqual('NONCE_INVALID_PAYLOAD', e.getMessage()); }
        try {
            NonceStore.write(context(), '界'.repeat(512), System.now(), System.now().addHours(23));
            Assert.fail('Oversize UTF-8 ciphertext must fail before event publication');
        } catch (NonceStoreException e) { Assert.areEqual('NONCE_PAYLOAD_TOO_LARGE', e.getMessage()); }
    }

    /**
     * @description Verifies setup is idempotent.
     */
    @IsTest
    static void testSetupIsIdempotent() {
        allowAll();
        String key = DPoPNonceSetup__c.getInstance(UserInfo.getOrganizationId()).EncryptionKey__c;
        NonceAdmin.initialize();
        NonceAdmin.initialize();
        Assert.areEqual(key, DPoPNonceSetup__c.getInstance(UserInfo.getOrganizationId()).EncryptionKey__c);
        Assert.areEqual(1, [SELECT COUNT() FROM DPoPNonceLock__c WITH SYSTEM_MODE]);
        Test.startTest();
        new DPoPNonceInstall().onInstall(null);
        String firstJob = NonceAdmin.scheduleCleanup();
        Assert.areEqual(firstJob, NonceAdmin.scheduleCleanup());
        Test.stopTest();
    }

    /**
     * @description Verifies bulk mixed events and delivery diagnostics.
     */
    @IsTest
    static void testBulkMixedEventsAndDeliveryDiagnostics() {
        allowAll();
        List<DPoPNonceWrite__e> events = new List<DPoPNonceWrite__e>();
        Datetime obtainedAt = System.now();
        for (Integer i = 0; i < 100; i++) {
            DPoPEnvelope payload = makePayload('nonce-' + i, Math.mod(i, 2) == 0 ? UserInfo.getUserId() : null, obtainedAt);
            payload.contextHash = DPoPConfig.digest('context-' + i);
            events.add(new DPoPNonceWrite__e(Envelope__c = DPoPCrypto.seal(payload), CorrelationId__c = payload.correlationId));
        }
        DPoPNonceEventHandler.handle(events);
        Assert.areEqual(101, [SELECT COUNT() FROM DPoPNonceStore__c WITH SYSTEM_MODE], 'All events must be persisted');
        DPoPNoncePublishCallback callback = new DPoPNoncePublishCallback('event-uuid', 'a'.repeat(32));
        callback.recordFailures(new List<String>{'other'});
        Assert.areEqual(0, [SELECT COUNT() FROM DPoPNonceFailure__c WITH SYSTEM_MODE]);
        callback.recordFailures(new List<String>{'event-uuid'});
        Assert.areEqual(1, [SELECT COUNT() FROM DPoPNonceFailure__c WITH SYSTEM_MODE]);
    }

    /**
     * @description Verifies own invalidation and max nonce.
     */
    @IsTest
    static void testOwnInvalidationAndMaxNonce() {
        allowAll();
        Test.startTest();
        NonceStore.write(context(), 'x'.repeat(512), System.now(), System.now().addHours(23));
        Test.getEventBus().deliver();
        Assert.areEqual(512, NonceStore.read(context()).getNonce().length());
        NonceStore.invalidate(context());
        Test.getEventBus().deliver();
        Test.stopTest();
        Assert.isNull(NonceStore.read(context()));
    }

    /**
     * @description Verifies read in queueable context.
     */
    @IsTest
    static void testReadInQueueableContext() {
        Test.setMock(HttpCalloutMock.class, new ResourceMock());
        Test.startTest();
        System.enqueueJob(new ReadNonceJob());
        Test.stopTest();
    }

    /**
     * @description Verifies real custom permissions.
     */
    @IsTest
    static void testRealCustomPermissions() {
        DPoPConfig.testPermissions = null;
        User caller = new User(Alias = 'noncere', LastName = 'Nonce Reader', Email = 'nonce@example.com',
            Username = 'nonce-real-' + EncodingUtil.convertToHex(Crypto.generateAesKey(128)) + '@example.com',
            TimeZoneSidKey = 'Europe/London', LocaleSidKey = 'en_GB', EmailEncodingKey = 'UTF-8',
            LanguageLocaleKey = 'en_US', ProfileId = UserInfo.getProfileId());
        insert as system caller;
        String namespacePrefix = DPoPConfig.namespacePrefix();
        List<PermissionSetAssignment> assignments = new List<PermissionSetAssignment>();
        for (PermissionSet permission : [SELECT Id FROM PermissionSet
            WHERE Name IN ('Nonce_Read_Own', 'Nonce_Write_Own') AND NamespacePrefix = :namespacePrefix WITH SYSTEM_MODE]) {
            assignments.add(new PermissionSetAssignment(AssigneeId = caller.Id, PermissionSetId = permission.Id));
        }
        Assert.areEqual(2, assignments.size(), 'Utility permission sets must be included in deployment');
        insert as system assignments;
        Test.startTest();
        System.runAs(caller) {
            Assert.isNull(NonceStore.read(context()));
            Assert.isTrue(NonceStore.write(context(), 'real-permission', System.now(), System.now().addHours(23)).isAccepted());
            try {
                NonceStore.readShared(context());
                Assert.fail('Own-user access must not grant shared access');
            } catch (NonceStoreException e) {
                Assert.isTrue(e.getMessage().contains('Nonce_Read_Shared'));
            }
        }
        Test.getEventBus().deliver();
        Test.stopTest();
        System.runAs(caller) {
            Assert.areEqual('real-permission', NonceStore.read(context()).getNonce());
        }
    }

    /**
     * @description Queueable fixture for read-before-callout validation.
     */
    private class ReadNonceJob implements Queueable, Database.AllowsCallouts {
        /**
         * @description Verifies nonce reads remain compatible with a subsequent Queueable callout.
         * @param execution Queueable execution context.
         */
        public void execute(QueueableContext execution) {
            allowAll();
            Integer beforeRead = Limits.getDmlStatements();
            Assert.areEqual('initial', NonceStore.read(context()).getNonce());
            Assert.areEqual(beforeRead, Limits.getDmlStatements());
            HttpRequest req = new HttpRequest();
            req.setEndpoint('https://example.my.salesforce.com/services/data/v68.0/limits');
            req.setMethod('GET');
            Assert.areEqual(200, new Http().send(req).getStatusCode());
        }
    }

    /**
     * @description HTTP response fixture for resource callout validation.
     */
    private class ResourceMock implements HttpCalloutMock {
        /**
         * @description Returns a successful response for the read-before-callout test.
         * @param req Mocked resource HTTP request.
         * @return Successful mock resource response.
         */
        public HttpResponse respond(HttpRequest req) {
            HttpResponse res = new HttpResponse();
            res.setStatusCode(200);
            res.setBody('{}');
            return res;
        }
    }

    /**
     * @description Verifies public key thumbprint.
     */
    @IsTest
    static void testPublicKeyThumbprint() {
        Map<String,Object> rsa = new Map<String,Object>{'kty' => 'RSA', 'e' => 'AQAB', 'n' => 'abc'};
        String expected = EncodingUtil.base64Encode(Crypto.generateDigest('SHA-256',
            Blob.valueOf('{"e":"AQAB","kty":"RSA","n":"abc"}')))
            .replace('+', '-').replace('/', '_').replace('=', '');
        Assert.areEqual(expected, DPoPKey.thumbprint(rsa));
        rsa.put('alg', 'RS256');
        rsa.put('kid', 'optional');
        Assert.areEqual(expected, DPoPKey.thumbprint(rsa), 'Optional members must not change key identity');
        String header = EncodingUtil.base64Encode(Blob.valueOf(JSON.serialize(new Map<String,Object>{'jwk' => rsa})))
            .replace('+', '-').replace('/', '_').replace('=', '');
        Assert.areEqual(expected, DPoPKey.thumbprintFromProof(header + '.payload.signature'));
        Assert.areNotEqual(expected, DPoPKey.thumbprint(new Map<String,Object>{
            'kty' => 'EC', 'crv' => 'P-256', 'x' => 'abc', 'y' => 'def'}));
        for (Map<String,Object> invalid : new List<Map<String,Object>>{
            null, new Map<String,Object>{'kty' => 'unsupported'}, new Map<String,Object>{'kty' => 'RSA'}
        }) {
            try {
                DPoPKey.thumbprint(invalid);
                Assert.fail('Expected invalid-key failure');
            } catch (NonceStoreException e) { Assert.areEqual('NONCE_INVALID_PUBLIC_KEY', e.getMessage()); }
        }
        try {
            DPoPKey.thumbprintFromProof('invalid');
            Assert.fail('Expected malformed proof failure');
        } catch (NonceStoreException e) { Assert.areEqual('NONCE_INVALID_PUBLIC_KEY', e.getMessage()); }
    }
}
