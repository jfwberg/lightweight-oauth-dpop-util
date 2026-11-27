/**
 * @description Idempotent package initialization. No key material is regenerated on upgrade.
 */
public without sharing class DPoPNonceInstall implements InstallHandler {
    /**
     * @description Initializes org keys and the lock, then ensures hourly cleanup after installation or upgrade.
     * @param context Platform installation or upgrade context.
     */
    public void onInstall(InstallContext context) {
        initialize();
        scheduleCleanup();
    }

    /**
     * @description Creates the singleton lock and current-org AES/HMAC keys idempotently; preserves existing keys.
     */
    public static void initialize() {
        if ([SELECT COUNT() FROM DPoPNonceLock__c WHERE Name = 'NonceStore' WITH SYSTEM_MODE] == 0) {
            insert as system new DPoPNonceLock__c(Name = 'NonceStore', LockKey__c = 'NonceStore');
        }
        DPoPNonceData.lockStore();
        String orgId = UserInfo.getOrganizationId();
        if (DPoPNonceSetup__c.getInstance(orgId) == null) {
            insert as system new DPoPNonceSetup__c(Name = orgId,
                EncryptionKey__c = EncodingUtil.base64Encode(Crypto.generateAesKey(256)),
                SigningKey__c = EncodingUtil.base64Encode(Crypto.generateAesKey(256)));
        }
    }

    /**
     * @description Schedules hourly cleanup unless an active job with the package-specific name already exists.
     * @return Existing or newly scheduled cleanup job ID.
     */
    public static String scheduleCleanup() {
        String jobName = 'Nonce Cleanup - ' + String.valueOf(DPoPNonceCleanup.class);
        List<CronTrigger> jobs = [SELECT Id FROM CronTrigger
            WHERE CronJobDetail.Name = :jobName AND State NOT IN ('DELETED', 'COMPLETE', 'ERROR')
            WITH SYSTEM_MODE LIMIT 1];
        return jobs.isEmpty() ? System.schedule(jobName, '0 0 * * * ?', new DPoPNonceCleanup()) : jobs[0].Id;
    }
}
