/**
 * @description Scheduled bounded cleanup, serialized with writes.
 *              Retains expired records for 25 hours as version tombstones so delayed
 *              writes cannot resurrect state while their allowed lifetime remains valid.
 */
public without sharing class DPoPNonceCleanup implements Schedulable {
    /**
     * @description Locks storage and deletes at most 1,000 old nonce records and 1,000 diagnostics; retains tombstones for 25 hours.
     * @param context Platform scheduled execution context.
     */
    public void execute(SchedulableContext context) {
        DPoPNonceData.lockStore();
        Datetime cutoff = System.now().addHours(-25);
        delete as system [SELECT Id FROM DPoPNonceStore__c WHERE ExpiresAt__c < :cutoff WITH SYSTEM_MODE LIMIT 1000];
        Datetime diagnosticCutoff = System.now().addDays(-7);
        delete as system [SELECT Id FROM DPoPNonceFailure__c WHERE CreatedDate < :diagnosticCutoff WITH SYSTEM_MODE LIMIT 1000];
    }
}
