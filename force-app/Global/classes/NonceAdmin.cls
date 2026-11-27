/**
 * @description Explicit setup entry point for source development and post-refresh initialization.
 */
global with sharing class NonceAdmin {
    /**
     * @description Requires Nonce_Admin and initializes org keys and the lock idempotently; run in a separate setup transaction.
     * @throws NonceStoreException If Nonce_Admin is denied or required storage setup is unavailable.
     */
    global static void initialize() {
        DPoPConfig.requirePermission('Nonce_Admin');
        DPoPNonceInstall.initialize();
    }

    /**
     * @description Requires Nonce_Admin and ensures a single hourly cleanup job exists.
     * @return Existing or newly scheduled cleanup job ID.
     * @throws NonceStoreException If Nonce_Admin is denied or required storage setup is unavailable.
     */
    global static String scheduleCleanup() {
        DPoPConfig.requirePermission('Nonce_Admin');
        return DPoPNonceInstall.scheduleCleanup();
    }
}
