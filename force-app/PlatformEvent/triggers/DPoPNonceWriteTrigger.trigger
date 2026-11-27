/** Every event is verified and processed; identity is carried inside the authenticated envelope. */
trigger DPoPNonceWriteTrigger on DPoPNonceWrite__e (after insert) {
    DPoPNonceEventHandler.handle(Trigger.new);
}
