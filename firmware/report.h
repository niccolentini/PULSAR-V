#ifndef PULSAR_REPORT_H
#define PULSAR_REPORT_H
#include <stddef.h>
#include <stdint.h>

/* A hex digest string is 64 chars + NUL. */
typedef char hexdig_t[65];

/* Register words per gate sample (see the isolation and iopmp blocks). */
#define PMP_RAW_WORDS   21
#define IOPMP_RAW_WORDS 14

typedef struct {
    const char *profile;
    const char *device_id;
    const char *nonce;
    int         boot_epoch;

    /* boot */
    const char *boot_rom_id;
    hexdig_t    bootloader_hash;
    hexdig_t    attestation_code_hash;
    const char *secure_boot_result;

    /* firmware */
    const char *active_slot;
    hexdig_t    active_image_hash;          /* RECORDED at the commit */
    /* Set when the I/O policy left the region reachable by the external master,
       and therefore when a re-hash is required for the verifier to conclude
       anything about integrity. The verifier derives the same predicate from
       the policy evidence, so this cannot be used to skip a required re-hash. */
    int         image_rehash_required;
    /* The same region hashed again at attestation. Present only when
       image_rehash_required; empty otherwise.
       Where present the verifier compares it against the recorded digest, so a
       declared-but-exposed region still gets an integrity verdict. */
    hexdig_t    active_image_hash_recomputed;
    int         active_version;
    const char *previous_slot;
    hexdig_t    previous_image_hash;
    int         previous_version;

    /* lifecycle */
    hexdig_t    transaction_id;
    hexdig_t    manifest_digest;
    const char *update_state;
    const char *confirmation_status;
    int         boot_attempt_counter;
    int         journal_sequence_number;
    hexdig_t    journal_digest;
    const char *failure_code;

    /* rollback */
    int         rollback_counter_before;
    int         rollback_counter_after;
    int         min_allowed_version;
    const char *rollback_policy;

    /* isolation (PMP/ePMP)
       The CPU gate is sampled as PMP_RAW_WORDS words, in this order:
       pmpcfg0..3, pmpaddr0..15, mseccfg. The raw words are signed so the
       verifier can decode the effective permissions itself; the digest is
       SHA-256 over the same words (little-endian) and pins them to the
       enrolled configuration. The T_c sample is taken by firmware at the
       commit and carried across the window: unlike the I/O gate, the CPU
       gate has no latched bank. */
    int         pmp_present;
    int         epmp_present;
    uint32_t    pmp_config_raw[PMP_RAW_WORDS];            /* sampled at T_a */
    hexdig_t    pmp_config_digest;
    uint32_t    pmp_config_raw_at_commit[PMP_RAW_WORDS];  /* sampled at T_c */
    hexdig_t    pmp_config_digest_at_commit;
    /* Claims the attester derives from its T_a sample. The verifier decodes
       the same raw words and rejects a report whose claims disagree. */
    int         pmp_critical_locked;          /* EFFECTIVE immutability of the
                                                 journal entry: L set AND
                                                 mseccfg.RLB clear. RLB (Rule
                                                 Lock Bypass) makes a locked
                                                 entry writable again, so the
                                                 L bit alone overstates it. */
    const char *journal_region_status;

    /* iopmp
       The I/O gate is sampled as IOPMP_RAW_WORDS words: CTRL, NREGIONS, then
       BASE, MASK, PERM for each region. Both samples are read at T_a: the
       live bank, and the bank the gate latched itself on the commit strobe,
       so neither value is carried across the window by firmware. */
    int         iopmp_present;
    int         iopmp_enabled;
    uint32_t    iopmp_config_raw[IOPMP_RAW_WORDS];            /* live bank     */
    hexdig_t    iopmp_config_digest;
    uint32_t    iopmp_config_raw_at_commit[IOPMP_RAW_WORDS];  /* latched bank  */
    hexdig_t    iopmp_config_digest_at_commit;
    /* Only the active slot is entered in the IOPU region table, so it is the
       only region whose DMA reachability this device can actually measure.
       Fields for the journal, bootloader and key regions used to be carried
       here as constants; a constant is not evidence, so they are gone. Add
       them back only together with real region-table entries. */
    int         active_slot_dma_writable_after_commit;
    /* Monotonic reset count, read from the IOPU: the value the gate latched
       at the commit and the live one. A difference means the window was not
       reset-free, and a reset clears the gate's LOCK. Without this the
       sufficiency argument has an escape (see the README). */
    uint32_t    reset_count_at_commit;
    uint32_t    reset_count;

    /* recovery */
    int         recovery_mode;
    int         degraded_mode;
    int         fallback_slot_allowed;
} report_t;

/* Build the fixed-order to-be-signed byte string. Returns its length, or 0
   if it did not fit in `cap` (never sign a truncated string). */
size_t report_tbs(const report_t *r, char *out, size_t cap);

/* HMAC-SHA256(key) over the TBS, hex into sig (>=65 chars). */
void report_sign(const report_t *r, const void *key, size_t keylen, char *sig);

/* Emit JSON report (with signature) over UART, framed by markers. */
void report_emit(const report_t *r, const char *sig);

#endif
