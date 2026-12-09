/* Commit and attestation-time evidence (see evidence.h). */
#include <stdint.h>
#include "evidence.h"
#include "pmp.h"
#include "iopu.h"
#include "sha256.h"

void stage_image_into_slot(void)
{
    volatile uint8_t *slot = iopu_slot();
    for (unsigned i = 0; i < iopu_slot_len(); i++)
        slot[i] = (uint8_t)(0x5Au ^ (i & 0xFFu) ^ ((i >> 8) & 0xFFu));
}

static void hash_slot(char *out_hex)
{
    uint8_t d[SHA256_DIGEST_LEN];
    sha256((const void *)iopu_slot(), iopu_slot_len(), d);
    to_hex(d, SHA256_DIGEST_LEN, out_hex);
}

void evidence_commit(report_t *r, int dma_writable, int lock, evidence_cost_t *c)
{
    uint32_t t0;

    /* 1. the gate is final (and locked) before anything is measured */
    iopu_configure_mode(dma_writable, lock);

    /* 2. CPU gate at T_c. It has no latched bank, so this sample is carried
          by firmware; P relies on the I/O gate, whose T_c state is latched. */
    t0 = evidence_cycles();
    pmp_sample(r->pmp_config_raw_at_commit, r->pmp_config_digest_at_commit);
    c->commit_pmp = evidence_cycles() - t0;

    /* 3. the recorded image digest, not recomputed at attestation unless the
          policy evidence below says it must be */
    t0 = evidence_cycles();
    hash_slot(r->active_image_hash);
    c->commit_slot = evidence_cycles() - t0;

    /* 4. T_c: the gate latches its own configuration and reset count */
    iopu_commit_latch();
}

static int raw_equal(const uint32_t *a, const uint32_t *b, int n)
{
    for (int i = 0; i < n; i++)
        if (a[i] != b[i]) return 0;
    return 1;
}

void evidence_attest(report_t *r, evidence_cost_t *c)
{
    uint32_t t0;
    uint32_t base = (uint32_t)(uintptr_t)iopu_slot();
    uint32_t len  = iopu_slot_len();

    /* I/O gate: the configuration in force, the bank latched at T_c, and both
       reset counts, all read now and none carried by firmware. */
    t0 = evidence_cycles();
    iopu_sample_live(r->iopmp_config_raw, r->iopmp_config_digest);
    iopu_sample_commit(r->iopmp_config_raw_at_commit, r->iopmp_config_digest_at_commit);
    r->reset_count_at_commit = iopu_reset_count_at_commit();
    r->reset_count           = iopu_reset_count();
    c->attest_iopmp = evidence_cycles() - t0;

    /* CPU gate at T_a */
    t0 = evidence_cycles();
    pmp_sample(r->pmp_config_raw, r->pmp_config_digest);
    c->attest_pmp = evidence_cycles() - t0;

    /* Claims, derived from the words just hashed. The verifier decodes the
       same words and rejects a report whose claims disagree with them. */
    r->pmp_present  = 1;
    r->epmp_present = 1;                  /* mseccfg was read without a trap */
    {
        const uint32_t *w = r->pmp_config_raw;
        int covered  = pmp_raw_covers_journal(w);
        int locked   = (PMP_RAW_CFG(w, 0) & PMP_CFG_L) != 0;
        int rlb      = (PMP_RAW_MSECCFG(w) & MSECCFG_RLB) != 0;
        int writable = (PMP_RAW_CFG(w, 0) & PMP_CFG_W) != 0;
        r->pmp_critical_locked   = covered && locked && !rlb;
        r->journal_region_status = (r->pmp_critical_locked && !writable)
                                   ? "BOOTLOADER_ONLY_WRITE" : "APP_WRITABLE";
    }

    r->iopmp_present = 1;
    r->iopmp_enabled = iopu_raw_enabled(r->iopmp_config_raw);
    r->active_slot_dma_writable_after_commit =
        !iopu_raw_denies_region(r->iopmp_config_raw, base, len);

    /* Re-hash unless the samples prove the slot was denied throughout W:
       denied at both ends (match), unchanged (freshness), frozen
       (immutability) and no reset in between (continuity). Those are the
       four checks the verifier runs; when all hold the digest recorded at
       T_c settles integrity and the O(n) re-hash buys nothing. */
    int denied_throughout =
           iopu_raw_denies_region(r->iopmp_config_raw, base, len)
        && iopu_raw_denies_region(r->iopmp_config_raw_at_commit, base, len)
        && raw_equal(r->iopmp_config_raw, r->iopmp_config_raw_at_commit, IOPMP_RAW_WORDS)
        && iopu_raw_locked(r->iopmp_config_raw)
        && r->reset_count == r->reset_count_at_commit;

    r->image_rehash_required = !denied_throughout;
    if (r->image_rehash_required) {
        t0 = evidence_cycles();
        hash_slot(r->active_image_hash_recomputed);
        c->attest_rehash = evidence_cycles() - t0;
    } else {
        r->active_image_hash_recomputed[0] = '\0';
        c->attest_rehash = 0;
    }
}
