#ifndef PULSAR_PMP_H
#define PULSAR_PMP_H
#include "report.h"

/* Program PMP entry 0 over the journal region. Config depends on build flags:
     (default)                journal = Read-only + LOCKED
     PULSAR_WEAKEN_PMP        journal = Read/Write, unlocked  (obvious misconfig)
     PULSAR_JOURNAL_UNLOCKED  journal = Read-only, UNLOCKED   (TOCTOU-able) */
void pmp_setup(void);

/* Sample the CPU gate: read pmpcfg0..3, pmpaddr0..15 and mseccfg into `w`
   (PMP_RAW_WORDS words, in that order) and hash exactly those words into
   `digest_hex` (>=65). One sample, one digest: mseccfg carries RLB, so it has
   to be covered by the same freshness comparison as the entries it unlocks. */
void pmp_sample(uint32_t w[PMP_RAW_WORDS], char *digest_hex);

/* Field accessors on a sample, so claims are derived from the words that
   were hashed rather than from a second, later CSR read. */
#define PMP_RAW_CFG(w, i)   (((w)[(i) / 4] >> (8 * ((i) % 4))) & 0xffu)
#define PMP_RAW_MSECCFG(w)  ((w)[20])
#define MSECCFG_RLB         0x4u
#define PMP_CFG_W           0x02u
#define PMP_CFG_L           0x80u

/* Does entry 0 of the sample cover the journal, as pmp_setup() programs it
   (NAPOT over journal_region)? The journal claims only mean something if the
   entry they are derived from is the one over the journal. */
int pmp_raw_covers_journal(const uint32_t w[PMP_RAW_WORDS]);

/* Attempt the TOCTOU exploit: widen entry 0 to R/W then corrupt the journal.
   Returns 1 if the journal was actually modified (exploit succeeded), 0 if the
   hardware blocked it (entry was LOCKED). Requires the trap handler. */
int pmp_exploit(void);


#endif
