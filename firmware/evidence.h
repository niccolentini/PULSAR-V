#ifndef PULSAR_EVIDENCE_H
#define PULSAR_EVIDENCE_H
/* The commit and the attestation-time sample, shared by the board payload
   (hw_main.c) and the QEMU model (main.c) so the two cannot order them
   differently. */
#include <stdint.h>
#include "report.h"

/* Core cycles (mcycle) spent on each piece of evidence. */
typedef struct {
    uint32_t commit_pmp;     /* CPU-gate sample at T_c                       */
    uint32_t commit_slot;    /* image digest recorded at T_c                 */
    uint32_t attest_iopmp;   /* I/O gate at T_a: live bank + latched bank    */
    uint32_t attest_pmp;     /* CPU-gate sample at T_a                       */
    uint32_t attest_rehash;  /* conditional re-hash of the slot, 0 if skipped */
} evidence_cost_t;

/* Write the image into the active slot, as a download would before the
   commit. Deterministic content, so the recorded digest is reproducible
   across runs, boards and the QEMU model. Staging lies outside W. */
void stage_image_into_slot(void);

/* The commit, T_c. In this order:
     1. program the I/O gate for the slot, locking it when `lock`;
     2. sample the CPU gate;
     3. hash the active slot, the digest the report carries from here on;
     4. strobe the gate's one-shot latch.
   The gate is final before the slot is hashed, and it is locked in every
   configuration that is meant to hold, so the configuration the gate latches
   in step 4 is the one in force while step 3 read the slot: the recorded
   digest and the latched policy describe the same instant. A gate left
   unlocked here (the toctou scenario) is exactly what the latch and the
   immutability check exist to expose. */
void evidence_commit(report_t *r, int dma_writable, int lock, evidence_cost_t *c);

/* The attestation-time sample, T_a: both I/O-gate banks and the reset
   counts, the CPU gate, the claims derived from those samples, and the
   re-hash when the samples do not prove the slot was denied throughout W. */
void evidence_attest(report_t *r, evidence_cost_t *c);

/* mcycle, the low 32 bits. Wraps after ~171 s at 25 MHz. */
static inline uint32_t evidence_cycles(void)
{
    uint32_t v;
    __asm__ volatile ("csrr %0, mcycle" : "=r"(v));
    return v;
}

#endif
