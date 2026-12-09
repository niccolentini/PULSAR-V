#ifndef PULSAR_IOPU_H
#define PULSAR_IOPU_H
#include <stdint.h>
#include "report.h"

/* Runtime IOPU config for region 0 (active slot): dma_writable + lock chosen at
   runtime so one image drives every scenario. */
void iopu_configure_mode(int dma_writable, int lock);

/* Strobe the gate's one-shot COMMIT latch (call at the update commit, after
   the region table and CTRL are final). The unit then holds its own read-only
   copy of CTRL, RSTCOUNT and the region table. Ignored until reset if a
   snapshot already exists, so an adversary cannot reopen the gate and
   re-latch to hide it. */
void iopu_commit_latch(void);

/* The reset counter as it stood at the commit, read from the gate's snapshot
   rather than from a value firmware sampled and held. Compared against
   iopu_reset_count() to decide continuity. */
uint32_t iopu_reset_count_at_commit(void);

/* Monotonic reset counter from the IOPU (register 0x08, read-only). Increments
   on every reset release and is NOT cleared by reset, so comparing the value at
   the commit against the value at attestation reveals a reset inside the
   window -- which would otherwise have silently cleared the gate's lock. */
uint32_t iopu_reset_count(void);

/* Sample a register bank as IOPMP_RAW_WORDS words (CTRL, NREGIONS, then BASE,
   MASK, PERM per region) and hash exactly those words into `digest_hex`.
   _live reads the configuration in force; _commit reads the bank the gate
   latched on the commit strobe. Both are called at attestation time: the
   latched bank is hardware state, so firmware never carries it across the
   window. */
void iopu_sample_live(uint32_t w[IOPMP_RAW_WORDS], char *digest_hex);
void iopu_sample_commit(uint32_t w[IOPMP_RAW_WORDS], char *digest_hex);

/* Decisions the device takes from a sample, mirroring the gate's RTL.
   iopu_raw_denies_region() is a SUFFICIENT test that the external master is
   denied every address in [base, base+len): the gate is enabled and region 0
   (highest priority) is exactly that range with DMA write clear. Any other
   layout answers "not provably denied", which only ever makes the device
   re-hash more, never less. The verifier decodes the full first-match
   semantics itself. */
int iopu_raw_denies_region(const uint32_t w[IOPMP_RAW_WORDS],
                           uint32_t base, uint32_t len);
int iopu_raw_locked(const uint32_t w[IOPMP_RAW_WORDS]);   /* LOCK freezes all */
int iopu_raw_enabled(const uint32_t w[IOPMP_RAW_WORDS]);

/* The active slot: the update-critical region this gate protects and the
   commit measurement covers. Base and length come from one definition, so
   the region the firmware hashes and the region it programs into the gate
   cannot drift apart. */
volatile uint8_t *iopu_slot(void);
uint32_t iopu_slot_len(void);

/* Post-commit attacker action (DMA-TOCTOU build): widen the active-slot region
   to DMA-writable. Only succeeds if the IOPU was left unlocked. */
void iopu_reopen(void);

/* A DMA-master write, mediated by the IOPU (bypasses CPU PMP). Returns 1 if the
   write landed (allowed), 0 if the IOPU denied it. */
int dma_write(uintptr_t addr, uint8_t val);

#endif
