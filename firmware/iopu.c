/* Minimal IOPMP-inspired IO-Protection Unit — simulation model.

   Register layout per the map in hw/iopu.vhd. In sim the register block is a
   firmware backing array accessed MMIO-style through `iopu`; on FPGA `iopu`
   points at a real AXI-Lite slave at IOPU_BASE and this code is unchanged.

   Modeling note: PMP gates CPU accesses; the IOPU gates a DMA-capable bus
   master. They are ORTHOGONAL gates over different update-critical regions here:
   PMP protects the journal from the CPU (P3); the IOPU protects the ACTIVE SLOT
   from the bus master (P4). In this single-core sim the bus master is emulated
   by dma_write() against `slot_region`, which is deliberately NOT PMP-locked, so
   the CPU-PMP gate does not interfere with the modeled I/O gate. On the board
   the bus master is a real external AXI master (hw/ps_axi_attacker.vhd). */
#include <stdint.h>
#include "iopu.h"
#include "sha256.h"

enum { R_CTRL = 0, R_NREGIONS = 1, R_RSTCOUNT = 2, R_COMMIT = 3, R_REGION0 = 4 };
/* The commit snapshot is the same map + 0x80, i.e. + 32 words: the gate's
   read-only record of its own configuration at the commit. Reading it is what
   makes cfg@T_c and rst@T_c hardware facts rather than firmware assertions. */
enum { R_CTRL_C = 32, R_RSTCOUNT_C = 34, R_REGION0_C = 36 };
enum { CTRL_ENABLE = 1u, CTRL_LOCK = 2u };
enum { PERM_DMA_R = 1u, PERM_DMA_W = 2u };
#define NREGIONS 4
#define REG_STRIDE 4

/* Contract-first: the same configure/measure code runs in sim and on FPGA.
   Sim -> `iopu` = firmware backing array, slot = a firmware buffer.
   HW  -> `iopu` = real AXI-Lite slave at IOPU_BASE; slot = BRAM at SLOT_BASE. */
#ifdef PULSAR_HW
#ifndef IOPU_BASE
#define IOPU_BASE 0x40000000u          /* ZCU102: set to the IOPU AXI base addr */
#endif
#ifndef SLOT_BASE
#define SLOT_BASE 0xC0000000u          /* ZCU102: active-slot BRAM base */
#endif
static volatile uint32_t *const iopu = (volatile uint32_t *)IOPU_BASE;
#define SLOT_REGION_BASE ((uintptr_t)SLOT_BASE)
#define SLOT_REGION_SIZE 4096u
#else
/* the DMA-reachable update-critical region (active firmware slot), pinned by
   link.ld (.slot) because the verifier's reference names it by address */
__attribute__((section(".slot"), aligned(4096)))
volatile uint8_t slot_region[4096];
/* sized to cover the commit-snapshot mirror as well, not just the live map */
static uint32_t iopu_backing[R_REGION0_C + NREGIONS * REG_STRIDE];
static volatile uint32_t *const iopu = iopu_backing;
#define SLOT_REGION_BASE ((uintptr_t)slot_region)
#define SLOT_REGION_SIZE sizeof(slot_region)
#endif

uint32_t iopu_reset_count(void) { return iopu[R_RSTCOUNT]; }

uint32_t iopu_reset_count_at_commit(void) { return iopu[R_RSTCOUNT_C]; }

/* Strobe the gate's one-shot COMMIT latch. After this the unit holds its own
   copy of CTRL, RSTCOUNT and the region table, readable but not writable, so
   the attester no longer has to carry the commit-time values across the
   window. A second strobe is ignored until reset, which is what stops an
   adversary reopening the gate and re-latching to hide it. */
void iopu_commit_latch(void)
{
#ifdef PULSAR_HW
    iopu[R_COMMIT] = 1u;
#else
    /* The simulation backing store is a plain array with no logic, so the
       one-shot latch is emulated here. Same contract, different backing --
       as with dma_write_allowed(), which emulates the enforcement port. */
    if (iopu[R_COMMIT] & 1u)
        return;                                      /* already committed */
    iopu[R_COMMIT]      = 1u;
    iopu[R_CTRL_C]      = iopu[R_CTRL];
    iopu[R_RSTCOUNT_C]  = iopu[R_RSTCOUNT];
    for (int i = 0; i < NREGIONS; i++) {
        iopu[R_REGION0_C + i * REG_STRIDE + 0] = iopu[R_REGION0 + i * REG_STRIDE + 0];
        iopu[R_REGION0_C + i * REG_STRIDE + 1] = iopu[R_REGION0 + i * REG_STRIDE + 1];
        iopu[R_REGION0_C + i * REG_STRIDE + 2] = iopu[R_REGION0 + i * REG_STRIDE + 2];
    }
#endif
}

volatile uint8_t *iopu_slot(void) { return (volatile uint8_t *)SLOT_REGION_BASE; }
uint32_t iopu_slot_len(void) { return (uint32_t)SLOT_REGION_SIZE; }

static uint32_t reg_base(int i) { return iopu[R_REGION0 + i * REG_STRIDE + 0]; }
static uint32_t reg_mask(int i) { return iopu[R_REGION0 + i * REG_STRIDE + 1]; }
static uint32_t reg_perm(int i) { return iopu[R_REGION0 + i * REG_STRIDE + 2]; }

/* Runtime configuration: protect region 0 (active slot). dma_writable and lock
   are chosen at runtime so ONE firmware image drives every scenario (defended /
   dma-open / dma-toctou) without recompilation -- one bitstream, one binary. */
void iopu_configure_mode(int dma_writable, int lock)
{
    iopu[R_NREGIONS]    = NREGIONS;
    iopu[R_REGION0 + 0] = (uint32_t)SLOT_REGION_BASE;
    iopu[R_REGION0 + 1] = (uint32_t)(SLOT_REGION_SIZE - 1);   /* NAPOT mask */
    iopu[R_REGION0 + 2] = PERM_DMA_R | (dma_writable ? PERM_DMA_W : 0u);
    iopu[R_REGION0 + 3] = 0;
    iopu[R_CTRL]        = CTRL_ENABLE | (lock ? CTRL_LOCK : 0u);
}

void iopu_reopen(void)
{
    /* attacker widens the active-slot region after commit (works if unlocked) */
    iopu[R_REGION0 + 2] = PERM_DMA_R | PERM_DMA_W;
}

static int dma_write_allowed(uintptr_t addr)
{
    if ((iopu[R_CTRL] & CTRL_ENABLE) == 0)
        return 1;                                        /* unit off: unprotected */
    for (int i = 0; i < NREGIONS; i++) {
        uint32_t m = reg_mask(i);
        if (((uint32_t)addr & ~m) == (reg_base(i) & ~m))
            return (reg_perm(i) & PERM_DMA_W) ? 1 : 0;
    }
    return 1;                                            /* unlisted: default-allow */
}

int dma_write(uintptr_t addr, uint8_t val)
{
    if (!dma_write_allowed(addr))
        return 0;                                        /* IOPU denied */
    *(volatile uint8_t *)addr = val;                     /* bus master write */
    return 1;
}

/* Sample a register bank in a fixed order and hash it. `base` selects the
   live map or the commit snapshot, which share a layout so the two samples
   are comparable word for word. NREGIONS is read from the live map in both
   cases: it is a hardwired constant with no mirror in the snapshot, so taking
   it from there would put a zero in the sample and make an unchanged
   configuration differ at the two instants -- silently breaking freshness. */
static void iopu_sample_bank(int base, uint32_t w[IOPMP_RAW_WORDS], char *out_hex)
{
    int n = 0;
    w[n++] = iopu[base == R_REGION0 ? R_CTRL : R_CTRL_C];
    w[n++] = iopu[R_NREGIONS];
    for (int i = 0; i < NREGIONS; i++) {
        w[n++] = iopu[base + i * REG_STRIDE + 0];
        w[n++] = iopu[base + i * REG_STRIDE + 1];
        w[n++] = iopu[base + i * REG_STRIDE + 2];
    }
    uint8_t d[SHA256_DIGEST_LEN];
    sha256(w, (unsigned)n * sizeof(uint32_t), d);
    to_hex(d, SHA256_DIGEST_LEN, out_hex);
}

void iopu_sample_live(uint32_t w[IOPMP_RAW_WORDS], char *digest_hex)
{
    iopu_sample_bank(R_REGION0, w, digest_hex);
}

void iopu_sample_commit(uint32_t w[IOPMP_RAW_WORDS], char *digest_hex)
{
    iopu_sample_bank(R_REGION0_C, w, digest_hex);
}

/* Offsets inside a sample: CTRL, NREGIONS, then (BASE, MASK, PERM) x N. */
#define RAW_CTRL        0
#define RAW_BASE(i)     (2 + 3 * (i))
#define RAW_MASK(i)     (3 + 3 * (i))
#define RAW_PERM(i)     (4 + 3 * (i))

int iopu_raw_enabled(const uint32_t w[IOPMP_RAW_WORDS])
{
    return (w[RAW_CTRL] & CTRL_ENABLE) ? 1 : 0;
}

int iopu_raw_locked(const uint32_t w[IOPMP_RAW_WORDS])
{
    /* LOCK freezes CTRL and the whole region table until reset (iopu.vhd),
       so it is the gate's entire immutability predicate. */
    return (w[RAW_CTRL] & CTRL_LOCK) ? 1 : 0;
}

int iopu_raw_denies_region(const uint32_t w[IOPMP_RAW_WORDS],
                           uint32_t base, uint32_t len)
{
    /* Region 0 has the highest priority, so if it is exactly [base, base+len)
       every address in that range matches it first and its DMA-write bit is
       the whole decision. A disabled gate permits everything. */
    return iopu_raw_enabled(w)
        && w[RAW_BASE(0)] == base
        && w[RAW_MASK(0)] == len - 1u
        && (w[RAW_PERM(0)] & PERM_DMA_W) == 0;
}
