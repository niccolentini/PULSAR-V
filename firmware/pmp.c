/* Real RISC-V PMP programming, measurement, and an executed TOCTOU exploit.

   The update journal lives in a 4 KiB-aligned RAM buffer covered by PMP entry
   0 (NAPOT). pmp_config_digest = SHA-256 over live pmpcfg0..3/pmpaddr0..15 and
   mseccfg, so the attested value reflects real hardware state including the
   lock (L) bit and the Rule Lock Bypass that can undo it.

   TOCTOU story: a coarse attestation that only reports the region's *role*
   (read-only) cannot tell a LOCKED read-only entry from an UNLOCKED one. The
   unlocked one is exploitable: M-mode code widens it to R/W and corrupts the
   journal. PULSAR-V attests the full cfg (incl. L) and re-measures at
   attestation time, so it rejects the unlocked/tampered device. */
#include <stdint.h>
#include "pmp.h"
#include "sha256.h"

/* Pinned by the linker script (.journal), because the verifier's reference
   names the journal by address. */
__attribute__((section(".journal"), aligned(4096)))
volatile uint8_t journal_region[4096];

#define PMP_R   0x01
#define PMP_W   0x02
#define PMP_X   0x04
#define PMP_A_NAPOT (0x3 << 3)
#define PMP_L   0x80

#define read_csr(reg) ({ unsigned long v; __asm__ volatile ("csrr %0, " #reg : "=r"(v)); v; })
#define write_csr(reg, val) __asm__ volatile ("csrw " #reg ", %0" :: "r"(val))

/* set by the trap handler (start.S) on an access fault */
extern volatile int g_trapped;

static unsigned long journal_napot(void)
{
    uintptr_t base = (uintptr_t)journal_region;
    uintptr_t size = sizeof(journal_region);
    return (base >> 2) | ((size >> 3) - 1);
}

void pmp_setup(void)
{
    unsigned long napot = journal_napot();
    write_csr(pmpaddr0, napot);

#if defined(PULSAR_WEAKEN_PMP)
    unsigned long cfg = PMP_A_NAPOT | PMP_R | PMP_W;          /* RW, unlocked */
#elif defined(PULSAR_JOURNAL_UNLOCKED)
    unsigned long cfg = PMP_A_NAPOT | PMP_R;                  /* RO, unlocked */
#else
    unsigned long cfg = PMP_A_NAPOT | PMP_R | PMP_L;          /* RO, LOCKED   */
#endif
    write_csr(pmpcfg0, cfg);
}

void pmp_sample(uint32_t w[PMP_RAW_WORDS], char *digest_hex)
{
    w[0]=read_csr(pmpcfg0); w[1]=read_csr(pmpcfg1); w[2]=read_csr(pmpcfg2); w[3]=read_csr(pmpcfg3);
    w[4]=read_csr(pmpaddr0);   w[5]=read_csr(pmpaddr1);   w[6]=read_csr(pmpaddr2);   w[7]=read_csr(pmpaddr3);
    w[8]=read_csr(pmpaddr4);   w[9]=read_csr(pmpaddr5);   w[10]=read_csr(pmpaddr6);  w[11]=read_csr(pmpaddr7);
    w[12]=read_csr(pmpaddr8);  w[13]=read_csr(pmpaddr9);  w[14]=read_csr(pmpaddr10); w[15]=read_csr(pmpaddr11);
    w[16]=read_csr(pmpaddr12); w[17]=read_csr(pmpaddr13); w[18]=read_csr(pmpaddr14); w[19]=read_csr(pmpaddr15);
    /* mseccfg (0x747), the Smepmp machine security configuration. Its RLB
       bit ("Rule Lock Bypass") lets a locked entry be rewritten, so effective
       immutability is (L && !RLB) -- how the core computes it too
       (cv32e40s_cs_registers.sv: `pmpncfg_locked[i] = pmpncfg_rdata[i].lock
       && !pmp_mseccfg_rdata.rlb`). Attesting L alone reports a lock that is
       not one. */
    w[20]=read_csr(0x747);

    uint8_t d[SHA256_DIGEST_LEN];
    sha256(w, PMP_RAW_WORDS * sizeof(uint32_t), d);
    to_hex(d, SHA256_DIGEST_LEN, digest_hex);
}

int pmp_raw_covers_journal(const uint32_t w[PMP_RAW_WORDS])
{
    return (PMP_RAW_CFG(w, 0) & (0x3u << 3)) == (uint32_t)PMP_A_NAPOT
        && w[4] == (uint32_t)journal_napot();
}

int pmp_exploit(void)
{
    /* try to widen entry 0 to R/W: succeeds only if it was NOT locked */
    write_csr(pmpcfg0, PMP_A_NAPOT | PMP_R | PMP_W);
    g_trapped = 0;
    journal_region[0] = 0x5a;                  /* store faults if still RO */
    __asm__ volatile ("fence" ::: "memory");
    return (g_trapped == 0) ? 1 : 0;           /* 1 = store landed = pwned */
}
