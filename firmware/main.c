/* PULSAR-V firmware, QEMU model: drive the update lifecycle to COMMITTED,
   commit and attest through the same evidence module as the board payload
   (evidence.c), sign and emit the report.

   What is modelled rather than real here: the bootloader/attestation-code
   hashes are SHA-256 of fixed labels, the I/O gate is a firmware backing
   array whose enforcement and one-shot latch are emulated in iopu.c, and the
   "external master" is dma_write() on the same core. The CPU gate is real
   (QEMU -cpu rv32,smepmp=true), and so is the order of the commit. Build
   flags pick the scenario:
     PULSAR_WEAKEN_PMP / PULSAR_JOURNAL_UNLOCKED   CPU gate (pmp.c)
     PULSAR_IOPU_OPEN  / PULSAR_IOPU_TOCTOU        I/O gate */
#include <stddef.h>
#include "uart.h"
#include "sha256.h"
#include "report.h"
#include "pmp.h"
#include "iopu.h"
#include "evidence.h"

size_t strlen(const char *s);   /* from util.c */

#define SIFIVE_TEST 0x100000u
#define FINISHER_PASS 0x5555u
static void qemu_exit(void) { *(volatile unsigned int *)SIFIVE_TEST = FINISHER_PASS; }

volatile int g_trapped;                            /* set by trap_vec in start.S */

static const char KEY[] = "pulsar-demo-key";      /* placeholder for Ed25519 */
static const char NONCE[] = "b1946ac92492d2347c6235b4d2611184";

/* the previous image, identified by label; the active one is the slot */
static const char image_a[]  = "PULSAR-V demo firmware image v16 (slot A)";
static const char manifest[] = "manifest:v17:target=B:min=17";

static void hash_hex(const void *data, size_t len, char *out /*>=65*/)
{
    uint8_t d[SHA256_DIGEST_LEN];
    sha256(data, len, d);
    to_hex(d, SHA256_DIGEST_LEN, out);
}
static void label_hex(const char *label, char *out) { hash_hex(label, strlen(label), out); }

static void put_x8(uint8_t v)
{
    uart_putc("0123456789abcdef"[(v >> 4) & 0xf]);
    uart_putc("0123456789abcdef"[v & 0xf]);
}

/* Simulated update-lifecycle state machine (md sec 17). Logs transitions;
   the trusted commit fills the journal fields the report will attest. */
static void run_lifecycle(report_t *r)
{
    const char *states[] = { "IDLE", "STAGED", "VERIFIED", "BOOTING_CANDIDATE",
                             "SELF_TEST_PENDING", "CONFIRMED", "COMMITTED" };
    for (unsigned i = 0; i < sizeof(states)/sizeof(states[0]); i++) {
        uart_puts("[lifecycle] "); uart_puts(states[i]); uart_puts("\n");
    }
    r->update_state        = "COMMITTED";
    r->confirmation_status = "CONFIRMED";
    r->failure_code        = "NONE";
    r->boot_attempt_counter = 1;
}

int main(void)
{
    static report_t r;
    static evidence_cost_t cost;
    char sig[65];

#if defined(PULSAR_IOPU_TIDY)
    const int dma_writable = 1, lock = 0;   /* open and UNLOCKED, relocked later */
#elif defined(PULSAR_IOPU_OPEN)
    const int dma_writable = 1, lock = 1;   /* DMA-writable, locked (exposure) */
#elif defined(PULSAR_IOPU_TOCTOU)
    const int dma_writable = 0, lock = 0;   /* protected but UNLOCKED          */
#else
    const int dma_writable = 0, lock = 1;   /* protected and locked (defended) */
#endif

    uart_puts("PULSAR-V firmware: M-mode boot OK\n");

    /* establish CPU isolation before measuring/committing */
    pmp_setup();

    /* --- static/identity claims --- */
    r.profile    = "PULSAR-V-v3-decodable-isolation-state";
    r.device_id  = "urn:pulsarv:dev:0001";
    r.nonce      = NONCE;
    r.boot_epoch = 42;

    /* --- boot claims (hashes synthetic) --- */
    r.boot_rom_id = "rom-v1";
    label_hex("BOOTLOADER_CODE_v1", r.bootloader_hash);
    label_hex("ATTESTATION_CODE_v1", r.attestation_code_hash);
    r.secure_boot_result = "SUCCESS";

    /* --- staging, outside W --- */
    stage_image_into_slot();
    r.active_slot = "B";
    r.active_version = 17;
    r.previous_slot = "A";
    hash_hex(image_a, sizeof(image_a) - 1, r.previous_image_hash);
    r.previous_version = 16;
    run_lifecycle(&r);

    /* --- the commit, T_c: gate programmed and locked, CPU gate sampled,
       slot hashed, gate latched (evidence.h) --- */
    evidence_commit(&r, dma_writable, lock, &cost);

    /* --- the commit record: lifecycle digests over the recorded image --- */
    hash_hex(manifest, sizeof(manifest) - 1, r.manifest_digest);
    /* transaction_id = H(manifest_digest || active_image_hash || slot || nonce) */
    {
        char tbuf[200]; size_t n = 0;
        const char *parts[] = { r.manifest_digest, r.active_image_hash, r.active_slot, r.nonce };
        for (unsigned p = 0; p < 4; p++)
            for (const char *c = parts[p]; *c && n < sizeof(tbuf); c++) tbuf[n++] = *c;
        hash_hex(tbuf, n, r.transaction_id);
    }
    r.journal_sequence_number = r.boot_epoch;   /* checked by lc.journal_consistent */
    /* journal_digest over the committed lifecycle fields */
    {
        char jbuf[256]; size_t n = 0;
        const char *parts[] = { r.transaction_id, r.manifest_digest, r.update_state,
                                r.confirmation_status, r.active_image_hash };
        for (unsigned p = 0; p < 5; p++)
            for (const char *c = parts[p]; *c && n < sizeof(jbuf); c++) jbuf[n++] = *c;
        hash_hex(jbuf, n, r.journal_digest);
    }

    /* --- rollback claims --- */
    r.rollback_counter_before = 16;
    r.rollback_counter_after  = 17;
    r.min_allowed_version     = 17;
    r.rollback_policy = "NO_NORMAL_BOOT_BELOW_COUNTER";

    /* --- W: the adversary acts after the commit --- */
    {
        /* CPU side: widen the journal entry, which lands only if unlocked */
        int pwned = pmp_exploit();
        uart_puts("[exploit] journal store landed="); uart_puts(pwned ? "1" : "0");
        uart_puts(" (blocked_by_pmp="); uart_puts(pwned ? "0" : "1"); uart_puts(")\n");
    }
#ifdef PULSAR_IOPU_TOCTOU
    iopu_reopen();                           /* attacker widens slot after commit */
#endif
    {
        /* I/O side: the modelled external master writes the active slot */
        volatile uint8_t *slot = iopu_slot();
        uint8_t before = slot[0];
        int landed = dma_write((uintptr_t)slot, 0xdd);
        uint8_t after = slot[0];
        uart_puts("[dma-attack] active-slot write landed="); uart_puts(landed ? "1" : "0");
        uart_puts(" (iopu_blocked="); uart_puts(landed ? "0" : "1");
        uart_puts(", byte "); put_x8(before); uart_puts("->"); put_x8(after);
        uart_puts(")\n");
    }

#ifdef PULSAR_IOPU_TIDY
    iopu_configure_mode(0, 1);               /* restore golden + LOCK before T_a */
#endif
    /* --- the attestation-time sample, T_a --- */
    evidence_attest(&r, &cost);
    uart_puts("[image] rehash_required="); uart_puts(r.image_rehash_required ? "1" : "0");
    uart_puts("\n");

    /* --- recovery claims --- */
    r.recovery_mode = 0; r.degraded_mode = 0; r.fallback_slot_allowed = 0;

    /* --- sign + emit --- */
    report_sign(&r, KEY, sizeof(KEY) - 1, sig);
    report_emit(&r, sig);

    qemu_exit();
    return 0;
}
