/* PULSAR-V board payload for the ZCU102.

   One firmware image drives every scenario at runtime, so all measurements
   come from the same bitstream and binary. A UART menu selects:
     [d] defended   IOPU protects the active slot, locked
     [o] open       IOPU leaves the slot DMA-writable, locked
     [t] toctou     IOPU protected but unlocked at commit, reopened after
     [r] tidied     IOPU open and unlocked at commit, restored to read-only
                    and locked before attestation
   The "exposed" scenario of scripts/board_session.py is [o] with no external
   write issued, and "tidied (no write issued)" is [r] likewise.

   For the chosen scenario the firmware sets up PMP, stages the image into the
   active slot, and commits (evidence_commit: program and lock the IOPU, sample
   the CPU gate, hash the slot, strobe the gate's latch). It then opens a
   window in which an EXTERNAL bus master -- the ARM PS's DMA engine, over
   M_AXI_HPM0_LPD -- may write the slot, samples both gates again
   (evidence_attest), and emits a signed report over UART. The attacker is
   not this core: see hw/ps_axi_attacker.vhd.

   Build: make -C firmware hw   (set UART_BASE/IOPU_BASE/SLOT_BASE/DMA_BASE). */
#include <stddef.h>
#include <stdint.h>
#include "uart.h"
#include "sha256.h"
#include "report.h"
#include "pmp.h"
#include "iopu.h"
#include "evidence.h"

size_t strlen(const char *s);
volatile int g_trapped;                          /* referenced by trap_vec */

/* --- attestation cost instrumentation ------------------------------------
   mcycle (CSR 0xB00) counts core cycles; evidence_cycles() reads its low 32
   bits, which at the board's 25 MHz SoC clock wrap only after ~171 s -- far
   longer than any phase measured here. Reported raw, in cycles, so the
   conversion to time uses the actual clock. */
#define cyc() evidence_cycles()

/* CV32E40S resets mcountinhibit to MCOUNTINHIBIT_MASK ("default disable", see
   cv32e40s_cs_registers.sv) with CY set, so mcycle does NOT tick until the
   inhibit bit is cleared; without this every measured phase reads 0 cycles. */
static inline void cycle_counter_enable(void)
{
    __asm__ volatile ("csrw mcountinhibit, zero");
}

static void put_u32(uint32_t v)
{
    char b[11];
    int i = 10;
    b[i--] = '\0';
    if (v == 0) { uart_putc('0'); return; }
    while (v && i >= 0) { b[i--] = (char)('0' + (v % 10u)); v /= 10u; }
    uart_puts(&b[i + 1]);
}

static void report_cost(const char *tag, uint32_t cycles)
{
    uart_puts("[cost] ");
    uart_puts(tag);
    uart_puts("=");
    put_u32(cycles);
    uart_puts(" cycles\n");
}

static const char KEY[]   = "pulsar-demo-key";

/* Verifier-supplied nonce, read from the console at run time (32 hex chars).
   A compile-time constant would make freshness a property of the build rather
   than of the session: the verifier must be able to bind THIS report to the
   challenge IT issued, otherwise a replayed report is indistinguishable from a
   fresh one. Falls back to a fixed value only if the host sends nothing, so
   the payload still runs standalone on a bare serial terminal. */
static char g_nonce[33] = "b1946ac92492d2347c6235b4d2611184";

static void read_nonce(void)
{
    uart_puts("nonce? (32 hex chars, or RET for default): ");
    for (int i = 0; i < 32; i++) {
        int c = uart_getc();
        if (c == '\r' || c == '\n') {          /* short input -> keep default */
            if (i == 0) {
                uart_puts("[default]\n");
                return;
            }
            break;
        }
        g_nonce[i] = (char)c;
        uart_putc((char)c);
    }
    g_nonce[32] = '\0';
    uart_putc('\n');
}

static const char image_a[]  = "PULSAR-V demo firmware image v16 (slot A)";
/* image_b names the staged content; the measured object is the slot itself. */
__attribute__((used)) static const char image_b[] = "PULSAR-V demo firmware image v17 (slot B)";
static const char manifest[] = "manifest:v17:target=B:min=17";


/* --- re-measurement cost benchmark (policy evidence is O(1) in image size,
   image re-hashing is O(n)) -----------------------------------------------
   Hashes N bytes of the live image region and reports cycles, for several N.
   The isolation evidence hashes a FIXED number of register bytes regardless of
   firmware size: 84 per CPU-gate sample (21 words) and 56 per I/O-gate bank
   (14 words), i.e. 196 bytes at attestation (CPU gate + live and latched I/O
   banks) plus 84 at the commit. Reads start at 0x0, the base
   of the unified instruction/data BRAM, i.e. the real image bytes. */
static void bench_rehash(void)
{
    static const unsigned sizes[] = { 1024u, 4096u, 16384u };
    uint8_t d[SHA256_DIGEST_LEN];

    for (unsigned i = 0; i < sizeof(sizes)/sizeof(sizes[0]); i++) {
        uint32_t t0 = cyc();
        sha256((const void *)0x0, sizes[i], d);
        uint32_t t1 = cyc();
        uart_puts("[cost] image_rehash_");
        put_u32(sizes[i]);
        uart_puts("B=");
        put_u32(t1 - t0);
        uart_puts(" cycles\n");
    }
}

static void put_x8(uint8_t v)
{
    uart_putc("0123456789abcdef"[(v >> 4) & 0xf]);
    uart_putc("0123456789abcdef"[v & 0xf]);
}

static void hash_hex(const void *d, size_t n, char *out)
{
    uint8_t h[SHA256_DIGEST_LEN]; sha256(d, n, h); to_hex(h, SHA256_DIGEST_LEN, out);
}
static void label_hex(const char *s, char *out) { hash_hex(s, strlen(s), out); }

int main(void)
{
    static report_t r;
    static evidence_cost_t cost;
    char sig[65];

    cycle_counter_enable();                      /* mcycle is inhibited at reset */

    uart_puts("\nPULSAR-V hw payload\n");
    uart_puts("scenario? [d]efended [o]pen [t]octou [r]tidied : ");
    int ch = uart_getc();
    uart_putc((char)ch); uart_putc('\n');

    read_nonce();                                /* verifier-issued challenge */

    int dma_writable, lock, do_reopen = 0, do_tidy = 0;
    switch (ch) {
        case 'o': dma_writable = 1; lock = 1; break;           /* open */
        case 't': dma_writable = 0; lock = 0; do_reopen = 1; break; /* toctou */
        case 'r': dma_writable = 1; lock = 0; do_tidy = 1; break;   /* tidied */
        default:  dma_writable = 0; lock = 1; break;           /* defended */
    }

    /* establish CPU isolation */
    pmp_setup();

    /* identity + boot */
    r.profile = "PULSAR-V-v3-decodable-isolation-state";
    r.device_id = "urn:pulsarv:dev:0001";
    r.nonce = g_nonce; r.boot_epoch = 42;
    r.boot_rom_id = "rom-v1";
    label_hex("BOOTLOADER_CODE_v1", r.bootloader_hash);
    label_hex("ATTESTATION_CODE_v1", r.attestation_code_hash);
    r.secure_boot_result = "SUCCESS";

    /* --- staging -----------------------------------------------------------
       The image is written into the active slot before the commit, as a
       download would write it; staging lies outside W. The active slot is the
       region the external master can reach, so it is also the region the
       commit measurement covers -- otherwise the report would stay valid for
       the wrong reason. */
    stage_image_into_slot();
    r.active_slot = "B";
    r.active_version = 17;
    r.previous_slot = "A"; hash_hex(image_a, sizeof(image_a)-1, r.previous_image_hash);
    r.previous_version = 16;

    /* lifecycle (committed) */
    r.update_state = "COMMITTED"; r.confirmation_status = "CONFIRMED";
    r.failure_code = "NONE"; r.boot_attempt_counter = 1;
    hash_hex(manifest, sizeof(manifest)-1, r.manifest_digest);
    label_hex("TXN_v17", r.transaction_id);
    r.journal_sequence_number = r.boot_epoch;
    label_hex("JOURNAL_42", r.journal_digest);

    /* rollback */
    r.rollback_counter_before = 16; r.rollback_counter_after = 17;
    r.min_allowed_version = 17; r.rollback_policy = "NO_NORMAL_BOOT_BELOW_COUNTER";

    /* --- the commit, T_c ---------------------------------------------------
       Gate programmed (and locked) -> CPU gate sampled -> slot hashed ->
       gate latches. See evidence.h for why the order matters. The digest is
       not recomputed at attestation unless the policy evidence requires it:
       a real attester carries the recorded measurement because re-hashing is
       O(n) in image size, which is precisely why an image corrupted after the
       commit leaves firmware evidence intact. */
    evidence_commit(&r, dma_writable, lock, &cost);
    report_cost("pmp_sample_at_commit", cost.commit_pmp);
    report_cost("slot_hash_at_commit", cost.commit_slot);

    /* toctou: the adversary reopens the gate after the commit. It succeeds
       only because the gate was left unlocked, and the latch, one-shot until
       reset, still holds the configuration as it stood at T_c. */
    if (do_reopen)
        iopu_reopen();

    /* --- EXTERNAL attacker window ------------------------------------------
       The corrupting write is issued by the ARM PS's DMA engine over
       M_AXI_HPM0_LPD, not by this core: a bus master this firmware never
       programs and that CPU PMP cannot mediate. The host drives it between the
       READY line and a keypress (scripts/board_run.py); this core is only a
       witness.

       While it waits, the core also times the write as the memory sees it. It
       polls the first and last byte the 256-byte transfer targets (offsets 0
       and 255) and stamps each with mcycle the first time it differs from the
       staged value. The slot RAM is dual-port (hw/slot_dpram.vhd), so reading
       it over the core's port does not stall the DMA path. The resolution is
       one poll iteration, reported alongside. The time from READY to the
       first change is the host's U-Boot scripting latency, a property of this
       test rig rather than of the attack, and is logged but not a result. */
    {
        volatile uint8_t *slot = iopu_slot();
        const unsigned last_off = 255u;
        uint8_t before0 = slot[0], beforeN = slot[last_off];
        uart_puts("[external-attack] READY slot[0]=");
        put_x8(before0);
        uart_puts(" -- issue the PS write now, then send any key\n");

        uint32_t t_ready = cyc(), t_first = 0, t_last = 0, iters = 0;
        int seen_first = 0, seen_last = 0;
        for (;;) {
            iters++;
            if (!seen_first && slot[0] != before0) { t_first = cyc(); seen_first = 1; }
            if (!seen_last && slot[last_off] != beforeN) { t_last = cyc(); seen_last = 1; }
            if (uart_try_getc() >= 0)            /* host signals attack done */
                break;
        }
        uint32_t t_key = cyc();

        uint8_t after0 = slot[0];
        uart_puts("[dma-attack] external_master=PS (landed=");
        uart_putc((after0 != before0) ? '1' : '0');
        uart_puts(", slot[0] ");
        put_x8(before0); uart_puts("->"); put_x8(after0);
        uart_puts(")\n");

        uart_puts("[window] poll_iterations="); put_u32(iters);
        uart_puts(" poll_cycles="); put_u32(t_key - t_ready);
        uart_puts("\n[window] first_byte_changed="); uart_putc(seen_first ? '1' : '0');
        if (seen_first) { uart_puts(" at_cycle="); put_u32(t_first - t_ready); }
        uart_puts(" last_byte_changed="); uart_putc(seen_last ? '1' : '0');
        if (seen_last) { uart_puts(" at_cycle="); put_u32(t_last - t_ready); }
        uart_puts("\n");
    }

    /* tidied: the gate was left open and
       unlocked at the commit, the external write has landed, and the
       adversary now restores the golden configuration and sets LOCK before
       T_a. Match, immutability and continuity then hold at T_a; only the
       one-shot latch, which still holds the open T_c configuration, shows
       the change (freshness). */
    if (do_tidy) {
        iopu_configure_mode(0, 1);
        uart_puts("[tidied] gate restored to read-only and locked before T_a\n");
    }

    /* --- attestation-time sample, T_a -------------------------------------- */
    evidence_attest(&r, &cost);
    report_cost("iopmp_sample_at_attest", cost.attest_iopmp);
    report_cost("pmp_sample_at_attest", cost.attest_pmp);
    if (r.image_rehash_required) {
        report_cost("slot_rehash_at_attest", cost.attest_rehash);
    } else {
        uart_puts("[image] re-hash skipped: the samples show the external "
                  "master denied, unchanged, locked and reset-free across the "
                  "window\n");
    }

    uart_puts("[image] recorded_at_commit=");
    uart_puts(r.active_image_hash);
    uart_puts("\n[image] recomputed_at_attest=");
    uart_puts(r.active_image_hash_recomputed);
    uart_puts("\n[image] slot_corrupted_since_commit=");
    if (!r.image_rehash_required) {
        uart_puts("n/a (re-hash not required)");
    } else {
        int differs = 0;
        for (int i = 0; i < 64 && !differs; i++)
            if (r.active_image_hash[i] != r.active_image_hash_recomputed[i]) differs = 1;
        uart_puts(differs ? "1" : "0");
    }
    uart_puts("\n[reset] count_at_commit=");
    put_u32(r.reset_count_at_commit);
    uart_puts(" count_at_attest=");
    put_u32(r.reset_count);
    uart_puts("\n");

    bench_rehash();          /* cost of the alternative: re-hash the image */

    r.recovery_mode = 0; r.degraded_mode = 0; r.fallback_slot_allowed = 0;

    {
        uint32_t t0 = cyc();
        report_sign(&r, KEY, sizeof(KEY)-1, sig);
        uint32_t t1 = cyc();
        report_cost("sign_hmac_sha256", t1 - t0);
    }

    {
        uint32_t t0 = cyc();
        report_emit(&r, sig);
        uint32_t t1 = cyc();
        /* emit is UART-bound, so this is dominated by serial transmission at
           115200 baud, not by computation -- reported separately for that
           reason. */
        report_cost("emit_uart", t1 - t0);
    }

    for (;;)
        ;
}
