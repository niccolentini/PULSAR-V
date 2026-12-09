/* Report serialization: TBS (signed) + JSON (transport).
   TBS field order MUST match verifier/pulsar_verifier.py TBS_FIELDS. */
#include "report.h"
#include "sha256.h"
#include "uart.h"

/* ---- tiny bounded string builder ---- */
typedef struct { char *buf; size_t cap; size_t len; int ovf; } sb;

/* An overflowing builder records it rather than silently truncating: a
   truncated TBS would be signed and then fail verification for no visible
   reason, or worse, leave a trailing claim unsigned. */
static void sb_c(sb *s, char c)
{
    if (s->len + 1 < s->cap) s->buf[s->len++] = c;
    else s->ovf = 1;
}
static void sb_s(sb *s, const char *p) { while (*p) sb_c(s, *p++); }
static void sb_i(sb *s, int v)
{
    char t[12]; int n = 0;
    if (v < 0) { sb_c(s, '-'); v = -v; }
    do { t[n++] = '0' + v % 10; v /= 10; } while (v);
    while (n--) sb_c(s, t[n]);
}
static void sb_b(sb *s, int v) { sb_s(s, v ? "true" : "false"); }
static void sb_x(sb *s, uint32_t v)
{
    for (int k = 28; k >= 0; k -= 4) sb_c(s, "0123456789abcdef"[(v >> k) & 0xf]);
}
/* A raw register sample: 8-hex-digit words joined by commas. */
static void sb_raw(sb *s, const uint32_t *w, int n)
{
    for (int i = 0; i < n; i++) { if (i) sb_c(s, ','); sb_x(s, w[i]); }
}

/* ---- TBS: newline-joined values in a fixed, documented order ---- */
size_t report_tbs(const report_t *r, char *out, size_t cap)
{
    sb s = { out, cap, 0, 0 };
    #define F_S(x) do { sb_s(&s, (x)); sb_c(&s, '\n'); } while (0)
    #define F_I(x) do { sb_i(&s, (x)); sb_c(&s, '\n'); } while (0)
    #define F_B(x) do { sb_b(&s, (x)); sb_c(&s, '\n'); } while (0)
    #define F_R(x, n) do { sb_raw(&s, (x), (n)); sb_c(&s, '\n'); } while (0)

    F_S(r->profile); F_S(r->device_id); F_S(r->nonce); F_I(r->boot_epoch);
    F_S(r->boot_rom_id); F_S(r->bootloader_hash); F_S(r->attestation_code_hash); F_S(r->secure_boot_result);
    F_S(r->active_slot); F_S(r->active_image_hash); F_I(r->active_version);
    F_S(r->previous_slot); F_S(r->previous_image_hash); F_I(r->previous_version);
    F_S(r->transaction_id); F_S(r->manifest_digest); F_S(r->update_state); F_S(r->confirmation_status);
    F_I(r->boot_attempt_counter); F_I(r->journal_sequence_number); F_S(r->journal_digest); F_S(r->failure_code);
    F_I(r->rollback_counter_before); F_I(r->rollback_counter_after); F_I(r->min_allowed_version); F_S(r->rollback_policy);
    F_B(r->pmp_present); F_B(r->epmp_present);
    F_R(r->pmp_config_raw, PMP_RAW_WORDS); F_S(r->pmp_config_digest);
    F_R(r->pmp_config_raw_at_commit, PMP_RAW_WORDS); F_S(r->pmp_config_digest_at_commit);
    F_B(r->pmp_critical_locked); F_S(r->journal_region_status);
    F_B(r->iopmp_present); F_B(r->iopmp_enabled);
    F_R(r->iopmp_config_raw, IOPMP_RAW_WORDS); F_S(r->iopmp_config_digest);
    F_R(r->iopmp_config_raw_at_commit, IOPMP_RAW_WORDS); F_S(r->iopmp_config_digest_at_commit);
    F_B(r->active_slot_dma_writable_after_commit);
    F_I((int)r->reset_count_at_commit); F_I((int)r->reset_count);
    F_B(r->image_rehash_required); F_S(r->active_image_hash_recomputed);
    F_B(r->recovery_mode); F_B(r->degraded_mode); F_B(r->fallback_slot_allowed);

    #undef F_S
    #undef F_I
    #undef F_B
    #undef F_R
    if (s.ovf)
        return 0;
    /* drop the trailing '\n' so both sides join with a pure separator */
    if (s.len > 0) s.len--;
    return s.len;
}

void report_sign(const report_t *r, const void *key, size_t keylen, char *sig)
{
    static char tbs[4096];
    size_t n = report_tbs(r, tbs, sizeof tbs);
    if (n == 0) {
        /* Refuse to sign rather than sign a truncated claim string. */
        uart_puts("[fatal] TBS does not fit its buffer; report not signed\n");
        for (;;)
            ;
    }
    uint8_t mac[SHA256_DIGEST_LEN];
    hmac_sha256(key, keylen, tbs, n, mac);
    to_hex(mac, SHA256_DIGEST_LEN, sig);
}

/* ---- JSON emission (order irrelevant; verifier reparses) ---- */
static void kv_s(const char *k, const char *v, int comma)
{
    uart_puts("    \""); uart_puts(k); uart_puts("\": \""); uart_puts(v);
    uart_puts(comma ? "\",\n" : "\"\n");
}
static void kv_i(const char *k, int v, int comma)
{
    char t[12]; sb s = { t, sizeof t, 0, 0 }; sb_i(&s, v); sb_c(&s, 0);
    uart_puts("    \""); uart_puts(k); uart_puts("\": "); uart_puts(t);
    uart_puts(comma ? ",\n" : "\n");
}
static void kv_b(const char *k, int v, int comma)
{
    uart_puts("    \""); uart_puts(k); uart_puts("\": ");
    uart_puts(v ? "true" : "false"); uart_puts(comma ? ",\n" : "\n");
}
static void kv_raw(const char *k, const uint32_t *w, int n, int comma)
{
    char t[IOPMP_RAW_WORDS > PMP_RAW_WORDS ? IOPMP_RAW_WORDS * 9 + 1
                                           : PMP_RAW_WORDS * 9 + 1];
    sb s = { t, sizeof t, 0, 0 };
    sb_raw(&s, w, n);
    sb_c(&s, 0);
    kv_s(k, t, comma);
}
static void obj(const char *k) { uart_puts("  \""); uart_puts(k); uart_puts("\": {\n"); }
static void obj_end(int comma) { uart_puts(comma ? "  },\n" : "  }\n"); }

void report_emit(const report_t *r, const char *sig)
{
    uart_puts("-----BEGIN PULSAR-V REPORT-----\n");
    uart_puts("{\n");
    uart_puts("  \"profile\": \""); uart_puts(r->profile); uart_puts("\",\n");
    uart_puts("  \"device_id\": \""); uart_puts(r->device_id); uart_puts("\",\n");
    uart_puts("  \"nonce\": \""); uart_puts(r->nonce); uart_puts("\",\n");
    uart_puts("  \"boot_epoch\": "); { char t[12]; sb s={t,sizeof t,0,0}; sb_i(&s,r->boot_epoch); sb_c(&s,0); uart_puts(t);} uart_puts(",\n");

    obj("boot");
    kv_s("boot_rom_id", r->boot_rom_id, 1);
    kv_s("bootloader_hash", r->bootloader_hash, 1);
    kv_s("attestation_code_hash", r->attestation_code_hash, 1);
    kv_s("secure_boot_result", r->secure_boot_result, 0);
    obj_end(1);

    obj("firmware");
    kv_s("active_slot", r->active_slot, 1);
    kv_s("active_image_hash", r->active_image_hash, 1);
    kv_b("image_rehash_required", r->image_rehash_required, 1);
    kv_s("active_image_hash_recomputed", r->active_image_hash_recomputed, 1);
    kv_i("active_version", r->active_version, 1);
    kv_s("previous_slot", r->previous_slot, 1);
    kv_s("previous_image_hash", r->previous_image_hash, 1);
    kv_i("previous_version", r->previous_version, 0);
    obj_end(1);

    obj("lifecycle");
    kv_s("transaction_id", r->transaction_id, 1);
    kv_s("manifest_digest", r->manifest_digest, 1);
    kv_s("update_state", r->update_state, 1);
    kv_s("confirmation_status", r->confirmation_status, 1);
    kv_i("boot_attempt_counter", r->boot_attempt_counter, 1);
    kv_i("journal_sequence_number", r->journal_sequence_number, 1);
    kv_s("journal_digest", r->journal_digest, 1);
    kv_s("failure_code", r->failure_code, 0);
    obj_end(1);

    obj("rollback");
    kv_i("rollback_counter_before", r->rollback_counter_before, 1);
    kv_i("rollback_counter_after", r->rollback_counter_after, 1);
    kv_i("min_allowed_version", r->min_allowed_version, 1);
    kv_s("rollback_policy", r->rollback_policy, 0);
    obj_end(1);

    obj("isolation");
    kv_b("pmp_present", r->pmp_present, 1);
    kv_b("epmp_present", r->epmp_present, 1);
    kv_raw("pmp_config_raw", r->pmp_config_raw, PMP_RAW_WORDS, 1);
    kv_s("pmp_config_digest", r->pmp_config_digest, 1);
    kv_raw("pmp_config_raw_at_commit", r->pmp_config_raw_at_commit, PMP_RAW_WORDS, 1);
    kv_s("pmp_config_digest_at_commit", r->pmp_config_digest_at_commit, 1);
    kv_b("pmp_critical_locked", r->pmp_critical_locked, 1);
    kv_s("journal_region_status", r->journal_region_status, 0);
    obj_end(1);

    obj("iopmp");
    kv_b("present", r->iopmp_present, 1);
    kv_b("enabled", r->iopmp_enabled, 1);
    kv_raw("iopmp_config_raw", r->iopmp_config_raw, IOPMP_RAW_WORDS, 1);
    kv_s("iopmp_config_digest", r->iopmp_config_digest, 1);
    kv_raw("iopmp_config_raw_at_commit", r->iopmp_config_raw_at_commit, IOPMP_RAW_WORDS, 1);
    kv_s("iopmp_config_digest_at_commit", r->iopmp_config_digest_at_commit, 1);
    kv_b("active_slot_dma_writable_after_commit", r->active_slot_dma_writable_after_commit, 1);
    kv_i("reset_count_at_commit", (int)r->reset_count_at_commit, 1);
    kv_i("reset_count", (int)r->reset_count, 0);
    obj_end(1);

    obj("recovery");
    kv_b("recovery_mode", r->recovery_mode, 1);
    kv_b("degraded_mode", r->degraded_mode, 1);
    kv_b("fallback_slot_allowed", r->fallback_slot_allowed, 0);
    obj_end(1);

    uart_puts("  \"signature\": \""); uart_puts(sig); uart_puts("\"\n");
    uart_puts("}\n");
    uart_puts("-----END PULSAR-V REPORT-----\n");
}
