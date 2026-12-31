/* The C API from end to end. Prints "ok" on success. */
#include "pretend.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) \
    do { \
        if (!(x)) { \
            printf("line %d: %s, last error: %s\n", __LINE__, #x, pretend_error()); \
            exit(1); \
        } \
    } while (0)

static int counted, brought;
static uint64_t port_value;

static int count(pretend_machine *m, pretend_event *e, void *user) {
    counted++;
    CHECK(user == &counted && e->kind == PRETEND_ON_CODE && e->pc == e->at && pretend_pc(m) == e->pc);
    return 1;
}
static int bring(pretend_machine *m, pretend_event *e, void *user) {
    brought++;
    (void)user;
    CHECK(e->len == 8);
    CHECK(pretend_map(m, e->at & ~(uint64_t)4095, 4096, PRETEND_R | PRETEND_W) == 0);
    return 1;
}
static int ports(pretend_machine *m, pretend_event *e, void *user) {
    (void)m, (void)user;
    if (e->kind == PRETEND_ON_PORT_IN) e->value = 0x77;
    else port_value = e->at << 32 | e->value;
    return 1;
}
static uint64_t dev_read(pretend_machine *m, uint64_t offset, uint32_t len, void *user) {
    (void)m, (void)len;
    return offset + *(int *)user;
}
static void dev_write(pretend_machine *m, uint64_t offset, uint32_t len, uint64_t value, void *user) {
    (void)m, (void)len;
    *(int *)user = (int)(offset + value);
}

#define REFUSED(x) \
    do { \
        pretend_new("z80"); \
        CHECK(x); \
        CHECK(*pretend_error() && !strstr(pretend_error(), "z80")); \
    } while (0)

static int never(pretend_machine *m, pretend_event *e, void *user) {
    (void)m, (void)e, (void)user;
    CHECK(!"called");
    return 0;
}
static void null_everywhere(pretend_machine *m) {
    uint64_t v = 0x1000;
    uint32_t n = 0;
    size_t len;
    pretend_region r;
    pretend_state *s = pretend_snapshot(m);
    pretend_registers *x = pretend_context(m);
    REFUSED(!pretend_new(NULL) && !pretend_models(NULL) && !pretend_load(NULL, 100));
    REFUSED(!strcmp(pretend_end_text(NULL), ""));
    REFUSED(pretend_set_model(NULL, "haswell") < 0);
    REFUSED(!pretend_model(NULL));
    REFUSED(pretend_map(NULL, 0, 4096, 7) < 0);
    REFUSED(pretend_map_host(NULL, 0, 4096, 7, &v) < 0);
    REFUSED(pretend_map_device(NULL, 0, 4096, dev_read, NULL, dev_write, NULL) < 0);
    REFUSED(pretend_unmap(NULL, 0, 4096) < 0);
    REFUSED(pretend_protect(NULL, 0, 4096, 7) < 0);
    REFUSED(!pretend_regions(NULL, &r, 1));
    REFUSED(pretend_read(NULL, 0, &v, 8) < 0);
    REFUSED(pretend_write(NULL, 0, &v, 8) < 0);
    REFUSED(pretend_read_virtual(NULL, 0, &v, 8) < 0);
    REFUSED(pretend_write_virtual(NULL, 0, &v, 8) < 0);
    REFUSED(pretend_translate(NULL, 0, &v) < 0);
    REFUSED(pretend_own_pages(NULL, 1) < 0);
    REFUSED(pretend_forget_pages(NULL, 0, 1) < 0);
    REFUSED(pretend_forget_code(NULL) < 0);
    REFUSED(pretend_limit_memory(NULL, 1) < 0);
    REFUSED(pretend_get(NULL, "rax", &v) < 0);
    REFUSED(pretend_set(NULL, "rax", 1) < 0);
    REFUSED(pretend_reg_number(NULL, "rax") < 0);
    REFUSED(!pretend_reg_name(NULL, 0));
    REFUSED(pretend_reg_size(NULL, 0) < 0);
    REFUSED(!pretend_reg(NULL, 0));
    REFUSED(pretend_set_reg(NULL, 0, 1) < 0);
    REFUSED(pretend_reg_bytes(NULL, 0, &v, 8) < 0);
    REFUSED(pretend_set_reg_bytes(NULL, 0, &v, 8) < 0);
    REFUSED(pretend_regs(NULL, &n, &v, 1) < 0);
    REFUSED(pretend_set_regs(NULL, &n, &v, 1) < 0);
    REFUSED(!pretend_msr(NULL, 1));
    REFUSED(pretend_set_msr(NULL, 1, 1) < 0);
    REFUSED(!pretend_pc(NULL));
    REFUSED(!pretend_count(NULL));
    REFUSED(!pretend_text(NULL, 0x1000, &n));
    REFUSED(pretend_block(NULL, 0x1000, &n, &n) < 0);
    REFUSED(!pretend_hook(NULL, PRETEND_ON_CODE, PRETEND_EVERYWHERE, never, NULL));
    REFUSED(!pretend_hook_plain(NULL, PRETEND_ON_CODE, PRETEND_EVERYWHERE, NULL, NULL));
    REFUSED(!pretend_hook_insn(NULL, "cpuid", PRETEND_EVERYWHERE, never, NULL));
    REFUSED(!pretend_hook_word(NULL, 1, 1, 4, PRETEND_EVERYWHERE, never, NULL));
    REFUSED(pretend_unhook(NULL, 1) < 0);
    REFUSED(pretend_run(NULL, &v, &v, 1, 0, 0, NULL) < 0);
    REFUSED(pretend_stop(NULL) < 0);
    REFUSED(pretend_deliver(NULL, 1) < 0);
    REFUSED(pretend_interrupt(NULL, 1) < 0);
    REFUSED(!pretend_context(NULL));
    REFUSED(pretend_context_take(NULL, x) < 0);
    REFUSED(pretend_set_context(NULL, x) < 0);
    REFUSED(!pretend_snapshot(NULL));
    REFUSED(pretend_restore(NULL, s) < 0);
    REFUSED(!pretend_save(NULL, &len));
    pretend_free(NULL);
    pretend_context_free(NULL);
    pretend_snapshot_free(NULL);
    pretend_bytes_free(NULL, 5);
    REFUSED(pretend_set_model(m, NULL) < 0);
    REFUSED(pretend_map_host(m, 0x100000, 4096, 7, NULL) < 0);
    REFUSED(pretend_regions(m, NULL, 5) == 0 && pretend_regions(m, NULL, 0) > 0);
    REFUSED(pretend_read(m, 0x1000, NULL, 8) < 0);
    REFUSED(pretend_write(m, 0x1000, NULL, 8) < 0);
    REFUSED(pretend_read_virtual(m, 0x1000, NULL, 8) < 0);
    REFUSED(pretend_write_virtual(m, 0x1000, NULL, 8) < 0);
    REFUSED(pretend_translate(m, 0x1000, NULL) < 0);
    REFUSED(pretend_get(m, "rax", NULL) < 0);
    REFUSED(pretend_get(m, NULL, &v) < 0);
    REFUSED(pretend_set(m, NULL, 1) < 0);
    REFUSED(pretend_reg_number(m, NULL) < 0);
    REFUSED(pretend_reg_bytes(m, 0, NULL, 8) < 0);
    REFUSED(pretend_set_reg_bytes(m, 0, NULL, 8) < 0);
    REFUSED(pretend_regs(m, NULL, &v, 1) < 0);
    REFUSED(pretend_regs(m, &n, NULL, 1) < 0);
    REFUSED(pretend_set_regs(m, NULL, &v, 1) < 0);
    REFUSED(pretend_set_regs(m, &n, NULL, 1) < 0);
    REFUSED(!pretend_hook(m, PRETEND_ON_CODE, PRETEND_EVERYWHERE, NULL, NULL));
    REFUSED(!pretend_hook_plain(m, PRETEND_ON_CODE, PRETEND_EVERYWHERE, NULL, NULL));
    REFUSED(!pretend_hook_insn(m, "cpuid", PRETEND_EVERYWHERE, NULL, NULL));
    REFUSED(!pretend_hook_insn(m, NULL, PRETEND_EVERYWHERE, never, NULL));
    REFUSED(!pretend_hook_word(m, 1, 1, 4, PRETEND_EVERYWHERE, NULL, NULL));
    REFUSED(pretend_run(m, &v, NULL, 1, 0, 0, NULL) < 0);
    REFUSED(pretend_context_take(m, NULL) < 0);
    REFUSED(pretend_set_context(m, NULL) < 0);
    REFUSED(pretend_restore(m, NULL) < 0);
    REFUSED(!pretend_save(m, NULL));
    CHECK(pretend_text(m, 0x1000, NULL) && pretend_block(m, 0x1000, NULL, NULL) == 0);
    CHECK(pretend_run(m, &v, NULL, 0, 1, 0, NULL) == PRETEND_END_COUNT);
    CHECK(pretend_map_device(m, 0x200000, 4096, NULL, NULL, NULL, NULL) == 0 && pretend_unmap(m, 0x200000, 4096) == 0);
    pretend_context_free(x);
    pretend_snapshot_free(s);
}
static void nonsense(pretend_machine *m) {
    uint32_t bad[2] = {0, 0xffffffff};
    uint64_t v[2] = {0, 0}, from = 0x1000;
    pretend_machine *arm = pretend_new("arm64");
    pretend_end end = {0};
    CHECK(arm);
    REFUSED(!pretend_new("") && !pretend_new("\xff\xfe\x80") && !pretend_models("z81"));
    REFUSED(pretend_set_model(m, "\xff") < 0);
    REFUSED(pretend_map(m, 0x300000, 4096, 8) < 0);
    REFUSED(pretend_map(m, 0x300000, 0, 7) < 0);
    REFUSED(pretend_map(m, 0xfffffffffffff000, 0x2000, 7) < 0);
    REFUSED(pretend_protect(m, 0x1000, 4096, 0x100) < 0);
    REFUSED(pretend_protect(m, 0x300000, 4096, 1) < 0);
    REFUSED(pretend_unmap(m, 0x300000, 4096) < 0);
    REFUSED(pretend_map_host(m, 0x300010, 4096, 7, v) < 0);
    REFUSED(pretend_read(m, 0x1000, v, (size_t)-1) < 0);
    REFUSED(pretend_write(m, 0x1000, v, (size_t)-1) < 0);
    REFUSED(pretend_get(m, "x0", v) < 0);
    REFUSED(pretend_get(m, "\xff", v) < 0);
    REFUSED(pretend_set(arm, "rax", 1) < 0);
    REFUSED(pretend_reg_size(m, bad[1]) < 0);
    REFUSED(!pretend_reg(m, bad[1]));
    REFUSED(!pretend_reg(m, 1u << 30 | 7));
    REFUSED(!pretend_reg(arm, 1u << 30 | 0x12345));
    REFUSED(pretend_set_reg(m, bad[1], 1) < 0);
    REFUSED(pretend_set_reg(m, 1u << 30 | 7, 1) < 0);
    REFUSED(pretend_reg_bytes(m, bad[1], v, 8) < 0);
    REFUSED(pretend_set_reg_bytes(m, bad[1], v, 8) < 0);
    REFUSED(pretend_regs(m, bad, v, 2) < 0);
    REFUSED(pretend_set_regs(m, bad, v, 2) < 0);
    REFUSED(pretend_regs(m, bad, v, (size_t)-1 / 2) < 0);
    REFUSED(pretend_regs(m, (uint32_t *)((char *)bad + 1), v, 1) < 0);
    CHECK(!pretend_reg_name(m, 100000));
    REFUSED(!pretend_msr(arm, 0x10));
    REFUSED(pretend_set_msr(arm, 0x10, 1) < 0);
    REFUSED(!pretend_text(m, 0x300000, NULL));
    REFUSED(pretend_block(m, 0x300000, NULL, NULL) < 0);
    REFUSED(!pretend_hook(m, 0, PRETEND_EVERYWHERE, never, NULL));
    REFUSED(!pretend_hook(m, 1u << 20, PRETEND_EVERYWHERE, never, NULL));
    REFUSED(!pretend_hook(m, PRETEND_ON_INSN | PRETEND_ON_CODE, PRETEND_EVERYWHERE, never, NULL));
    REFUSED(!pretend_hook_insn(m, "movv", PRETEND_EVERYWHERE, never, NULL));
    REFUSED(!pretend_hook_insn(arm, "mov", PRETEND_EVERYWHERE, never, NULL));
    REFUSED(!pretend_hook_word(m, 0xff, 0x90, 4, PRETEND_EVERYWHERE, never, NULL));
    REFUSED(!pretend_hook_word(arm, 0xff, 0x90, 3, PRETEND_EVERYWHERE, never, NULL));
    REFUSED(!pretend_hook_word(arm, 0xff, 0x190, 4, PRETEND_EVERYWHERE, never, NULL));
    REFUSED(pretend_unhook(m, 0) < 0);
    REFUSED(pretend_unhook(m, 12345) < 0);
    REFUSED(pretend_run(m, &from, v, (size_t)-1, 0, 0, NULL) < 0);
    REFUSED(pretend_interrupt(arm, 1) < 0);
    REFUSED(pretend_interrupt(m, 300) < 0);
    REFUSED(!strcmp(pretend_end_text(&end), ""));
    pretend_registers *x = pretend_context(arm);
    pretend_state *s = pretend_snapshot(arm);
    REFUSED(pretend_set_context(m, x) < 0);
    REFUSED(pretend_restore(m, s) < 0);
    size_t len, i;
    uint8_t *b = pretend_save(m, &len);
    CHECK(b);
    REFUSED(!pretend_load("nothing at all, but long enough to be something", 47));
    for (i = 0; i < len; i += i < 4000 ? 7 : 997) REFUSED(!pretend_load(b, i));
    pretend_bytes_free(b, 0);
    pretend_context_free(x);
    pretend_snapshot_free(s);
    pretend_free(arm);
}

static int deep, heard;
static int nested(pretend_machine *m, pretend_event *e, void *user) {
    static const uint64_t from = 0x2000, until = 0x2003;
    uint64_t at = e->at, pc = e->pc;
    (void)user;
    heard++;
    if (deep < 3) {
        deep++;
        CHECK(pretend_run(m, &from, &until, 1, 0, 0, NULL) == PRETEND_END_ADDRESS);
        deep--;
    }
    CHECK(e->at == at && pretend_pc(m) == pc);
    return 1;
}
static int forever(pretend_machine *m, pretend_event *e, void *user) {
    (void)user;
    CHECK(pretend_run(m, &e->at, NULL, 0, 0, 0, NULL) < 0);
    deep++;
    return 1;
}
static int gives_back(pretend_machine *m, pretend_event *e, void *user) {
    (void)e, (void)user;
    if (deep++ == 0) {
        uint64_t from = 0x2000;
        CHECK(pretend_run(m, &from, NULL, 0, 0, 0, NULL) == PRETEND_END_ASKED);
        CHECK(pretend_reg_number(m, "rax") >= 0);
    } else {
        pretend_free(m);
    }
    return 1;
}
static void inside(void) {
    int i;
    for (i = 0; i < 3; i++) {
        pretend_machine *m = pretend_new("x64");
        uint64_t from = 0x1000, until = 0x1002, v = 0;
        CHECK(m && pretend_map(m, 0x1000, 0x2000, PRETEND_R | PRETEND_X) == 0 && pretend_map(m, 0x8000, 0x1000, PRETEND_R | PRETEND_W) == 0);
        /* add [rdi], eax ; nop and inc rbx ; nop */
        CHECK(pretend_write(m, 0x1000, "\x01\x07\x90", 3) == 0 && pretend_write(m, 0x2000, "\x48\xff\xc3\x90", 4) == 0);
        CHECK(pretend_set(m, "rdi", 0x8000) == 0 && pretend_set(m, "rax", 5) == 0);
        deep = heard = 0;
        if (i == 0) {
            CHECK(pretend_hook(m, PRETEND_ON_CODE | PRETEND_ON_READ | PRETEND_ON_WRITE, PRETEND_EVERYWHERE, nested, NULL));
            CHECK(pretend_run(m, &from, &until, 1, 0, 0, NULL) == PRETEND_END_ADDRESS);
            CHECK(pretend_read(m, 0x8000, &v, 8) == 0 && v == 5 && heard == 3 * 4 && pretend_count(m) == 1);
            CHECK(pretend_get(m, "rbx", &v) == 0 && v == 3 * 3);
        } else if (i == 1) {
            CHECK(pretend_hook(m, PRETEND_ON_CODE, PRETEND_EVERYWHERE, forever, NULL));
            CHECK(pretend_run(m, &from, &until, 1, 0, 0, NULL) < 0 && deep == 100 && strstr(pretend_error(), "100 times"));
            CHECK(pretend_unhook(m, 1) == 0 && pretend_run(m, &from, &until, 1, 0, 0, NULL) == PRETEND_END_ADDRESS);
        } else {
            CHECK(pretend_hook(m, PRETEND_ON_CODE, PRETEND_EVERYWHERE, gives_back, NULL));
            CHECK(pretend_run(m, &from, &until, 1, 0, 0, NULL) == PRETEND_END_ASKED && deep == 2);
            continue;
        }
        pretend_free(m);
    }
}

int main(void) {
    CHECK(strstr(pretend_processors(), "x64") && strstr(pretend_processors(), "riscv64") && *pretend_version());
    CHECK(pretend_new("z80") == NULL && strstr(pretend_error(), "z80"));
    pretend_machine *m = pretend_new("x64");
    CHECK(m);
    /* mov rax, [rdi] ; add rax, rsi ; mov [rdi], rax ; out 0x10, al ; in al, 0x10 ; mov [rdx], eax ;
       mov ecx, [rdx + 8] ; nop */
    static const uint8_t code[] = {0x48, 0x8b, 0x07, 0x48, 0x01, 0xf0, 0x48, 0x89, 0x07, 0xe6, 0x10, 0xe4, 0x10, 0x89, 0x02, 0x8b, 0x4a, 0x08, 0x90};
    CHECK(pretend_map(m, 0x1000, 0x1000, PRETEND_R | PRETEND_X) == 0);
    CHECK(pretend_map(m, 0x1000, 0x1000, PRETEND_R) == -1 && *pretend_error());
    CHECK(pretend_write(m, 0x1000, code, sizeof code) == 0);
    int device = 5;
    CHECK(pretend_map_device(m, 0x9000, 0x1000, dev_read, &device, dev_write, &device) == 0);
    int rax = pretend_reg_number(m, "rax"), rdi = pretend_reg_number(m, "rdi"), rsi = pretend_reg_number(m, "rsi"), rdx = pretend_reg_number(m, "rdx");
    int rcx = pretend_reg_number(m, "rcx"), xmm = pretend_reg_number(m, "xmm5");
    CHECK(rax >= 0 && pretend_reg_number(m, "nothing") == -1 && !strcmp(pretend_reg_name(m, rax), "rax") && pretend_reg_size(m, xmm) == 16);
    uint32_t some[3] = {rdi, rsi, rdx};
    uint64_t values[3] = {0x5000, 7, 0x9010}, back[3] = {0};
    CHECK(pretend_set_regs(m, some, values, 3) == 0);
    CHECK(pretend_regs(m, some, back, 3) == 0);
    CHECK(!memcmp(values, back, sizeof back));
    uint8_t wide[16], wide2[16];
    memset(wide, 0xab, 16);
    CHECK(pretend_set_reg_bytes(m, xmm, wide, 16) == 0 && pretend_reg_bytes(m, xmm, wide2, 16) == 16 && !memcmp(wide, wide2, 16));

    uint64_t from = 0x1000, until = 0x1000 + sizeof code;
    pretend_end end;
    CHECK(pretend_run(m, &from, &until, 1, 0, 0, &end) == PRETEND_END_MEMORY);
    CHECK(end.at == 0x5000 && end.len == 8 && end.access == 0 && end.more == PRETEND_WHY_NOTHING_THERE);
    CHECK(!strcmp(pretend_end_text(&end), "it reads 8 bytes at 0x5000, but nothing is there"));
    uint32_t h = pretend_hook(m, PRETEND_ON_CODE, PRETEND_EVERYWHERE, count, &counted);
    CHECK(h && pretend_hook(m, PRETEND_ON_NO_READ | PRETEND_ON_NO_WRITE, 1, 0, bring, NULL) && pretend_hook(m, PRETEND_ON_PORT_IN | PRETEND_ON_PORT_OUT, 1, 0, ports, NULL));
    pretend_state *before = pretend_snapshot(m);
    pretend_registers *regs = pretend_context(m);
    CHECK(pretend_run(m, &from, &until, 1, 0, 0, &end) == PRETEND_END_ADDRESS);
    CHECK(counted == 8 && brought == 1 && port_value == ((uint64_t)0x10 << 32 | 7));
    CHECK((pretend_reg(m, rax) & 0xff) == 0x77 && device == 0x10 + 0x77 && pretend_reg(m, rcx) == (uint64_t)(0x18 + device));
    uint64_t v = 0;
    CHECK(pretend_read(m, 0x5000, &v, 8) == 0 && v == 7 && pretend_read(m, 0x6000, &v, 8) == -1);
    size_t len;
    uint8_t *saved = pretend_save(m, &len);
    CHECK(saved && len);
    CHECK(pretend_restore(m, before) == 0 && pretend_reg(m, rax) == 0 && pretend_read(m, 0x5000, &v, 8) == -1);
    CHECK(pretend_unhook(m, h) == 0 && pretend_unhook(m, h) == -1);
    CHECK(pretend_run(m, &from, &until, 1, 3, 0, &end) == PRETEND_END_COUNT && counted == 8 && pretend_pc(m) == 0x1009);
    CHECK(pretend_set_context(m, regs) == 0 && pretend_reg(m, rax) == 0);
    pretend_machine *n = pretend_load(saved, len);
    CHECK(n && (pretend_reg(n, rax) & 0xff) == 0x77);
    pretend_bytes_free(saved, len);
    uint32_t bytes, row;
    CHECK(!strcmp(pretend_text(m, 0x1000, &bytes), "mov rax,[rdi]") && bytes == 3);
    CHECK(pretend_block(m, 0x1000, &bytes, &row) == 0 && row >= 8);
    pretend_region r[8];
    CHECK(pretend_regions(m, r, 8) >= 2 && r[0].first == 0x1000 && r[0].last == 0x1fff && r[0].rights == (PRETEND_R | PRETEND_X));
    static uint8_t raw[8192];
    uint8_t *own = raw + (4096 - (uintptr_t)raw % 4096) % 4096;
    memcpy(own, "\xff\x05\x0a\x00\x00\x00\xeb\xf8", 8); /* add dword [rip + 10], 1 ; jmp back */
    CHECK(pretend_map_host(m, 0x20000, 0x1000, PRETEND_R | PRETEND_W | PRETEND_X, own) == 0);
    from = 0x20000;
    CHECK(pretend_run(m, &from, NULL, 0, 0, 20000, &end) == PRETEND_END_TIME && *(uint32_t *)(own + 16) > 1000);
    null_everywhere(m);
    nonsense(m);
    inside();
    pretend_context_free(regs);
    pretend_snapshot_free(before);
    pretend_free(m);
    pretend_free(n);
    puts("ok");
    return 0;
}
