/* A processor and memory without an operating system, for raw code, firmware, single functions and
 * fuzzing.
 *
 *   pretend_machine *m = pretend_new("x64");
 *   pretend_map(m, 0x1000, 0x1000, PRETEND_R | PRETEND_X);
 *   pretend_write(m, 0x1000, code, sizeof code);
 *   uint64_t from = 0x1000, until = 0x1000 + sizeof code;
 *   pretend_end end;
 *   if (pretend_run(m, &from, &until, 1, 0, 0, &end) != PRETEND_END_ADDRESS) ...
 *   uint64_t rax;
 *   pretend_get(m, "rax", &rax);
 *
 * Unless noted otherwise, functions returning int return 0 on success and -1 on failure, and
 * functions
 * returning a pointer or a hook number return NULL or 0 on failure. pretend_error() describes the
 * failure.
 * Invalid arguments such as a NULL machine or callback are reported the same way.
 *
 * A machine must be used by one thread at a time; only pretend_stop may be called from another
 * thread.
 * Hooks may call every function, including pretend_run, up to 100 runs deep; one more ends all of
 * them
 * with an error. pretend_free called from a hook ends the run and frees the machine once it is over.
 */
#ifndef PRETEND_H
#define PRETEND_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct pretend_machine pretend_machine;
typedef struct pretend_registers pretend_registers;
typedef struct pretend_state pretend_state;

const char *pretend_version(void);
/* Description of the last error in the calling thread. */
const char *pretend_error(void);

/* All processor names, separated by spaces: "x64 x86 x16 arm64 ...". */
const char *pretend_processors(void);
/* Starts with kernel privileges, no page tables and no memory. Returns NULL on failure. */
pretend_machine *pretend_new(const char *processor);
/* NULL is ignored, as in the other functions that free something. */
void pretend_free(pretend_machine *m);
/* CPU models of a processor, separated by spaces: "... 486 ... haswell ...". A returned string stays
   valid until the same function is called again in the same thread. */
const char *pretend_models(const char *processor);
/* Changes what cpuid reports and makes instructions the model lacks invalid. */
int pretend_set_model(pretend_machine *m, const char *model);
const char *pretend_model(pretend_machine *m);

enum { PRETEND_R = 1, PRETEND_W = 2, PRETEND_X = 4 };

/* Maps zeroed memory at any address and of any size; pages are allocated on first use. Multiples of
   4096 bytes are faster. */
int pretend_map(pretend_machine *m, uint64_t at, uint64_t len, uint32_t rights);
/* Maps whole pages of caller memory, which must outlive the machine and are not part of snapshots.
   Call pretend_forget_code after changing code there. */
int pretend_map_host(pretend_machine *m, uint64_t at, uint64_t len, uint32_t rights, void *memory);
/* Maps device registers. `offset` counts from `at`. A NULL read function reads as 0, a NULL write
   function ignores the write. */
typedef uint64_t (*pretend_on_read)(pretend_machine *m, uint64_t offset, uint32_t len, void *user);
typedef void (*pretend_on_write)(pretend_machine *m, uint64_t offset, uint32_t len, uint64_t value, void *user);
int pretend_map_device(pretend_machine *m, uint64_t at, uint64_t len, pretend_on_read read, void *read_user, pretend_on_write write, void *write_user);
int pretend_unmap(pretend_machine *m, uint64_t at, uint64_t len);
int pretend_protect(pretend_machine *m, uint64_t at, uint64_t len, uint32_t rights);

typedef struct {
    uint64_t first, last;
    uint32_t rights;
} pretend_region;
/* Returns the number of regions and writes the first `most` of them. */
size_t pretend_regions(pretend_machine *m, pretend_region *to, size_t most);

/* Accesses physical addresses and ignores access rights. */
int pretend_read(pretend_machine *m, uint64_t at, void *to, size_t len);
int pretend_write(pretend_machine *m, uint64_t at, const void *from, size_t len);
/* Goes through the page tables of the program. */
int pretend_read_virtual(pretend_machine *m, uint64_t at, void *to, size_t len);
int pretend_write_virtual(pretend_machine *m, uint64_t at, const void *from, size_t len);
int pretend_translate(pretend_machine *m, uint64_t at, uint64_t *real);
/* Lets PRETEND_ON_PAGE hooks translate addresses. Their answers are cached until pretend_forget_pages. */
int pretend_own_pages(pretend_machine *m, int yes);
int pretend_forget_pages(pretend_machine *m, uint64_t from, uint64_t to);
/* Only needed after the caller changed code in pretend_map_host memory. Writes by the program and by
   pretend_write are noticed. */
int pretend_forget_code(pretend_machine *m);
/* The default is 2 GB. */
int pretend_limit_memory(pretend_machine *m, uint64_t bytes);

/* By name. Wide registers give their lower 64 bits. */
int pretend_get(pretend_machine *m, const char *name, uint64_t *value);
int pretend_set(pretend_machine *m, const char *name, uint64_t value);
/* By number, which is faster. A name has the same number in all machines of a processor. */
int pretend_reg_number(pretend_machine *m, const char *name);
/* Returns NULL after the last register. */
const char *pretend_reg_name(pretend_machine *m, uint32_t number);
/* Size in bytes. */
int pretend_reg_size(pretend_machine *m, uint32_t number);
/* Returns the value itself, or 0 if there is no such register. */
uint64_t pretend_reg(pretend_machine *m, uint32_t number);
int pretend_set_reg(pretend_machine *m, uint32_t number, uint64_t value);
/* Wide registers as `len` bytes, lowest first. Reading returns the size of the register. */
int pretend_reg_bytes(pretend_machine *m, uint32_t number, void *to, size_t len);
int pretend_set_reg_bytes(pretend_machine *m, uint32_t number, const void *from, size_t len);
/* Several registers at once. */
int pretend_regs(pretend_machine *m, const uint32_t *numbers, uint64_t *to, size_t count);
int pretend_set_regs(pretend_machine *m, const uint32_t *numbers, const uint64_t *from, size_t count);
/* Model specific registers, x86 only. */
uint64_t pretend_msr(pretend_machine *m, uint32_t number);
int pretend_set_msr(pretend_machine *m, uint32_t number, uint64_t value);
/* Address of the next instruction, or of the current one inside a hook. */
uint64_t pretend_pc(pretend_machine *m);
/* Instructions executed so far, which is also the clock of the machine. */
uint64_t pretend_count(pretend_machine *m);
/* Disassembles one instruction. Returns NULL if there is none. `len` may be NULL. */
const char *pretend_text(pretend_machine *m, uint64_t at, uint32_t *len);
/* Size in bytes and instructions of the basic block starting at an address. */
int pretend_block(pretend_machine *m, uint64_t at, uint32_t *len, uint32_t *instructions);

/* Event kinds, which can be combined with |. The comments list the fields of pretend_event that are
   set and, where it matters, the meaning of the return value. */
enum {
    PRETEND_ON_CODE = 1 << 0,       /* before an instruction: at, len */
    PRETEND_ON_BLOCK = 1 << 1,      /* before a basic block: at, len */
    PRETEND_ON_READ = 1 << 2,       /* before a read of mapped memory: at, len */
    PRETEND_ON_WRITE = 1 << 3,      /* before a write: at, len, value (first 8 bytes), data (all bytes) */
    PRETEND_ON_LOADED = 1 << 4,     /* after a read: at, len, value, data */
    PRETEND_ON_NO_READ = 1 << 5,    /* read of unmapped memory: at, len. Return 1 to retry */
    PRETEND_ON_NO_WRITE = 1 << 6,   /* write to unmapped memory: at, len, value; more is 1 if the instruction reads first */
    PRETEND_ON_NO_RUN = 1 << 7,     /* execution of unmapped memory: at */
    PRETEND_ON_NOT_READ = 1 << 8,   /* the same three for mapped memory without the access right */
    PRETEND_ON_NOT_WRITE = 1 << 9,
    PRETEND_ON_NOT_RUN = 1 << 10,
    PRETEND_ON_INTERRUPT = 1 << 11, /* interrupt or exception: at is the number, value the error code. Return 1 to continue at the program
   counter, which is after an interrupt instruction but still at a faulting one. Processors other than
   x86 use their own numbers or PRETEND_DIVIDE etc. For PRETEND_ALIGN, value is the address, len the
   size (0 for a jump) and more 0 for a read, 1 for a write, 2 for a jump */
    PRETEND_ON_SYSCALL = 1 << 12,   /* system call, with the program counter after it. x86: at is 1 for sysenter, value and more are the
   previous RCX and R11. Return 1 to continue */
    PRETEND_ON_PORT_IN = 1 << 13,   /* x86: at is the port, len the size. Put the result into value and return 1 */
    PRETEND_ON_PORT_OUT = 1 << 14,  /* x86: at, len, value. Return 1 if handled */
    PRETEND_ON_INVALID = 1 << 15,   /* invalid instruction; value is 1 if the engine does not implement it. Return 1 to continue */
    PRETEND_ON_INSN = 1 << 16,      /* set by pretend_hook_insn and pretend_hook_word only: at, len, value (first 8 bytes), data (all).
   Return 1 to skip the instruction */
    PRETEND_ON_EDGE = 1 << 17,      /* a block runs directly after another for the first time: at, len; more and value are the address and
   length of the previous block */
    PRETEND_ON_COMPARE = 1 << 18,   /* comparison or subtraction: value and more are the operands, len their size */
    PRETEND_ON_PAGE = 1 << 19       /* needs pretend_own_pages. at is the address, len 0 for read, 1 for write, 2 for execute. Set value to
   the physical address and more to the rights, and return 1 */
};

typedef struct {
    uint32_t kind, len;
    uint64_t pc, at, value, more;
    const uint8_t *data; /* `size` bytes, or NULL */
    size_t size;
} pretend_event; /* only valid during the hook */
typedef int (*pretend_on_event)(pretend_machine *m, pretend_event *event, void *user);

/* Hooks the range `from` to `to`, both inclusive: memory addresses for accesses, instruction
 * addresses for all other kinds. from > to, as in PRETEND_EVERYWHERE, means no limit. Returns the
 * number of the hook, or 0 on failure.
 *
 * Hooks on every instruction, block or access run in the interpreter. Hooks on single addresses,
 * instruction kinds, memory ranges, faults, system calls, ports and devices keep compiled code
 * running.
 */
#define PRETEND_EVERYWHERE 1, 0
uint32_t pretend_hook(pretend_machine *m, uint32_t kinds, uint64_t from, uint64_t to, pretend_on_event f, void *user);
/* For hooks that only observe. Passing plain arguments is faster for languages that would have to
   unpack the structure. */
typedef void (*pretend_on_plain)(pretend_machine *m, uint64_t at, uint32_t len, uint64_t value, const uint8_t *data, void *user);
uint32_t pretend_hook_plain(pretend_machine *m, uint32_t kinds, uint64_t from, uint64_t to, pretend_on_plain f, void *user);
/* Called before every x86 instruction with this mnemonic, for example "cpuid". */
uint32_t pretend_hook_insn(pretend_machine *m, const char *name, uint64_t from, uint64_t to, pretend_on_event f, void *user);
/* The same for other processors: matches the first 4 bytes (or 2, given by `len`), lowest first, under a mask. */
uint32_t pretend_hook_word(pretend_machine *m, uint32_t mask, uint32_t value, uint32_t len, uint64_t from, uint64_t to, pretend_on_event f, void *user);
int pretend_unhook(pretend_machine *m, uint32_t hook);

enum {
    PRETEND_END_ADDRESS = 1, /* the next instruction is at one of the `until` addresses */
    PRETEND_END_COUNT,       /* the instruction limit was reached */
    PRETEND_END_TIME,
    PRETEND_END_ASKED,       /* pretend_stop was called */
    PRETEND_END_HALT,        /* the processor waits for an interrupt */
    PRETEND_END_MEMORY,      /* at, len, access; more is the reason */
    PRETEND_END_INTERRUPT,   /* unhandled interrupt: at is the number, more the error code */
    PRETEND_END_SYSCALL,     /* unhandled system call */
    PRETEND_END_PORT,        /* unhandled port access: at, len, access */
    PRETEND_END_INVALID,     /* not an instruction of this processor */
    PRETEND_END_UNKNOWN,     /* not implemented by the engine */
    PRETEND_END_ALIGN,       /* misaligned access: at, access, len (0 for a jump) */
    PRETEND_END_SHUTDOWN     /* an exception while a double fault was being reported */
};
/* Traps without a common number on processors other than x86 */
#define PRETEND_PROTECTION 0xffffffffu
#define PRETEND_DIVIDE 0xfffffffeu
#define PRETEND_OVERFLOW 0xfffffffdu
#define PRETEND_ALIGN 0xfffffffcu
#define PRETEND_FLOAT 0xfffffffbu
#define PRETEND_PAGE 0xfffffffau /* denied by the page tables. value: 0 read, 1 write, 2 execute; more: address; len: the reason code of
   the processor */
enum { PRETEND_WHY_NOTHING_THERE = 1, PRETEND_WHY_NOT_ALLOWED, PRETEND_WHY_NO_ADDRESS, PRETEND_WHY_NO_ENTRY, PRETEND_WHY_ENTRY, PRETEND_WHY_LIMIT };

typedef struct {
    uint32_t kind;
    uint32_t access; /* 0 read, 1 write, 2 execute */
    uint64_t at;
    uint32_t len, more;
} pretend_end;

/* Runs from `from`, or continues if it is NULL, until one of the `until` addresses is reached, `count`
   instructions have run or `micros` microseconds have passed (0: no limit). If the start is also an
   `until` address, it only counts from the second time on. Returns end->kind; `end` may be NULL. */
int pretend_run(pretend_machine *m, const uint64_t *from, const uint64_t *until, size_t untils, uint64_t count, uint64_t micros, pretend_end *end);
/* Describes why a run ended. */
const char *pretend_end_text(const pretend_end *end);
/* Ends a run before its next instruction. */
int pretend_stop(pretend_machine *m);
/* Sends unhandled interrupts and exceptions to the handlers of the program itself, on every processor
   except TriCore. The vector table of a Cortex-M is given by 0xe000ed08 or the register vtor. */
int pretend_deliver(pretend_machine *m, int yes);
/* Raises an external interrupt. `number` is the x86 vector, the Cortex-M exception, the RISC-V cause,
   the MIPS line, 0 external, 1 timer, 2 critical on PowerPC, 0 IRQ, 1 FIQ on other ARM, the level on
   68k and SPARC, or the external interruption code on s390x. Returns 1 if it was taken, 0 if
   interrupts are masked. */
int pretend_interrupt(pretend_machine *m, uint32_t number);

/* Registers only. */
pretend_registers *pretend_context(pretend_machine *m);
int pretend_context_take(pretend_machine *m, pretend_registers *into);
int pretend_set_context(pretend_machine *m, const pretend_registers *x);
void pretend_context_free(pretend_registers *x);
/* The whole machine. Unmodified pages are shared, so this is cheap. */
pretend_state *pretend_snapshot(pretend_machine *m);
int pretend_restore(pretend_machine *m, const pretend_state *s);
void pretend_snapshot_free(pretend_state *s);
/* Serializes registers, memory and time. Free the result with pretend_bytes_free, not with free. */
uint8_t *pretend_save(pretend_machine *m, size_t *len);
void pretend_bytes_free(uint8_t *bytes, size_t len);
pretend_machine *pretend_load(const void *bytes, size_t len);

#ifdef __cplusplus
}
#endif
#endif
