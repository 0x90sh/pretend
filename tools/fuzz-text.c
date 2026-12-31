// Feeds Capstone with bytes as `crates/text` does and checks what the Rust side relies on: no access
// out of bounds, no undefined behavior, terminated ASCII text. Built and run by fuzz-text.sh; ARCH
// selects the processor, the first input byte the mode.
#include <capstone/capstone.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
	const char *name;
	cs_arch arch;
	unsigned mode;
} way;

// the same list as `modes` in crates/text/src/lib.rs, each in every byte order it is opened with
#define LE CS_MODE_LITTLE_ENDIAN
#define BE CS_MODE_BIG_ENDIAN
static const way ways[] = {
	{"arm64", CS_ARCH_ARM64, LE}, {"arm64", CS_ARCH_ARM64, BE},
	{"arm", CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_V8}, {"arm", CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS},
	{"arm", CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_V8 | CS_MODE_MCLASS}, {"arm", CS_ARCH_ARM, CS_MODE_V8}, {"arm", CS_ARCH_ARM, LE},
	{"arm", CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_V8 | BE}, {"arm", CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS | BE},
	{"arm", CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_V8 | CS_MODE_MCLASS | BE}, {"arm", CS_ARCH_ARM, CS_MODE_V8 | BE}, {"arm", CS_ARCH_ARM, BE},
	{"riscv", CS_ARCH_RISCV, CS_MODE_RISCV64 | CS_MODE_RISCVC}, {"riscv", CS_ARCH_RISCV, CS_MODE_RISCV32 | CS_MODE_RISCVC},
	{"mips", CS_ARCH_MIPS, CS_MODE_MIPS64 | CS_MODE_MICRO}, {"mips", CS_ARCH_MIPS, CS_MODE_MIPS32 | CS_MODE_MICRO},
	{"mips", CS_ARCH_MIPS, CS_MODE_MIPS32R6 | CS_MODE_MICRO}, {"mips", CS_ARCH_MIPS, CS_MODE_MIPS64},
	{"mips", CS_ARCH_MIPS, CS_MODE_MIPS32}, {"mips", CS_ARCH_MIPS, CS_MODE_MIPS32R6}, {"mips", CS_ARCH_MIPS, CS_MODE_MIPS2},
	{"mips", CS_ARCH_MIPS, CS_MODE_MIPS64 | CS_MODE_MICRO | BE}, {"mips", CS_ARCH_MIPS, CS_MODE_MIPS32 | CS_MODE_MICRO | BE},
	{"mips", CS_ARCH_MIPS, CS_MODE_MIPS32R6 | CS_MODE_MICRO | BE}, {"mips", CS_ARCH_MIPS, CS_MODE_MIPS64 | BE},
	{"mips", CS_ARCH_MIPS, CS_MODE_MIPS32 | BE}, {"mips", CS_ARCH_MIPS, CS_MODE_MIPS32R6 | BE}, {"mips", CS_ARCH_MIPS, CS_MODE_MIPS2 | BE},
	{"ppc", CS_ARCH_PPC, CS_MODE_64}, {"ppc", CS_ARCH_PPC, CS_MODE_32}, {"ppc", CS_ARCH_PPC, CS_MODE_64 | BE}, {"ppc", CS_ARCH_PPC, CS_MODE_32 | BE},
	{"sparc", CS_ARCH_SPARC, CS_MODE_V9 | BE}, {"sparc", CS_ARCH_SPARC, BE},
	{"sysz", CS_ARCH_SYSZ, BE},
	{"m68k", CS_ARCH_M68K, CS_MODE_M68K_040 | BE}, {"m68k", CS_ARCH_M68K, CS_MODE_M68K_020 | BE}, {"m68k", CS_ARCH_M68K, CS_MODE_M68K_000 | BE},
	{"m68k", CS_ARCH_M68K, CS_MODE_M68K_040}, {"m68k", CS_ARCH_M68K, CS_MODE_M68K_020}, {"m68k", CS_ARCH_M68K, CS_MODE_M68K_000},
	{"tricore", CS_ARCH_TRICORE, CS_MODE_TRICORE_162},
};
enum { N = sizeof(ways) / sizeof(*ways) };
static csh open[N];
static int mine[N], count;

int LLVMFuzzerInitialize(int *argc, char ***argv) {
	const char *arch = getenv("ARCH");
	for (int i = 0; i < N; i++)
		if ((!arch || !strcmp(arch, ways[i].name)) && cs_open(ways[i].arch, ways[i].mode, &open[i]) == CS_ERR_OK)
			mine[count++] = i;
	if (!count) {
		fprintf(stderr, "no processor %s\n", arch);
		exit(2);
	}
	return 0;
}

static void text(const char *s, size_t room) {
	size_t n = strnlen(s, room);
	if (n == room)
		abort();
	for (size_t i = 0; i < n; i++)
		if (s[i] < ' ' && s[i] != '\t' || s[i] > '~')
			abort();
}

static void one(csh h, uint64_t at, const uint8_t *d, size_t n) {
	// a buffer of exactly this size, so that a read one byte too far is caught
	uint8_t *code = malloc(n);
	memcpy(code, d, n);
	cs_insn *insn = NULL;
	if (cs_disasm(h, code, n, at, 1, &insn)) {
		if (!insn->size || insn->size > n)
			abort();
		text(insn->mnemonic, sizeof insn->mnemonic);
		text(insn->op_str, sizeof insn->op_str);
		cs_free(insn, 1);
	}
	free(code);
}

int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) {
	if (n < 10)
		return 0;
	csh h = open[mine[d[0] % count]];
	uint64_t at, x = 0x9e3779b97f4a7c15;
	memcpy(&at, d + 1, 8);
	d += 9, n -= 9;
	one(h, at, d, n);
	uint8_t near[64];
	n = n > sizeof near ? sizeof near : n;
	for (int i = 0; i < 50; i++) {
		memcpy(near, d, n);
		for (size_t k = 0; k < n; k++) {
			x = x * 6364136223846793005 + near[k] + 1442695040888963407;
			if (i % 5 == 0 || (x >> 60) == 0)
				near[k] ^= x >> 40;
		}
		one(h, at, near, n);
	}
	return 0;
}
