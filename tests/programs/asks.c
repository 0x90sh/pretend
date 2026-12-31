/* Loads elsewhere.dll and prints what its functions make of a line of the input. */
#include <stdio.h>
#include <string.h>
#include <windows.h>

static unsigned triple(unsigned x) { return x * 3; }

int main(void) {
    static const unsigned list[5] = {3, 8, 5, 12, 9};
    char line[64] = "";
    HMODULE m = LoadLibraryA("elsewhere.dll");
    unsigned (*first)(const char *, unsigned) = (void *)GetProcAddress(m, "first");
    unsigned (*second)(const unsigned *, unsigned, unsigned (*)(unsigned)) = (void *)GetProcAddress(m, "second");
    if (!first || !second || !fgets(line, sizeof line, stdin)) return 1;
    printf("%08x %u\n", first(line, (unsigned)strlen(line)), second(list, 5, triple));
    return 0;
}
