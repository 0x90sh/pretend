/* A program that asks for a password, with a different rule for each part of it. */
#include <stdio.h>
#include <string.h>
static unsigned char blob[] = {0x2f^0x5a, 0x74^0x5a, 0x7a^0x5a, 0x61^0x5a, 0x6c^0x5a, 0x74^0x5a, 0x2d^0x5a, 0x37^0x5a, 0};
int main(void) {
    char line[64]; unsigned i, h = 5381;
    puts("password:");
    if (!fgets(line, sizeof line, stdin)) return 3;
    line[strcspn(line, "\r\n")] = 0;
    for (i = 0; i < 8; i++) blob[i] ^= 0x5a;
    if (strlen(line) != 10 || line[9] != '!') { puts("wrong length"); return 1; }
    for (i = 0; i < 4; i++) if ((line[i] ^ (i * 3 + 1)) != "ktjy"[i]) { puts("wrong start"); return 1; }
    for (i = 4; i < 9; i++) h = h * 33 ^ (unsigned char)line[i];
    if ((h & 0xffff) != 0x3c51) { puts("wrong middle"); return 1; }
    printf("welcome, the vault code is %s\n", blob);
    return 0;
}
