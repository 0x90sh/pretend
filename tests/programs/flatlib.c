// The flattened checksum of flat.c in a library. `checksum` is the only export.
#define main unused
#include "flat.c"

__declspec(dllexport) unsigned checksum(const char *s) { return sum(s, (unsigned)strlen(s)); }
