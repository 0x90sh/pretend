#include "api.h"
#include <intrin.h>
#include "wide.h"

T(MulDiv) {
    say("%d %d %d %d", MulDiv(7, 9, 2), MulDiv(-7, 9, 2), MulDiv(1, 1, 0), MulDiv(0x7fffffff, 4, 2));
    say("%d %d %d %d", MulDiv(5, 1, 2), MulDiv(-5, 1, 2), MulDiv(5, 1, -2), MulDiv(-5, -1, -2));
    say("%d %d %d", MulDiv(12, 96, 72), MulDiv(0x7fffffff, 0x7fffffff, 0x7fffffff), MulDiv(INT_MIN, 1, 1));
}
T(lstrlenW) {
    say("%d %d %d", lstrlenW(L"h\xe4llo"), lstrlenW(L""), lstrlenW(NULL));
}
T(lstrlenA) {
    say("%d %d %d", lstrlenA("hello"), lstrlenA(""), lstrlenA(NULL));
    say("bad pointer %d", lstrlenA((char *)16));
}
T(lstrcpyW) {
    WCHAR b[8] = L"xxxxxxx";
    say("%d", lstrcpyW(b, L"abc") == b);
    say_wn("whole", b, 8);
    say("bad pointer %d", lstrcpyW(NULL, L"abc") == NULL);
    say("no text %d", lstrcpyW(b, NULL) == NULL);
}
T(lstrcpyA) {
    char b[8] = "xxxxxxx";
    say("%d %s %c", lstrcpyA(b, "abc") == b, b, b[4]);
    say("bad pointer %d", lstrcpyA(NULL, "abc") == NULL);
}
T(lstrcpynW) {
    WCHAR b[8] = L"xxxxxxx";
    say("%d", lstrcpynW(b, L"hello world", 6) == b);
    say_wn("cut", b, 8);
    lstrcpynW(b, L"ab", 6);
    say_wn("short", b, 8);
    lstrcpynW(b, L"zz", 1);
    say_wn("one", b, 8);
    lstrcpynW(b, L"qq", 0);
    say_wn("none", b, 8);
    say("NULL %d", lstrcpynW(b, NULL, 6) == NULL);
}
T(lstrcpynA) {
    char b[8] = "xxxxxxx";
    lstrcpynA(b, "hello world", 6);
    say("%s %d", b, lstrcpynA(b, NULL, 6) == NULL);
}
T(lstrcatW) {
    WCHAR b[16] = L"one";
    say("%d", lstrcatW(b, L" two") == b);
    say_w("text", b);
    say("NULL %d", lstrcatW(b, NULL) == NULL);
}
T(IsProcessorFeaturePresent) {
    static const int all[] = {0, 1, 2, 3, 6, 7, 8, 9, 10, 12, 13, 14, 15, 16, 18, 19, 23, 24, 25, 26, 27, 28, 29, 30, 31, 34, 60, 63, 64, 1000};
    for (int i = 0; i < _countof(all); i++) say("%d: %d", all[i], IsProcessorFeaturePresent(all[i]));
    int r[4];
    __cpuid(r, 1);
    say("xsave %d", IsProcessorFeaturePresent(PF_XSAVE_ENABLED) == (r[2] >> 27 & 1));
    say("sse4 %d %d", IsProcessorFeaturePresent(PF_SSE4_1_INSTRUCTIONS_AVAILABLE) == (r[2] >> 19 & 1), IsProcessorFeaturePresent(PF_SSE4_2_INSTRUCTIONS_AVAILABLE) == (r[2] >> 20 & 1));
    say("avx %d", IsProcessorFeaturePresent(PF_AVX_INSTRUCTIONS_AVAILABLE) == (r[2] >> 28 & 1));
    __cpuidex(r, 7, 0);
    say("avx2 %d, avx512 %d", IsProcessorFeaturePresent(PF_AVX2_INSTRUCTIONS_AVAILABLE) == (r[1] >> 5 & 1), IsProcessorFeaturePresent(PF_AVX512F_INSTRUCTIONS_AVAILABLE) == (r[1] >> 16 & 1));
}
