#pragma once
static void say_wn(const char *what, const WCHAR *s, int n) {
    printf("  %s: \"", what);
    for (int i = 0; i < n; i++) s[i] < 32 || s[i] > 126 ? printf("<%x>", s[i]) : putchar(s[i]);
    printf("\"\n");
}
static void say_w(const char *what, const WCHAR *s) {
    if (s) say_wn(what, s, (int)wcslen(s));
    else printf("  %s: none\n", what);
}
static void say_a(const char *what, const char *s) {
    printf("  %s: \"", what);
    for (; s && *s; s++) *s < 32 || *s > 126 ? printf("<%x>", (unsigned char)*s) : putchar(*s);
    printf("\"\n");
}
