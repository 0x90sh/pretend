/* A library that refuses to stay loaded. */
__declspec(dllexport) int twice(int n) { return n * 2; }

int __stdcall DllMain(void *own, unsigned long why, void *more) {
    return why != 1 || twice(21) != 42;
}
