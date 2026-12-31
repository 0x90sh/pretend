#include <windows.h>
int main(int n, char **names) {
    for (int i = 1; i < n; i++) {
        HMODULE m = LoadLibraryA(names[i]);
        void (*run)(void) = m ? (void (*)(void))GetProcAddress(m, "run") : 0;
        if (!run) return 1;
        run();
    }
    return 0;
}
