#include <cstdio>
#include <cstdlib>
#include <stdexcept>

#ifdef _MSC_VER
#define APART __declspec(noinline)
#else
#define APART __attribute__((noinline))
#endif

APART void refuse(const char *why) {
    throw std::runtime_error(why);
}

APART int half(int n) {
    if (n & 1) refuse("odd");
    return n / 2;
}

// an exception ends the program here, without coming back to a function of it
APART int last(int n) {
    try {
        return half(n) + 1;
    } catch (...) {
        exit(3);
    }
}

int main(int count, char **) {
    if (count > 1) printf("half %p\n", (void *)half);
    for (int i = 0; i < 6; i++) {
        try {
            printf("%d\n", half(i));
        } catch (const std::exception &e) {
            printf("%s\n", e.what());
        }
    }
    if (count > 2) printf("%d\n", last(7));
}
