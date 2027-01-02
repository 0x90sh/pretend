// Many global constructors: the runtime calls one after another from a table.
#include <stdio.h>

static volatile unsigned total = 1;

template <int N> struct Made {
    unsigned is;
    Made() : is(total = total * 3 + N) {}
};

template <int N> struct Row : Row<N - 1> {
    static Made<N> own;
    unsigned sum() { return own.is ^ Row<N - 1>::sum(); }
};
template <> struct Row<0> {
    unsigned sum() { return 0; }
};
template <int N> Made<N> Row<N>::own;

#ifdef _WIN32
extern "C" __declspec(dllexport)
#endif
int main() {
    Row<40> all;
    printf("%u %u\n", total, all.sum());
    return 0;
}
