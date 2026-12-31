#include <cstdio>
#include <stdexcept>
#include <string>

namespace shop {
struct Bad : std::runtime_error {
    int code;
    Bad(int c) : std::runtime_error("no such item"), code(c) {}
};
struct Plain {
    int a;
};
}

static void one(int i) {
    switch (i) {
        case 0: throw std::runtime_error("the first one");
        case 1: throw shop::Bad(7);
        case 2: throw 42;
        case 3: throw "a text";
        case 4: throw std::string("short");
        case 5: throw 2.5;
        case 6: throw shop::Plain{3};
        case 7: throw std::out_of_range("a longer text that does not fit into the object itself");
    }
}
int main() {
    int n = 0;
    for (int i = 0; i < 12; i++) {
        try {
            one(i % 9);
            n += 100;
        } catch (const std::exception &e) {
            printf("%d %s\n", i, e.what());
        } catch (...) {
            n++;
        }
    }
    printf("%d\n", n);
}
