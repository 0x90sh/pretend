#include <cstdio>
#include <stdexcept>

struct Loud {
    const char *text;
    ~Loud() { puts(text); }
};

extern "C" __attribute__((noinline)) int thrower(int value) {
    if (value > 3)
        throw std::runtime_error("thrown");
    return value;
}

extern "C" __attribute__((noinline)) int middle(int value) {
    return thrower(value) * 2 + thrower(value + 1);
}

__attribute__((noinline)) int outer(int value) {
    Loud last{"destroyed"};
    return middle(value) + 1;
}

int main(int count, char **) {
    for (int value = count; value < count + 5; value++) {
        try {
            printf("%d\n", outer(value));
        } catch (std::exception &e) {
            puts(e.what());
        }
    }
}
