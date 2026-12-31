/* Functions with ways that random arguments do not take: a number that has to be right, and a text behind two
   pointers. The names are exported, so that they can be used in commands. */
#include <stdio.h>

#ifdef _MSC_VER
#define NAMED __declspec(dllexport) __declspec(noinline)
#else
#define NAMED __attribute__((noinline))
#endif

struct order {
    int kind;
    const char *code;
    struct order *next;
};

int paid;

NAMED int discount(const struct order *o) {
    const char *s;
    if (!o->next || !o->next->code) return 0;
    s = o->next->code;
    if (s[0] != 'k' || s[1] != 'e' || s[2] != 'y') return 1;
    paid = o->kind;
    return 2;
}

NAMED int price(unsigned n) {
    if (n * 0x9e3779b1u + 3 == 0x5bd1e995) {
        paid = 9;
        return 5;
    }
    return n & 1;
}

int main(void) {
    struct order b = {2, "none", 0}, a = {1, 0, 0};
    a.next = &b;
    printf("discount %d price %d\n", discount(&a), price(4));
    return 0;
}
