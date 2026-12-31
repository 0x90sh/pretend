#include <cstdio>
#include <string>

#ifdef _MSC_VER
#define OUT __declspec(dllexport)
#define ALONE __declspec(noinline)
#else
#define OUT
#define ALONE __attribute__((noinline))
#endif

class OUT Shop {
public:
    Shop(int discount);
    int price(int number) const;
    int price(const std::string &name) const;
    Shop &operator<<(int number);
    int sum = 0;

private:
    int discount;
};

ALONE Shop::Shop(int d) : discount(d) {}
ALONE int Shop::price(int number) const { return number * 10 - discount; }
ALONE int Shop::price(const std::string &name) const { return price((int)name.size()); }
ALONE Shop &Shop::operator<<(int number)
{
    sum += price(number);
    return *this;
}

template <class T> ALONE T twice(T a) { return a + a; }
template OUT int twice<int>(int);
template OUT double twice<double>(double);

int main(int n, char **v)
{
    Shop s(n);
    s << 3 << 4;
    printf("%d %d %d %.1f\n", s.sum, s.price(std::string(v[0]).substr(0, 1)), twice(n), twice(0.5 * n));
    return 0;
}
