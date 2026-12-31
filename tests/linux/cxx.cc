#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <fstream>
#include <functional>
#include <future>
#include <iomanip>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <numeric>
#include <random>
#include <regex>
#include <sstream>
#include <string>
#include <thread>
#include <typeinfo>
#include <unordered_map>
#include <vector>

struct Loud {
    const char *name;
    explicit Loud(const char *n) : name(n) { std::cout << "make " << name << "\n"; }
    ~Loud() { std::cout << "drop " << name << "\n"; }
};
struct Base {
    virtual ~Base() = default;
    virtual std::string who() const { return "base"; }
};
struct Left : virtual Base {
    std::string who() const override { return "left"; }
};
struct Right : virtual Base {};
struct Both : Left, Right {
    std::string who() const override { return "both and " + Left::who(); }
};

static int deep(int n) {
    Loud l(n % 2 ? "odd" : "even");
    if (n == 0)
        throw std::runtime_error("at the bottom");
    return deep(n - 1) + 1;
}
static void again() {
    try {
        deep(3);
    } catch (const std::logic_error &) {
        std::cout << "wrong one\n";
    } catch (...) {
        std::cout << "once more\n";
        throw;
    }
}
static void refuses() noexcept(false) { throw 42; }

static void exceptions() {
    try {
        again();
    } catch (const std::exception &e) {
        std::cout << "caught " << e.what() << "\n";
    }
    try {
        refuses();
    } catch (int n) {
        std::cout << "number " << n << "\n";
    }
    try {
        std::vector<int>(3).at(7);
    } catch (const std::out_of_range &e) {
        std::cout << "out of range\n";
    }
    try {
        Base b;
        dynamic_cast<Left &>(b);
    } catch (const std::bad_cast &) {
        std::cout << "bad cast\n";
    }
    try {
        std::stoi("no number");
    } catch (const std::invalid_argument &e) {
        std::cout << "invalid " << e.what() << "\n";
    }
    try {
        (void)new char[(size_t)1 << 62];
    } catch (const std::bad_alloc &) {
        std::cout << "too large\n";
    }
}

static void types() {
    std::unique_ptr<Base> p = std::make_unique<Both>();
    std::cout << p->who() << " " << (dynamic_cast<Right *>(p.get()) != nullptr) << " " << (typeid(*p) == typeid(Both)) << "\n";
    auto s = std::make_shared<int>(5);
    std::weak_ptr<int> w = s;
    std::cout << s.use_count() << " " << w.expired();
    s.reset();
    std::cout << " " << w.expired() << "\n";
}

static void texts() {
    std::ostringstream o;
    o << std::setw(8) << std::setfill('.') << 42 << std::hex << std::showbase << 255 << std::dec << " " << std::fixed << std::setprecision(3) << 3.14159 << std::scientific << " " << 12345.678;
    std::cout << o.str() << "\n";
    std::istringstream i("12 3.5 word");
    int a;
    double b;
    std::string c;
    i >> a >> b >> c;
    std::cout << a << b << c << "\n";
    std::string t = "the quick brown fox jumps over the lazy dog";
    std::cout << std::regex_replace(t, std::regex("(\\w+) (\\w+)"), "$2 $1") << "\n";
    std::map<std::string, int> m;
    std::istringstream words(t);
    for (std::string w; words >> w;)
        m[w]++;
    for (auto &[k, v] : m)
        std::cout << k << v << " ";
    std::cout << "\n";
    std::unordered_map<int, int> h;
    for (int i = 0; i < 10000; i++)
        h[i * 7919 % 10007] += i;
    std::cout << h.size() << " " << h[7919] << "\n";
    std::ofstream("cxx.txt") << "one\ntwo\nthree\n";
    std::ifstream f("cxx.txt");
    int n = 0;
    for (std::string l; std::getline(f, l);)
        n += l.size();
    std::cout << n << "\n";
}

static void numbers() {
    std::mt19937_64 r(7);
    std::vector<unsigned long> v(5000);
    std::generate(v.begin(), v.end(), std::ref(r));
    std::sort(v.begin(), v.end());
    std::cout << v.front() << " " << v[2500] << " " << v.back() << "\n";
    std::uniform_real_distribution<> d(0, 1);
    std::normal_distribution<> g;
    std::cout << std::setprecision(12) << d(r) << " " << g(r) << "\n";
    std::cout << std::accumulate(v.begin(), v.end(), 0ul) << "\n";
}

static void threads() {
    std::mutex m;
    std::condition_variable c;
    std::vector<int> q;
    bool done = false;
    long sum = 0;
    std::thread eat([&] {
        std::unique_lock l(m);
        while (true) {
            c.wait(l, [&] { return done || !q.empty(); });
            for (int x : q)
                sum += x;
            q.clear();
            if (done)
                return;
        }
    });
    std::vector<std::thread> feed;
    for (int t = 0; t < 4; t++)
        feed.emplace_back([&, t] {
            for (int i = 0; i < 200; i++) {
                {
                    std::lock_guard l(m);
                    q.push_back(t * 1000 + i);
                }
                c.notify_one();
            }
        });
    for (auto &t : feed)
        t.join();
    {
        std::lock_guard l(m);
        done = true;
    }
    c.notify_all();
    eat.join();
    std::cout << sum << "\n";
    auto f = std::async(std::launch::async, []() -> int { throw std::domain_error("from the other thread"); });
    try {
        f.get();
    } catch (const std::domain_error &e) {
        std::cout << e.what() << "\n";
    }
    std::atomic<int> a{0};
    std::vector<std::thread> t;
    for (int i = 0; i < 8; i++)
        t.emplace_back([&] {
            for (int k = 0; k < 1000; k++)
                a.fetch_add(k & 3);
        });
    for (auto &x : t)
        x.join();
    std::cout << a << "\n";
    thread_local int own = 5;
    std::thread([&] { std::cout << own++ << "\n"; }).join();
    std::cout << own << "\n";
    auto s = std::chrono::steady_clock::now();
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    std::cout << (std::chrono::steady_clock::now() - s >= std::chrono::milliseconds(20)) << "\n";
    std::timed_mutex tm;
    tm.lock();
    std::thread([&] { std::cout << tm.try_lock_for(std::chrono::milliseconds(10)) << "\n"; }).join();
}

static Loud global("global");
int main() {
    exceptions();
    types();
    texts();
    numbers();
    threads();
    try {
        std::cout.imbue(std::locale(""));
        std::cout << 1234567 << "\n";
    } catch (const std::runtime_error &) {
        std::cout << "no such locale\n";
    }
    static Loud late("late");
    std::atexit([] { std::cout << "at the end\n"; });
}
