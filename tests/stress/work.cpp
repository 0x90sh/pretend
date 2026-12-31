// A broad C++ workload. It is compiled natively and in the emulator, and both the binaries and their
// output have to be identical.
#include <algorithm>
#include <array>
#include <atomic>
#include <charconv>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <functional>
#include <future>
#include <iomanip>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <numeric>
#include <optional>
#include <queue>
#include <random>
#include <regex>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <unordered_map>
#include <variant>
#include <vector>

namespace fs = std::filesystem;

template <class T> class Tree {
    struct Leaf {
        T v;
        std::unique_ptr<Leaf> l, r;
    };
    std::unique_ptr<Leaf> root;
    size_t n = 0;

public:
    bool add(T v) {
        auto *p = &root;
        while (*p) {
            if (v == (*p)->v) return false;
            p = v < (*p)->v ? &(*p)->l : &(*p)->r;
        }
        *p = std::make_unique<Leaf>(Leaf{std::move(v), nullptr, nullptr});
        return ++n;
    }
    template <class F> void each(F &&f) const { walk(root.get(), f); }
    size_t size() const { return n; }

private:
    template <class F> static void walk(const Leaf *p, F &f) {
        if (p) walk(p->l.get(), f), f(p->v), walk(p->r.get(), f);
    }
};

struct Shape {
    virtual ~Shape() = default;
    virtual double area() const = 0;
};
struct Round : Shape {
    double r;
    explicit Round(double r) : r(r) {}
    double area() const override { return 3.14159265358979 * r * r; }
};
struct Box : Shape {
    double a, b;
    Box(double a, double b) : a(a), b(b) {}
    double area() const override { return a * b; }
};

class Pool {
    std::vector<std::thread> t;
    std::queue<std::function<void()>> q;
    std::mutex m;
    std::condition_variable c;
    bool end = false;

public:
    explicit Pool(int n) {
        for (int i = 0; i < n; i++)
            t.emplace_back([this] {
                for (;;) {
                    std::unique_lock l(m);
                    c.wait(l, [this] { return end || !q.empty(); });
                    if (q.empty()) return;
                    auto f = std::move(q.front());
                    q.pop();
                    l.unlock();
                    f();
                }
            });
    }
    template <class F> auto run(F f) {
        auto p = std::make_shared<std::packaged_task<decltype(f())()>>(std::move(f));
        auto r = p->get_future();
        {
            std::lock_guard l(m);
            q.push([p] { (*p)(); });
        }
        c.notify_one();
        return r;
    }
    ~Pool() {
        {
            std::lock_guard l(m);
            end = true;
        }
        c.notify_all();
        for (auto &x : t) x.join();
    }
};

static int deep(int n) {
    std::string keep(n % 40, 'x');
    if (n == 0) throw std::length_error("bottom");
    return deep(n - 1) + (int)keep.size();
}

int main(int argc, char **) {
    std::mt19937_64 g(7);
    std::vector<uint64_t> v(20000);
    std::generate(v.begin(), v.end(), [&] { return g() % 100000; });
    std::sort(v.begin(), v.end());
    v.erase(std::unique(v.begin(), v.end()), v.end());
    std::cout << v.size() << ' ' << std::accumulate(v.begin(), v.end(), 0ull) << ' ' << *std::lower_bound(v.begin(), v.end(), 50000) << '\n';

    Tree<std::string> t;
    std::istringstream in("the quick brown fox jumps over the lazy dog the end");
    for (std::string w; in >> w;) t.add(w);
    t.each([](auto &w) { std::cout << w << ' '; });
    std::cout << t.size() << '\n';

    std::vector<std::unique_ptr<Shape>> s;
    s.push_back(std::make_unique<Round>(2));
    s.push_back(std::make_unique<Box>(3, 4.5));
    std::cout << std::fixed << std::setprecision(6) << std::accumulate(s.begin(), s.end(), 0.0, [](double a, auto &x) { return a + x->area(); }) << '\n';

    {
        Pool p(4);
        std::vector<std::future<long>> r;
        for (int i = 0; i < 40; i++)
            r.push_back(p.run([i] {
                if (i == 33) throw std::runtime_error("job 33");
                long s = 0;
                for (int k = 0; k < 20000; k++) s += k % (i + 1);
                return s;
            }));
        long sum = 0;
        for (auto &x : r) try {
                sum += x.get();
            } catch (const std::exception &e) {
                std::cout << e.what() << '\n';
            }
        std::cout << sum << '\n';
    }
    std::atomic<int> hits{0};
    std::once_flag once;
    {
        std::vector<std::thread> w;
        for (int i = 0; i < 6; i++) w.emplace_back([&] {
                std::call_once(once, [&] { hits += 1000; });
                for (int k = 0; k < 500; k++) hits.fetch_add(1, std::memory_order_relaxed);
            });
        for (auto &x : w) x.join();
    }
    std::cout << hits << '\n';

    std::regex e(R"((\w+)@(\w+)\.org)");
    std::string text = "ann@home.org, bob@work.org";
    for (std::sregex_iterator i(text.begin(), text.end(), e), end; i != end; ++i) std::cout << (*i)[2] << '/' << (*i)[1] << ' ';
    std::cout << std::regex_replace(text, e, "$1") << '\n';

    auto dir = fs::temp_directory_path() / ("work-cpp-" + std::to_string(argc));
    fs::remove_all(dir);
    fs::create_directories(dir / "a" / "b");
    std::ofstream(dir / "a" / "f.txt") << "one\ntwo\n" << 3.5;
    std::ofstream(dir / "a" / "b" / "g", std::ios::binary) << std::string(5000, 'z');
    std::set<std::string> names;
    std::uintmax_t size = 0;
    for (auto &x : fs::recursive_directory_iterator(dir)) {
        names.insert(fs::relative(x.path(), dir).generic_string());
        if (x.is_regular_file()) size += x.path().filename() == "g" ? x.file_size() : 1;
    }
    for (auto &x : names) std::cout << x << ' ';
    std::ifstream f(dir / "a" / "f.txt");
    std::string l1, l2;
    double d = 0;
    f >> l1 >> l2 >> d;
    f.close();
    std::cout << size << ' ' << l1 << l2 << d << ' ' << fs::remove_all(dir) << '\n';
    std::error_code ec;
    fs::file_size(dir / "none", ec);
    std::cout << (ec == std::errc::no_such_file_or_directory) << '\n';

    try {
        deep(500);
    } catch (const std::logic_error &x) {
        std::cout << typeid(x).name()[0] << ' ' << x.what() << '\n';
    }
    std::variant<int, std::string, double> var = "text";
    std::visit([](auto &&x) { std::cout << sizeof(x) / sizeof(x) << x << '\n'; }, var);
    std::unordered_map<std::string, std::optional<int>> m{{"a", 1}, {"b", std::nullopt}};
    std::cout << m["a"].value_or(9) << m["b"].value_or(9) << m.size() << '\n';
    char b[40];
    auto to = std::to_chars(b, b + 40, 0.1 + 0.2);
    std::cout << std::string(b, to.ptr) << ' ' << std::stod("2.5e-3") * 1e3 << ' ' << std::hypot(3, 4) << ' ' << std::lgamma(10.5) << ' ' << std::fma(1e16, 1.0, 1.0) << '\n';
    std::cout << std::setw(8) << std::setfill('*') << std::hex << 48879 << std::oct << 8 << std::dec << ' ' << std::boolalpha << true << ' ' << std::put_time(std::gmtime(std::array<time_t, 1>{86400}.data()), "%F %T") << '\n';
    using namespace std::chrono_literals;
    auto a = std::async(std::launch::async, [] {
        std::this_thread::sleep_for(20ms);
        return 5;
    });
    std::cout << (a.wait_for(1ms) == std::future_status::timeout) << a.get() << '\n';
    std::vector<double> x(1 << 12), y(1 << 12);
    for (size_t i = 0; i < x.size(); i++) x[i] = std::sin((double)i), y[i] = std::exp(-(double)i / 1000);
    printf("%.12f %.12f\n", std::inner_product(x.begin(), x.end(), y.begin(), 0.0), std::sqrt(std::transform_reduce(x.begin(), x.end(), 0.0, std::plus<>(), [](double q) { return q * q; })));
    return 12;
}
