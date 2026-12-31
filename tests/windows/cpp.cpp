#include <chrono>
#include <condition_variable>
#include <filesystem>
#include <fstream>
#include <functional>
#include <future>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <random>
#include <regex>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

struct Loud {
    std::string name;
    Loud(std::string n) : name(std::move(n)) {}
    ~Loud() { std::cout << "end of " << name << "\n"; }
};
struct Odd : std::runtime_error {
    int code;
    Odd(int c) : std::runtime_error("odd " + std::to_string(c)), code(c) {}
};
static int deep(int n) {
    Loud l("frame " + std::to_string(n));
    if (n == 0) throw Odd(7);
    try {
        return deep(n - 1) + 1;
    } catch (const std::logic_error &) {
        std::cout << "wrong handler\n";
    }
    return 0;
}

int main() {
    try {
        deep(3);
    } catch (const Odd &e) {
        std::cout << "caught " << e.what() << " " << e.code << std::endl;
    }
    try {
        try {
            throw 5;
        } catch (int x) {
            std::cout << "int " << x << "\n";
            throw;
        }
    } catch (...) {
        std::cout << "again\n";
    }
    try {
        std::vector<int> v(3);
        v.at(10) = 1;
    } catch (const std::out_of_range &e) {
        std::cout << "range " << (e.what() != nullptr) << "\n";
    }
    try {
        std::unique_ptr<char[]> p(new char[size_t(-1) / 4]);
        std::cout << "too much memory\n";
    } catch (const std::bad_alloc &) {
        std::cout << "bad alloc\n";
    }
    std::exception_ptr kept;
    std::thread([&] {
        try {
            throw Odd(9);
        } catch (...) {
            kept = std::current_exception();
        }
    }).join();
    try {
        std::rethrow_exception(kept);
    } catch (const std::exception &e) {
        std::cout << "from the thread: " << e.what() << "\n";
    }

    std::mutex m;
    std::condition_variable cv;
    std::vector<std::thread> all;
    long long sum = 0;
    int ready = 0;
    for (int i = 0; i < 6; i++)
        all.emplace_back([&, i] {
            long long own = 0;
            for (int k = 0; k < 20000; k++) own += k * i;
            std::lock_guard<std::mutex> g(m);
            sum += own;
            ready++;
            cv.notify_one();
        });
    {
        std::unique_lock<std::mutex> l(m);
        cv.wait(l, [&] { return ready == 6; });
    }
    for (auto &t : all) t.join();
    std::cout << "sum " << sum << "\n";
    auto f = std::async(std::launch::async, [](int a) { return a * a; }, 12);
    std::cout << "future " << f.get() << "\n";
    auto from = std::chrono::steady_clock::now();
    std::this_thread::sleep_for(std::chrono::milliseconds(30));
    auto took = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - from).count();
    std::cout << "slept " << (took >= 29 && took < 1000) << "\n";
    std::cout << "year " << (std::chrono::system_clock::now().time_since_epoch() > std::chrono::hours(24 * 365 * 50)) << "\n";

    namespace fs = std::filesystem;
    fs::remove_all("cpp-dir");
    fs::create_directories("cpp-dir/a/b");
    {
        std::ofstream o("cpp-dir/a/text.txt");
        for (int i = 0; i < 1000; i++) o << "line " << i << "\n";
    }
    std::ifstream in("cpp-dir/a/text.txt");
    std::string line, last;
    int lines = 0;
    while (std::getline(in, line)) last = line, lines++;
    std::cout << lines << " lines, last: " << last << ", size " << fs::file_size("cpp-dir/a/text.txt") << "\n";
    in.close();
    fs::copy_file("cpp-dir/a/text.txt", "cpp-dir/a/b/copy.txt");
    fs::rename("cpp-dir/a/text.txt", "cpp-dir/a/new.txt");
    std::map<std::string, bool> names;
    for (auto &e : fs::recursive_directory_iterator("cpp-dir")) names[e.path().generic_string()] = e.is_directory();
    for (auto &[n, d] : names) std::cout << n << (d ? "/" : "") << "\n";
    std::error_code ec;
    fs::file_size("cpp-dir/none", ec);
    std::cout << "error " << ec.value() << ", removed " << fs::remove_all("cpp-dir") << "\n";

    std::mt19937_64 r(42);
    std::uniform_real_distribution<double> d(0, 1);
    double s = 0;
    for (int i = 0; i < 1000; i++) s += d(r);
    std::cout.precision(12);
    std::cout << "random " << s << "\n";
    std::string text = "ab12cd345";
    std::regex re("[0-9]+");
    for (std::sregex_iterator i(text.begin(), text.end(), re), e; i != e; ++i) std::cout << i->str() << " ";
    std::ostringstream os;
    os << std::hex << 255 << " " << std::boolalpha << true << " " << std::fixed << 3.25;
    std::cout << os.str() << "\n";
    std::unordered_map<std::string, int> u;
    for (int i = 0; i < 500; i++) u[std::to_string(i % 50)] += i;
    std::cout << u["7"] << "\n";
    std::cerr << "to the error output\n";
    return 42;
}
