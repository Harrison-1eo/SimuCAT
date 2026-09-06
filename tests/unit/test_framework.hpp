#pragma once

#include <cmath>
#include <cstdlib>
#include <functional>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace simucat::test {

struct TestCase {
    std::string name;
    std::function<void()> fn;
};

inline std::vector<TestCase>& registry() {
    static std::vector<TestCase> cases;
    return cases;
}

inline int& failure_count() {
    static int count = 0;
    return count;
}

inline int& assertion_count() {
    static int count = 0;
    return count;
}

struct Registrar {
    Registrar(const char* name, std::function<void()> fn) {
        registry().push_back(TestCase{name, std::move(fn)});
    }
};

inline void record_failure(const char* file, int line, const std::string& msg) {
    ++failure_count();
    std::cerr << "  [FAIL] " << file << ":" << line << ": " << msg << "\n";
}

inline int run_all_tests(const char* suite_name) {
    int passed = 0;
    int failed = 0;
    for (const auto& tc : registry()) {
        const int before = failure_count();
        try {
            tc.fn();
        } catch (const std::exception& ex) {
            record_failure(__FILE__, __LINE__, std::string("Uncaught exception: ") + ex.what());
        } catch (...) {
            record_failure(__FILE__, __LINE__, "Uncaught unknown exception");
        }
        if (failure_count() == before) {
            ++passed;
            std::cout << "  [PASS] " << tc.name << "\n";
        } else {
            ++failed;
            std::cerr << "  [CASE FAILED] " << tc.name << "\n";
        }
    }
    std::cout << "[" << suite_name << "] " << passed << "/" << (passed + failed)
              << " test cases passed (" << assertion_count() << " assertions).\n";
    return (failed == 0) ? 0 : 1;
}

}  // namespace simucat::test

#define SIMUCAT_CONCAT_IMPL(a, b) a##b
#define SIMUCAT_CONCAT(a, b) SIMUCAT_CONCAT_IMPL(a, b)

#define TEST_CASE(name)                                                               \
    static void SIMUCAT_CONCAT(simucat_test_fn_, __LINE__)();                         \
    static ::simucat::test::Registrar SIMUCAT_CONCAT(simucat_test_reg_, __LINE__)(    \
        name, SIMUCAT_CONCAT(simucat_test_fn_, __LINE__));                            \
    static void SIMUCAT_CONCAT(simucat_test_fn_, __LINE__)()

#define CHECK(expr)                                                                   \
    do {                                                                              \
        ++::simucat::test::assertion_count();                                         \
        if (!(expr)) {                                                                \
            ::simucat::test::record_failure(__FILE__, __LINE__, "CHECK(" #expr ")");  \
        }                                                                             \
    } while (false)

#define REQUIRE(expr)                                                                 \
    do {                                                                              \
        ++::simucat::test::assertion_count();                                         \
        if (!(expr)) {                                                                \
            ::simucat::test::record_failure(__FILE__, __LINE__, "REQUIRE(" #expr ")");\
            return;                                                                   \
        }                                                                             \
    } while (false)

#define CHECK_EQ(lhs, rhs)                                                            \
    do {                                                                              \
        ++::simucat::test::assertion_count();                                         \
        const auto _l = (lhs);                                                        \
        const auto _r = (rhs);                                                        \
        if (!(_l == _r)) {                                                            \
            std::ostringstream _oss;                                                  \
            _oss << "CHECK_EQ(" #lhs ", " #rhs ") failed: got " << _l << " vs " << _r;\
            ::simucat::test::record_failure(__FILE__, __LINE__, _oss.str());          \
        }                                                                             \
    } while (false)

#define CHECK_NEAR(lhs, rhs, tol)                                                     \
    do {                                                                              \
        ++::simucat::test::assertion_count();                                         \
        const double _l = static_cast<double>(lhs);                                   \
        const double _r = static_cast<double>(rhs);                                   \
        if (std::abs(_l - _r) > static_cast<double>(tol)) {                           \
            std::ostringstream _oss;                                                  \
            _oss << "CHECK_NEAR(" #lhs ", " #rhs ") failed: " << _l << " vs " << _r;  \
            ::simucat::test::record_failure(__FILE__, __LINE__, _oss.str());          \
        }                                                                             \
    } while (false)
