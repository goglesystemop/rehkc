/* Benign, source-known, independent Win64 test fixture for interactive x64dbg GUI acceptance.
 * Performs purely deterministic integer arithmetic with zero network, filesystem, or registry writes.
 */
#include <windows.h>
#include <stdint.h>

__declspec(dllexport) __declspec(noinline)
int64_t rea_gui_fixture_eval(int64_t a, int64_t b) {
    volatile int64_t x = a;
    volatile int64_t y = b;
    if (x < 7) {
        return (x * 3) - y;
    }
    return (x * 3) + y;
}

int main(void) {
    volatile int64_t r1 = rea_gui_fixture_eval(1, 4);   /* -1 */
    volatile int64_t r2 = rea_gui_fixture_eval(7, 3);   /* 24 */
    volatile int64_t total = r1 + r2;                   /* 23 */
    return (total == 23) ? 0 : 1;
}
