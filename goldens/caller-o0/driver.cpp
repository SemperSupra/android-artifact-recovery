#include <cstdio>
extern "C" int path_a(unsigned);
extern "C" unsigned path_b(unsigned);
extern "C" unsigned path_c(unsigned);
extern "C" int path_d(unsigned, unsigned);
extern "C" int path_e(unsigned, unsigned);

int main() {
    unsigned i, n;
    while (std::scanf("%u %u", &i, &n) == 2) {
        std::printf("%u %u %d %u %u %d %d\n", i, n, path_a(i), path_b(i),
                    path_c(i), path_d(i, n), path_e(i, n));
    }
    return std::ferror(stdin) ? 1 : 0;
}
