#include <cstdio>
extern "C" int path_a(unsigned);
extern "C" unsigned path_b(unsigned);
extern "C" unsigned path_c(unsigned);
extern "C" int path_d(unsigned, unsigned);

int main() {
    unsigned i, replacement;
    while (std::scanf("%u %u", &i, &replacement) == 2) {
        std::printf("%u %u %d %u %u %d\n", i, replacement, path_a(i),
                    path_b(i), path_c(i), path_d(i, replacement));
    }
    return std::ferror(stdin) ? 1 : 0;
}
