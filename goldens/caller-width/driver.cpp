#include <cstdio>
extern "C" int path_a(unsigned);
extern "C" unsigned path_b(unsigned);
extern "C" unsigned path_c(unsigned);

int main() {
    unsigned i;
    while (std::scanf("%u", &i) == 1) {
        std::printf("%u %d %u %u\n", i, path_a(i), path_b(i), path_c(i));
    }
    return std::ferror(stdin) ? 1 : 0;
}
