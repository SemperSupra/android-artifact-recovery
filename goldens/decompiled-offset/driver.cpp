#include <cstdio>
extern "C" unsigned record_offset(unsigned);
int main() {
    unsigned index;
    while (std::scanf("%u", &index) == 1)
        std::printf("%u\n", record_offset(index));
    return std::ferror(stdin) ? 1 : 0;
}
