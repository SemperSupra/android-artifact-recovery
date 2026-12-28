#include <cstdint>
#include <cstdio>

int main() {
    unsigned index;
    static_assert(sizeof(unsigned) == 4);
    while (std::scanf("%u", &index) == 1) {
        const std::uint32_t bytes = (index + index + index) << 2;
        std::printf("%u\n", (bytes + 40u) % 65536u);
    }
    return std::ferror(stdin) ? 1 : 0;
}
