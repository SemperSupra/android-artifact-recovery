#include <cstdint>

extern "C" unsigned record_offset(unsigned);

extern "C" int path_a(unsigned i) {
    volatile std::int16_t cells[8];
    const unsigned index = (i ^ (i >> 5)) & 7u;
    cells[index] = static_cast<std::int16_t>(record_offset(i));
    return cells[index];
}

extern "C" unsigned path_b(unsigned i) {
    volatile std::uint16_t cells[10];
    const unsigned index = 1u + 2u * ((i >> 2) & 3u);
    cells[index] = static_cast<std::uint16_t>(record_offset(i));
    return cells[index];
}

extern "C" unsigned path_c(unsigned i) {
    return record_offset(i);
}

extern "C" int path_d(unsigned i, unsigned n) {
    volatile std::int16_t cells[4];
    unsigned index = i & 1u;
    cells[index] = static_cast<std::int16_t>(record_offset(i));
    cells[index + 2u] = static_cast<std::int16_t>(n);
    if (n != 7u) {
        index += 2u;
    }
    return cells[index];
}

extern "C" int path_e(unsigned i, unsigned n) {
    volatile std::int16_t cells[8];
    const unsigned base = i & 3u;
    cells[base] = static_cast<std::int16_t>(record_offset(i));
    const unsigned target = (n == 7u) ? base : base + 4u;
    cells[target] = static_cast<std::int16_t>(n);
    return cells[base];
}
