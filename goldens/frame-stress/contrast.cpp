#include <cstdint>

extern "C" unsigned record_offset(unsigned);

static inline __attribute__((always_inline)) int as_signed(unsigned value) {
    return __builtin_bit_cast(std::int16_t, static_cast<std::uint16_t>(value));
}

// Keep distant stack locations live without taking an address outside
// the function. The volatile index prevents array scalarization.
extern "C" int path_a(unsigned i) {
    volatile std::int16_t slots[24];
    volatile unsigned where = i & 15u;
    const unsigned k = where;
    slots[k] = as_signed(record_offset(i));
    return slots[k];
}

extern "C" unsigned path_b(unsigned i) {
    alignas(32) volatile std::uint16_t slots[32];
    const unsigned k = i & 31u;
    slots[k] = static_cast<std::uint16_t>(record_offset(i));
    return slots[k];
}

extern "C" unsigned path_c(unsigned i) {
    return record_offset(i);
}

extern "C" int path_d(unsigned i, unsigned replacement) {
    unsigned result = record_offset(i);
    if (replacement != 7u)
        result = replacement;
    return as_signed(result);
}

extern "C" int path_e(unsigned i, unsigned replacement) {
    volatile std::int16_t slots[2];
    slots[0] = as_signed(record_offset(i));
    slots[replacement == 7u ? 0 : 1] = as_signed(replacement);
    return slots[0];
}
