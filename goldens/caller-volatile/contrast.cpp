#include <cstdint>

extern "C" unsigned record_offset(unsigned);

extern "C" int path_a(unsigned i) {
    auto low = static_cast<std::uint16_t>(record_offset(i));
    volatile std::int16_t slot = __builtin_bit_cast(std::int16_t, low);
    return slot;
}

extern "C" unsigned path_b(unsigned i) {
    volatile std::uint16_t slot = static_cast<std::uint16_t>(record_offset(i));
    return slot;
}

extern "C" unsigned path_c(unsigned i) {
    return record_offset(i);
}

extern "C" int path_d(unsigned i, unsigned replacement) {
    (void)record_offset(i);
    auto low = static_cast<std::uint16_t>(replacement);
    return __builtin_bit_cast(std::int16_t, low);
}

extern "C" int path_e(unsigned i, unsigned replacement) {
    volatile std::int16_t slot = static_cast<std::int16_t>(record_offset(i));
    slot = static_cast<std::int16_t>(replacement);
    return slot;
}
