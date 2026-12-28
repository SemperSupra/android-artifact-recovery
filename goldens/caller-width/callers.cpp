#include <cstdint>

extern "C" unsigned record_offset(unsigned);

extern "C" int path_a(unsigned i) {
    auto low = static_cast<std::uint16_t>(record_offset(i));
    return __builtin_bit_cast(std::int16_t, low);
}

extern "C" unsigned path_b(unsigned i) {
    return static_cast<std::uint16_t>(record_offset(i));
}

extern "C" unsigned path_c(unsigned i) {
    return record_offset(i);
}
