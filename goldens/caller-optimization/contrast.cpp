#include "../caller-width/callers.cpp"

extern "C" int path_d(unsigned i, unsigned replacement) {
    (void)record_offset(i);
    auto low = static_cast<std::uint16_t>(replacement);
    return __builtin_bit_cast(std::int16_t, low);
}
