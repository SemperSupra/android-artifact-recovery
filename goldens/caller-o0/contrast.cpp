#include "../caller-optimization/contrast.cpp"

extern "C" int path_e(unsigned i, unsigned replacement) {
    volatile std::int16_t slot = static_cast<std::int16_t>(record_offset(i));
    slot = static_cast<std::int16_t>(replacement);
    return slot;
}
