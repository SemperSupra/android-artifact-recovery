#include <cstdint>

extern "C" unsigned record_offset(unsigned);

extern "C" int path_a(unsigned i) {
    alignas(32) volatile std::int16_t slots[13];
    slots[11] = static_cast<std::int16_t>(record_offset(i));
    return slots[11];
}

extern "C" unsigned path_b(unsigned i) {
    struct Frame {
        std::uint32_t prefix[5];
        std::uint16_t value;
        std::uint16_t suffix[3];
    };
    volatile Frame frame;
    frame.value = static_cast<std::uint16_t>(record_offset(i));
    return frame.value;
}

extern "C" unsigned path_c(unsigned i) {
    return record_offset(i);
}

extern "C" int path_d(unsigned i, unsigned n) {
    const unsigned offset = record_offset(i);
    if (n == 7u) {
        volatile std::int16_t selected = static_cast<std::int16_t>(offset);
        return selected;
    }
    return static_cast<std::int16_t>(n);
}

extern "C" int path_e(unsigned i, unsigned n) {
    volatile std::int16_t cells[2];
    cells[0] = static_cast<std::int16_t>(record_offset(i));
    volatile std::int16_t* destination = &cells[n != 7u];
    *destination = static_cast<std::int16_t>(n);
    return cells[0];
}
