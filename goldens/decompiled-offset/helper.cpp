// Disclosed U1 fixture. No driver, expected rows or debug information.
extern "C" unsigned record_offset(unsigned index) {
    static_assert(sizeof(unsigned) == 4);
    return (index * 12u + 40u) & 65535u;
}
