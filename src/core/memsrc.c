#include "memsrc.h"

int mem_read_u32(const memsrc_t *m, gva_t addr, uint32_t *out)
{
    uint8_t b[4];
    if (mem_read(m, addr, b, sizeof b) != 0)
        return -1;
    *out = (uint32_t)b[0] | (uint32_t)b[1] << 8 | (uint32_t)b[2] << 16 | (uint32_t)b[3] << 24;
    return 0;
}

int mem_read_u64(const memsrc_t *m, gva_t addr, uint64_t *out)
{
    uint8_t b[8];
    if (mem_read(m, addr, b, sizeof b) != 0)
        return -1;
    uint64_t v = 0;
    for (int i = 7; i >= 0; i--)
        v = (v << 8) | b[i];
    *out = v;
    return 0;
}

int mem_read_cstr(const memsrc_t *m, gva_t addr, char *out, size_t cap)
{
    if (cap == 0)
        return -1;
    size_t i = 0;
    for (; i + 1 < cap; i++) {
        char c;
        if (mem_read(m, addr + i, &c, 1) != 0) {
            if (i == 0) {
                out[0] = '\0';
                return -1;
            }
            break;
        }
        if (c == '\0')
            break;
        out[i] = c;
    }
    out[i] = '\0';
    return 0;
}
