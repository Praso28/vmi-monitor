/*
 * memsrc.h - abstract read-only view of guest kernel virtual memory.
 *
 * Every detector reads guest memory through this interface, never through
 * LibVMI directly. That keeps the analysis code testable: unit tests and the
 * demo use an in-memory snapshot, production uses the LibVMI backend.
 */
#ifndef VMIMON_MEMSRC_H
#define VMIMON_MEMSRC_H

#include <stddef.h>
#include <stdint.h>

typedef uint64_t gva_t; /* guest kernel virtual address */

typedef struct memsrc {
    /* Read exactly len bytes at addr into buf. Return 0 on success, -1 if
     * any byte of the range is unmapped or unreadable. */
    int (*read)(void *ctx, gva_t addr, void *buf, size_t len);
    void *ctx;
} memsrc_t;

static inline int mem_read(const memsrc_t *m, gva_t addr, void *buf, size_t len)
{
    return m->read(m->ctx, addr, buf, len);
}

/* Little-endian helpers (x86_64 guests only). */
int mem_read_u32(const memsrc_t *m, gva_t addr, uint32_t *out);
int mem_read_u64(const memsrc_t *m, gva_t addr, uint64_t *out);

/* Read a NUL-terminated string of at most cap-1 bytes. The result is always
 * terminated. Reads byte-by-byte so a string ending just before an unmapped
 * page still succeeds. Returns 0 on success, -1 if the first byte fails. */
int mem_read_cstr(const memsrc_t *m, gva_t addr, char *out, size_t cap);

#endif
