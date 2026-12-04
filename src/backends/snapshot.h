/*
 * snapshot.h - sparse guest-virtual memory image.
 *
 * A snapshot is a set of 4 KiB pages keyed by guest kernel virtual address,
 * plus the guest's IA32_LSTAR value (for KASLR slide detection). It is the
 * offline backend: unit tests, CI and the demo page all run the real
 * detectors over snapshots built by tools/mkscenario.
 *
 * File layout (little-endian):
 *   char     magic[8]  = "VMISNAP1"
 *   uint64   lstar
 *   uint32   page_count
 *   uint32   reserved (0)
 *   page_count x { uint64 vaddr (page aligned); uint8 data[4096] }
 */
#ifndef VMIMON_SNAPSHOT_H
#define VMIMON_SNAPSHOT_H

#include <stddef.h>
#include <stdint.h>

#include "../core/memsrc.h"

#define SNAP_PAGE 4096u
#define SNAP_MAX_PAGES (1u << 20) /* 4 GiB of pages: refuse anything larger */

typedef struct {
    uint64_t va;
    uint8_t data[SNAP_PAGE];
} snap_page_t;

typedef struct {
    snap_page_t *pages; /* sorted by va */
    size_t n, cap;
    uint64_t lstar;
} snapshot_t;

void snapshot_init(snapshot_t *s);
void snapshot_free(snapshot_t *s);

/* Builder API: write bytes, mapping pages as needed (new pages are zeroed). */
int snapshot_write(snapshot_t *s, uint64_t va, const void *buf, size_t len);
int snapshot_write_u32(snapshot_t *s, uint64_t va, uint32_t v);
int snapshot_write_u64(snapshot_t *s, uint64_t va, uint64_t v);

int snapshot_save(const snapshot_t *s, const char *path);
int snapshot_load(snapshot_t *s, const char *path, char *err, size_t errlen);

/* Read-only view for the detectors. */
memsrc_t snapshot_memsrc(snapshot_t *s);

#endif
