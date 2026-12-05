#include "snapshot.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char MAGIC[8] = {'V', 'M', 'I', 'S', 'N', 'A', 'P', '1'};

void snapshot_init(snapshot_t *s)
{
    memset(s, 0, sizeof *s);
}

void snapshot_free(snapshot_t *s)
{
    free(s->pages);
    memset(s, 0, sizeof *s);
}

/* Index of the first page with va >= key. */
static size_t lower_bound(const snapshot_t *s, uint64_t key)
{
    size_t lo = 0, hi = s->n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (s->pages[mid].va < key)
            lo = mid + 1;
        else
            hi = mid;
    }
    return lo;
}

static snap_page_t *find_page(const snapshot_t *s, uint64_t pva)
{
    size_t i = lower_bound(s, pva);
    return (i < s->n && s->pages[i].va == pva) ? &s->pages[i] : NULL;
}

static snap_page_t *get_or_map(snapshot_t *s, uint64_t pva)
{
    size_t i = lower_bound(s, pva);
    if (i < s->n && s->pages[i].va == pva)
        return &s->pages[i];
    if (s->n == SNAP_MAX_PAGES)
        return NULL;
    if (s->n == s->cap) {
        size_t nc = s->cap ? s->cap * 2 : 16;
        snap_page_t *np = realloc(s->pages, nc * sizeof *np);
        if (!np)
            return NULL;
        s->pages = np;
        s->cap = nc;
    }
    memmove(&s->pages[i + 1], &s->pages[i], (s->n - i) * sizeof *s->pages);
    s->n++;
    memset(&s->pages[i], 0, sizeof s->pages[i]);
    s->pages[i].va = pva;
    return &s->pages[i];
}

int snapshot_write(snapshot_t *s, uint64_t va, const void *buf, size_t len)
{
    const uint8_t *src = buf;
    while (len) {
        uint64_t pva = va & ~(uint64_t)(SNAP_PAGE - 1);
        size_t off = (size_t)(va - pva), chunk = SNAP_PAGE - off;
        if (chunk > len)
            chunk = len;
        snap_page_t *pg = get_or_map(s, pva);
        if (!pg)
            return -1;
        memcpy(pg->data + off, src, chunk);
        va += chunk;
        src += chunk;
        len -= chunk;
    }
    return 0;
}

int snapshot_write_u32(snapshot_t *s, uint64_t va, uint32_t v)
{
    uint8_t b[4] = {(uint8_t)v, (uint8_t)(v >> 8), (uint8_t)(v >> 16), (uint8_t)(v >> 24)};
    return snapshot_write(s, va, b, sizeof b);
}

int snapshot_write_u64(snapshot_t *s, uint64_t va, uint64_t v)
{
    uint8_t b[8];
    for (int i = 0; i < 8; i++)
        b[i] = (uint8_t)(v >> (8 * i));
    return snapshot_write(s, va, b, sizeof b);
}

static int snap_read(void *ctx, gva_t va, void *buf, size_t len)
{
    const snapshot_t *s = ctx;
    uint8_t *dst = buf;
    while (len) {
        uint64_t pva = va & ~(uint64_t)(SNAP_PAGE - 1);
        size_t off = (size_t)(va - pva), chunk = SNAP_PAGE - off;
        if (chunk > len)
            chunk = len;
        const snap_page_t *pg = find_page(s, pva);
        if (!pg)
            return -1;
        memcpy(dst, pg->data + off, chunk);
        if (va + chunk < va) /* wrapped past the top of the address space */
            return len == chunk ? 0 : -1;
        va += chunk;
        dst += chunk;
        len -= chunk;
    }
    return 0;
}

memsrc_t snapshot_memsrc(snapshot_t *s)
{
    memsrc_t m = {snap_read, s};
    return m;
}

static void put_u64(uint8_t *b, uint64_t v)
{
    for (int i = 0; i < 8; i++)
        b[i] = (uint8_t)(v >> (8 * i));
}

static uint64_t get_u64(const uint8_t *b)
{
    uint64_t v = 0;
    for (int i = 7; i >= 0; i--)
        v = (v << 8) | b[i];
    return v;
}

int snapshot_save(const snapshot_t *s, const char *path)
{
    FILE *f = fopen(path, "wb");
    if (!f)
        return -1;
    uint8_t hdr[24];
    memcpy(hdr, MAGIC, 8);
    put_u64(hdr + 8, s->lstar);
    uint32_t n = (uint32_t)s->n;
    for (int i = 0; i < 4; i++)
        hdr[16 + i] = (uint8_t)(n >> (8 * i));
    memset(hdr + 20, 0, 4);
    int ok = fwrite(hdr, sizeof hdr, 1, f) == 1;
    for (size_t i = 0; ok && i < s->n; i++) {
        uint8_t va[8];
        put_u64(va, s->pages[i].va);
        ok = fwrite(va, 8, 1, f) == 1 && fwrite(s->pages[i].data, SNAP_PAGE, 1, f) == 1;
    }
    if (fclose(f) != 0)
        ok = 0;
    return ok ? 0 : -1;
}

int snapshot_load(snapshot_t *s, const char *path, char *err, size_t errlen)
{
    snapshot_init(s);
    FILE *f = fopen(path, "rb");
    if (!f) {
        snprintf(err, errlen, "cannot open snapshot %s: %s", path, strerror(errno));
        return -1;
    }
    uint8_t hdr[24];
    if (fread(hdr, sizeof hdr, 1, f) != 1 || memcmp(hdr, MAGIC, 8) != 0) {
        snprintf(err, errlen, "%s is not a vmi-monitor snapshot", path);
        fclose(f);
        return -1;
    }
    s->lstar = get_u64(hdr + 8);
    uint32_t n = (uint32_t)hdr[16] | (uint32_t)hdr[17] << 8 | (uint32_t)hdr[18] << 16 |
                 (uint32_t)hdr[19] << 24;
    if (n > SNAP_MAX_PAGES) {
        snprintf(err, errlen, "%s: page count %u too large", path, n);
        fclose(f);
        return -1;
    }
    s->pages = n ? malloc((size_t)n * sizeof *s->pages) : NULL;
    if (n && !s->pages) {
        snprintf(err, errlen, "out of memory loading %s", path);
        fclose(f);
        return -1;
    }
    s->cap = n;
    for (uint32_t i = 0; i < n; i++) {
        uint8_t va[8];
        if (fread(va, 8, 1, f) != 1 || fread(s->pages[i].data, SNAP_PAGE, 1, f) != 1) {
            snprintf(err, errlen, "%s: truncated at page %u", path, i);
            goto fail;
        }
        s->pages[i].va = get_u64(va);
        if ((s->pages[i].va & (SNAP_PAGE - 1)) != 0 ||
            (i > 0 && s->pages[i].va <= s->pages[i - 1].va)) {
            snprintf(err, errlen, "%s: pages unaligned or out of order at %u", path, i);
            goto fail;
        }
        s->n = i + 1;
    }
    fclose(f);
    return 0;
fail:
    fclose(f);
    snapshot_free(s);
    return -1;
}
